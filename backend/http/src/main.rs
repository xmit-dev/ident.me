mod certs;
mod geo;
mod metrics;
mod rdap;
mod server;

use std::{
    collections::HashMap,
    env,
    net::{IpAddr, Ipv6Addr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use axum_core::body::Body;
use hyper::{HeaderMap, Request, Response, StatusCode, Uri, Version, header, http::uri::Authority};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use percent_encoding::percent_decode_str;
use tokio::time::timeout;

use certs::Certificates;
use geo::Geo;
use metrics::Metrics;
use rdap::Rdap;

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";
const ALIASES: &[&str] = &[
    "a.", "any.", "4.", "6.", "", "ip4.", "ip6.", "ipv4.", "ipv6.", "v4.", "v6.",
];
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);

struct App {
    metrics: Arc<Metrics>,
    geo: Geo,
    rdap: Rdap,
    certs: Arc<Certificates>,
    proxies: HashMap<String, Authority>,
    client: Client<HttpConnector, Body>,
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("TLS provider");
    let mut addresses = Vec::new();
    let mut domain = String::from("ident.me");
    let mut geoip = PathBuf::from("/var/lib/dbip.mmdb");
    let mut certs = PathBuf::from("/certs");
    let (mut http, mut https) = (80, 443);
    let mut acme = true;
    for arg in env::args().skip(1) {
        match arg.split_once('=') {
            Some(("-listen-address", value)) => addresses.push(value.parse::<IpAddr>()?),
            Some(("-geoip-path", value)) => geoip = value.into(),
            Some(("-cert-directory", value)) => certs = value.into(),
            Some(("-domain", value @ ("ident.me" | "tnedi.me"))) => domain = value.into(),
            Some(("-http-port", value)) => http = value.parse()?,
            Some(("-https-port", value)) => https = value.parse()?,
            None if arg == "-no-acme" => acme = false,
            _ => bail!("invalid option: {arg}"),
        }
    }
    if addresses.is_empty() {
        addresses.push(Ipv6Addr::UNSPECIFIED.into());
    }
    let mut proxies = HashMap::new();
    let spec = env::var("IDENTHTTP_PROXY").unwrap_or_default();
    for pair in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((host, backend)) = pair.split_once('=') else {
            bail!("invalid proxy entry")
        };
        let backend: Authority = backend.trim().parse()?;
        ensure!(!backend.as_str().contains('@'), "invalid proxy address");
        proxies.insert(host.trim().to_ascii_lowercase(), backend);
    }
    let names = ALIASES
        .iter()
        .map(|prefix| format!("{prefix}{domain}"))
        .collect();
    let app = Arc::new(App {
        geo: Geo::open(&geoip)?,
        metrics: Metrics::new(
            &env::var("IDENT_REDIS_ADDR").unwrap_or_else(|_| "127.0.0.1:6379".into()),
        )?,
        rdap: Rdap::new()?,
        certs: Certificates::load(certs, names, proxies.keys().cloned().collect(), acme)?,
        proxies,
        client: Client::builder(TokioExecutor::new()).build_http(),
    });
    server::serve(app, addresses, http, https).await
}

fn reply(status: StatusCode, content_type: &'static str, body: impl Into<Body>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::ALT_SVC, "h3=\":443\"; ma=3600")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::CACHE_CONTROL, "no-cache, no-store, must-revalidate")
        .header(header::CONTENT_TYPE, content_type)
        .body(body.into())
        .unwrap()
}

fn result(content_type: &'static str, body: Result<String>) -> Response<Body> {
    match body {
        Ok(body) => reply(StatusCode::OK, content_type, body),
        Err(_) => reply(StatusCode::INTERNAL_SERVER_ERROR, content_type, ""),
    }
}

fn host(req: &Request<Body>) -> &str {
    req.uri()
        .authority()
        .map(|h| h.as_str())
        .or_else(|| req.headers().get(header::HOST)?.to_str().ok())
        .unwrap_or_default()
}

fn address(req: &Request<Body>, ip: IpAddr) -> Response<Body> {
    let host = host(req);
    let accept = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut res = reply(StatusCode::OK, TEXT, ip.to_string());
    if host.matches('.').count() == 1
        && (accept == "text/html" || accept.starts_with("text/html,"))
        && let Ok(location) = format!("https://www.{host}").parse()
    {
        *res.status_mut() = StatusCode::MOVED_PERMANENTLY;
        res.headers_mut().insert(header::LOCATION, location);
    }
    res
}

fn headers(map: &HeaderMap) -> Vec<u8> {
    let mut lines = Vec::new();
    for (name, value) in map {
        if name == header::HOST || name == header::TRANSFER_ENCODING {
            continue;
        }
        let mut upper = true;
        let name: String = name
            .as_str()
            .chars()
            .map(|c| {
                let letter = if upper { c.to_ascii_uppercase() } else { c };
                upper = c == '-';
                letter
            })
            .collect();
        lines.push((name, value.as_bytes()));
    }
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    for (name, value) in lines {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out
}

// Match ServeMux's canonical path and trailing-slash redirects before decoding.
fn redirect(uri: &Uri) -> Option<String> {
    let path = uri.path();
    if path != "/rdap" && !path.contains("//") && !path.split('/').any(|p| matches!(p, "." | ".."))
    {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut location = format!("/{}", parts.join("/"));
    if location == "/rdap" || (path.ends_with('/') && location != "/") {
        location.push('/');
    }
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    Some(location)
}

impl App {
    async fn handle(&self, req: Request<Body>, ip: IpAddr) -> Response<Body> {
        let path = req.uri().path();
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            return match self.certs.challenge(token) {
                Some(value) => reply(StatusCode::OK, TEXT, value),
                None => reply(StatusCode::NOT_FOUND, TEXT, ""),
            };
        }
        if !self.proxies.is_empty()
            && let Some(backend) = self
                .proxies
                .get(&host(&req).split(':').next().unwrap().to_ascii_lowercase())
        {
            return match timeout(WRITE_TIMEOUT, self.proxy(req, ip, backend)).await {
                Ok(Ok(response)) => response,
                _ => reply(StatusCode::BAD_GATEWAY, TEXT, ""),
            };
        }
        if let Some(location) = redirect(req.uri()) {
            return Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, location)
                .body(Body::empty())
                .unwrap();
        }
        let path = percent_decode_str(path).decode_utf8_lossy();
        match path.as_ref() {
            "/headers" => reply(StatusCode::OK, "text/plain", headers(req.headers())),
            "/n" => result(TEXT, self.metrics.next_id().await),
            "/stats" => result(JSON, self.metrics.stats().await),
            "/rdap/" => reply(StatusCode::NOT_FOUND, JSON, ""),
            path if path.starts_with("/rdap/") => match self.rdap.lookup(&path[6..]).await {
                Ok(body) => reply(StatusCode::OK, JSON, body),
                Err(err) => reply(StatusCode::BAD_GATEWAY, JSON, err.to_string()),
            },
            path => {
                self.metrics
                    .record(ip, req.headers().get(header::USER_AGENT));
                match path {
                    "/.json" => reply(StatusCode::OK, JSON, format!(r#"{{"address": "{ip}"}}"#)),
                    "/.xml" => reply(
                        StatusCode::OK,
                        "application/xml",
                        format!("<address>{ip}</address>"),
                    ),
                    "/json" => result(JSON, self.geo.lookup(ip).await),
                    _ => address(&req, ip),
                }
            }
        }
    }

    async fn proxy(
        &self,
        mut req: Request<Body>,
        ip: IpAddr,
        backend: &Authority,
    ) -> Result<Response<Body>> {
        let original = host(&req).parse()?;
        *req.uri_mut() = Uri::builder()
            .scheme("http")
            .authority(backend.clone())
            .path_and_query(
                req.uri()
                    .path_and_query()
                    .cloned()
                    .unwrap_or_else(|| "/".parse().unwrap()),
            )
            .build()?;
        *req.version_mut() = Version::HTTP_11;
        strip_hop_headers(req.headers_mut());
        req.headers_mut().insert(header::HOST, original);
        req.headers_mut()
            .append("x-forwarded-for", ip.to_string().parse()?);
        let mut res = self.client.request(req).await?;
        strip_hop_headers(res.headers_mut());
        Ok(res.map(Body::new))
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    for value in headers
        .get_all(header::CONNECTION)
        .iter()
        .cloned()
        .collect::<Vec<_>>()
    {
        if let Ok(value) = value.to_str() {
            for name in value.split(',') {
                headers.remove(name.trim());
            }
        }
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_paths_keep_queries() {
        assert_eq!(
            redirect(&"/rdap?q=1".parse().unwrap()).as_deref(),
            Some("/rdap/?q=1")
        );
        assert_eq!(
            redirect(&"//a/../json".parse().unwrap()).as_deref(),
            Some("/json")
        );
        assert_eq!(redirect(&"/rdap/8.8.8.0/24".parse().unwrap()), None);
    }

    #[test]
    fn only_apex_html_redirects() {
        for (host, accept, expected) in [
            ("ident.me", "text/html,*/*", 301),
            ("tnedi.me", "text/html", 301),
            ("4.ident.me", "text/html", 200),
            ("ident.me", "*/*", 200),
        ] {
            let req = Request::builder()
                .header("host", host)
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = address(&req, "::1".parse().unwrap());
            assert_eq!(response.status(), expected);
            if expected == 301 {
                assert_eq!(
                    response.headers()["location"],
                    format!("https://www.{host}")
                );
            }
        }
    }

    #[test]
    fn echo_sorted_headers_without_authority() {
        let req = Request::builder()
            .header("host", "ident.me")
            .header("user-agent", "test")
            .header("accept", "*/*")
            .header("x-tag", "a")
            .header("x-tag", "b")
            .body(())
            .unwrap();
        assert_eq!(
            headers(req.headers()),
            b"Accept: */*\r\nUser-Agent: test\r\nX-Tag: a\r\nX-Tag: b\r\n"
        );
    }
}
