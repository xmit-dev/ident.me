//! Resolve RDAP servers from IANA. A public lookup must never fetch a caller-supplied URL.
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

pub struct Rdap {
    client: reqwest::Client,
    registries: Mutex<HashMap<&'static str, (Instant, Registry)>>,
}

#[derive(Deserialize)]
struct Registry {
    services: Vec<(Vec<String>, Vec<String>)>,
}

enum Query {
    Ip(IpAddr, Option<u8>),
    Asn(u32),
    Domain(String),
}

impl Query {
    fn parse(target: &str) -> Result<Self> {
        if let Ok(ip) = target.parse() {
            return Ok(Self::Ip(ip, None));
        }
        if let Ok(net) = target.parse::<IpNet>() {
            return Ok(Self::Ip(net.network(), Some(net.prefix_len())));
        }
        let target = target.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(n) = target.strip_prefix("as").unwrap_or(&target).parse() {
            return Ok(Self::Asn(n));
        }
        ensure!(
            target.contains('.')
                && target.split('.').all(|label| !label.is_empty()
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "unsupported RDAP target"
        );
        Ok(Self::Domain(target))
    }

    fn registry(&self) -> &'static str {
        match self {
            Self::Ip(IpAddr::V4(_), _) => "ipv4",
            Self::Ip(IpAddr::V6(_), _) => "ipv6",
            Self::Asn(_) => "asn",
            Self::Domain(_) => "dns",
        }
    }

    fn path(&self) -> String {
        match self {
            Self::Ip(ip, None) => format!("ip/{ip}"),
            Self::Ip(ip, Some(bits)) => format!("ip/{ip}/{bits}"),
            Self::Asn(n) => format!("autnum/{n}"),
            Self::Domain(name) => format!("domain/{name}"),
        }
    }

    fn specificity(&self, key: &str) -> Option<usize> {
        match self {
            Self::Ip(ip, _) => {
                let net = key.parse::<IpNet>().ok()?;
                net.contains(ip).then_some(net.prefix_len().into())
            }
            Self::Asn(n) => {
                let (lo, hi) = key.split_once('-').unwrap_or((key, key));
                (lo.parse::<u32>().ok()? <= *n && *n <= hi.parse().ok()?).then_some(1)
            }
            Self::Domain(name) => name
                .strip_suffix(key)
                .filter(|s| s.is_empty() || s.ends_with('.'))
                .map(|_| key.len()),
        }
    }
}

impl Rdap {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent("ident.me")
                .build()?,
            registries: Mutex::default(),
        })
    }

    async fn servers(&self, query: &Query) -> Result<Vec<String>> {
        let kind = query.registry();
        let mut registries = self.registries.lock().await;
        if registries
            .get(kind)
            .is_none_or(|(time, _)| time.elapsed().as_secs() > 86400)
        {
            let url = format!("https://data.iana.org/rdap/{kind}.json");
            let registry = self
                .client
                .get(url)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            registries.insert(kind, (Instant::now(), registry));
        }
        registries[kind]
            .1
            .services
            .iter()
            .filter_map(|(keys, servers)| {
                let score = keys.iter().filter_map(|k| query.specificity(k)).max()?;
                Some((score, servers))
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, servers)| servers.clone())
            .context("No RDAP servers found")
    }

    pub async fn lookup(&self, target: &str) -> Result<String> {
        let query = Query::parse(target)?;
        let mut results = Vec::new();
        for server in self.servers(&query).await? {
            let url = format!("{}/{}", server.trim_end_matches('/'), query.path());
            let Ok(response) = self
                .client
                .get(&url)
                .header("Accept", "application/rdap+json, application/json")
                .send()
                .await
            else {
                continue;
            };
            let status = response.status();
            ensure!(
                status.as_u16() != 404,
                "RDAP server returned 404, object does not exist."
            );
            let Ok(body) = response.json::<Value>().await else {
                continue;
            };
            results.push(json!({"url":url, "status":status.as_u16(), "body":body}));
            if status.is_success() {
                return Ok(serde_json::to_string(&results)?);
            }
        }
        bail!("No RDAP servers responded successfully")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_targets() {
        let ip = Query::parse("2001:db8::1/48").unwrap();
        assert_eq!(ip.registry(), "ipv6");
        assert_eq!(ip.path(), "ip/2001:db8::/48");
        assert_eq!(ip.specificity("2001::/16"), Some(16));
        assert_eq!(
            Query::parse("AS15169").unwrap().specificity("13312-15359"),
            Some(1)
        );
        let domain = Query::parse("Ident.Me.").unwrap();
        assert_eq!(domain.specificity("me"), Some(2));
        assert_eq!(domain.specificity("e"), None);
        assert!(Query::parse("https://example.com/anything").is_err());
    }
}
