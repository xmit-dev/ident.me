use std::{
    convert::Infallible,
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Result, bail};
use axum_core::body::Body;
use bytes::{Buf, Bytes};
use futures_util::{StreamExt, stream};
use hyper::{
    Method, Request, Response,
    body::{Body as _, Incoming},
    header,
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_io_timeout::TimeoutStream;
use tokio_rustls::TlsAcceptor;

use crate::{App, WRITE_TIMEOUT};

const READ: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(65);

// Ask for the full queue configured by sys. TcpListener::bind uses a small
// library default even if the kernel permits a much larger accept backlog.
fn listen(ip: IpAddr, port: u16) -> Result<TcpListener> {
    let socket = if ip.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind((ip, port).into())?;
    Ok(socket.listen(65535)?)
}

pub async fn serve(app: Arc<App>, addresses: Vec<IpAddr>, http: u16, https: u16) -> Result<()> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(app.certs.clone());
    tls.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
    tls.send_tls13_tickets = 1;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls.clone()));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(IDLE.try_into()?));
    quic.transport_config(Arc::new(transport));

    let mut listeners = JoinSet::new();
    for ip in addresses {
        let plain = listen(ip, http)?;
        let secure = listen(ip, https)?;
        let endpoint = quinn::Endpoint::server(quic.clone(), (ip, https).into())?;
        listeners.spawn(tcp(app.clone(), plain, None));
        listeners.spawn(tcp(app.clone(), secure, Some(acceptor.clone())));
        listeners.spawn(udp(app.clone(), endpoint));
        eprintln!("Serving HTTP on {ip}:{http} and HTTPS + HTTP/3 on {ip}:{https}");
    }
    listeners.join_next().await.unwrap()?
}

async fn tcp(app: Arc<App>, listener: TcpListener, tls: Option<TlsAcceptor>) -> Result<()> {
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) => {
                eprintln!("accept: {error}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = socket.set_nodelay(true);
        let app = app.clone();
        let tls = tls.clone();
        let ip = peer.ip().to_canonical();
        tokio::spawn(async move {
            if let Some(tls) = tls {
                if let Ok(Ok(stream)) = timeout(READ, tls.accept(socket)).await {
                    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    connection(app, stream, ip, h2).await;
                }
            } else {
                connection(app, socket, ip, false).await;
            }
        });
    }
}

async fn connection(
    app: Arc<App>,
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ip: IpAddr,
    h2: bool,
) {
    let service = service_fn(move |request: Request<Incoming>| {
        let app = app.clone();
        async move { Ok::<_, Infallible>(app.handle(request.map(Body::new), ip).await) }
    });
    let mut stream = TimeoutStream::new(io);
    stream.set_read_timeout(Some(IDLE));
    stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let io = TokioIo::new(Box::pin(stream));
    if h2 {
        let _ = http2::Builder::new(TokioExecutor::new())
            .max_concurrent_streams(128)
            .serve_connection(io, service)
            .await;
    } else {
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(READ)
            .serve_connection(io, service)
            .await;
    }
}

async fn udp(app: Arc<App>, endpoint: quinn::Endpoint) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let app = app.clone();
        tokio::spawn(async move {
            if let Ok(Ok(conn)) = timeout(READ, incoming).await {
                let _ = http3(app, conn).await;
            }
        });
    }
    bail!("QUIC endpoint stopped")
}

async fn http3(app: Arc<App>, conn: quinn::Connection) -> Result<()> {
    let mut h3 = h3::server::builder()
        .max_field_section_size(64 * 1024)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    while let Some(resolver) = h3.accept().await? {
        let app = app.clone();
        let ip = conn.remote_address().ip().to_canonical();
        tokio::spawn(async move {
            let _ = timeout(WRITE_TIMEOUT, request3(app, resolver, ip)).await;
        });
    }
    Ok(())
}

// Returning the IP usually needs no request body. Cancel unread data without
// aborting the response, and stream bodies only when a proxy consumes them.
struct Upload(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>);
impl Drop for Upload {
    fn drop(&mut self) {
        self.0.stop_sending(h3::error::Code::H3_NO_ERROR);
    }
}

async fn request3(
    app: Arc<App>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    ip: IpAddr,
) -> Result<()> {
    let (request, stream) = timeout(READ, resolver.resolve_request()).await??;
    let (mut send, recv) = stream.split();
    let head = request.method() == Method::HEAD;
    let body = Body::from_stream(stream::try_unfold(Upload(recv), |mut recv| async move {
        let data = recv
            .0
            .recv_data()
            .await?
            .map(|mut buf| buf.copy_to_bytes(buf.remaining()));
        Ok::<_, h3::error::StreamError>(data.map(|data| (data, recv)))
    }));
    let response = app.handle(request.map(|_| body), ip).await;
    let (mut parts, body) = response.into_parts();
    parts
        .headers
        .entry(header::DATE)
        .or_insert(httpdate::fmt_http_date(SystemTime::now()).parse()?);
    if let Some(size) = body.size_hint().exact() {
        parts
            .headers
            .entry(header::CONTENT_LENGTH)
            .or_insert(size.into());
    }
    send.send_response(Response::from_parts(parts, ())).await?;
    if !head {
        let mut data = body.into_data_stream();
        while let Some(chunk) = data.next().await {
            send.send_data(chunk?).await?;
        }
    }
    send.finish().await?;
    Ok(())
}
