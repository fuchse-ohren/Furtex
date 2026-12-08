//! MITM proxy: CONNECT + TLS, HTTP/1.1 and HTTP/2, capture, deny rules.

pub mod cert;

use crate::state::AppState;
use crate::types::CaptureRecord;
use crate::util;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use hyper_util::server::conn::auto;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio_rustls::TlsAcceptor;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
];

/// Captured bytes of one body direction.
pub struct Acc {
    pub raw: Vec<u8>,
    pub total: u64,
    pub raw_capped: bool,
}

/// Tees a body into `Acc` while forwarding it unchanged.
pub struct Tee {
    inner: Incoming,
    acc: Arc<Mutex<Acc>>,
    cap: usize,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Tee {
    fn new(
        inner: Incoming,
        cap: usize,
    ) -> (Tee, Arc<Mutex<Acc>>, tokio::sync::oneshot::Receiver<()>) {
        let acc = Arc::new(Mutex::new(Acc {
            raw: Vec::new(),
            total: 0,
            raw_capped: false,
        }));
        let (done, rx) = tokio::sync::oneshot::channel();
        (
            Tee {
                inner,
                acc: acc.clone(),
                cap,
                done: Some(done),
            },
            acc,
            rx,
        )
    }
}

impl Body for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let mut acc = this.acc.lock().unwrap();
                    acc.total += data.len() as u64;
                    if acc.raw.len() < this.cap {
                        let room = this.cap - acc.raw.len();
                        if data.len() > room {
                            acc.raw.extend_from_slice(&data[..room]);
                            acc.raw_capped = true;
                        } else {
                            acc.raw.extend_from_slice(data);
                        }
                    } else {
                        acc.raw_capped = true;
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(());
        }
    }
}

/// Body type shared by proxy responses and upstream requests.
pub enum PBody {
    Empty,
    Full(Full<Bytes>),
    Tee(Tee),
}

impl Body for PBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            PBody::Empty => Poll::Ready(None),
            PBody::Full(f) => match Pin::new(f).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            PBody::Tee(t) => Pin::new(t).poll_frame(cx),
        }
    }
}

fn text_response(status: StatusCode, text: &str, rule: Option<&str>) -> Response<PBody> {
    let mut builder = Response::builder().status(status);
    if let Some(rule) = rule {
        if let Ok(v) = HeaderValue::from_str(rule) {
            builder = builder.header("x-furtex-deny-rule", v);
        }
    }
    builder
        .header("content-type", "text/plain; charset=utf-8")
        .body(PBody::Full(Full::new(Bytes::from(format!("{text}\n")))))
        .unwrap_or_else(|_| Response::new(PBody::Empty))
}

fn header_text(headers: &[(String, String)], name: &str) -> Option<String> {
    util::header(headers, name).map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// Upstream TLS
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)] // ring is the pinned provider; PQ key exchange is not required.
fn upstream_tls(verify: bool) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions");
    if verify {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        versions.with_root_certificates(roots).with_no_client_auth()
    } else {
        versions
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    }
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

pub struct Proxy {
    pub state: Arc<AppState>,
    pub client: Client<hyper_rustls::HttpsConnector<HttpConnector>, PBody>,
    pub server_cfg: Arc<rustls::ServerConfig>,
    pub proxy_port: u16,
}

struct Target {
    scheme: &'static str,
    authority: String,
    path_query: String,
}

impl Proxy {
    pub fn new(state: Arc<AppState>, proxy_port: u16) -> Arc<Proxy> {
        let cfg = state.cfg();
        let tls = upstream_tls(cfg.proxy.verify_upstream_tls);
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_all_versions()
            .build();
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(std::time::Duration::from_secs(30))
            .build(https);
        let server_cfg = state.ca.server_config();
        Arc::new(Proxy {
            state,
            client,
            server_cfg,
            proxy_port,
        })
    }

    pub async fn run(self: Arc<Self>, listener: tokio::net::TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let proxy = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = proxy.serve_outer(stream).await {
                            tracing::debug!("proxy connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("proxy accept failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    }

    async fn serve_outer(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let proxy = self.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let proxy = proxy.clone();
            async move { Ok::<_, std::convert::Infallible>(proxy.handle_outer(req).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .with_upgrades()
            .await?;
        Ok(())
    }

    async fn handle_outer(self: Arc<Self>, req: Request<Incoming>) -> Response<PBody> {
        if req.method() == hyper::Method::CONNECT {
            return self.handle_connect(req);
        }
        let path_query = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| req.headers().get("host").and_then(|h| h.to_str().ok()).map(str::to_string))
            .unwrap_or_default();
        if authority.is_empty() {
            return text_response(StatusCode::BAD_REQUEST, "Furtex: missing host", None);
        }
        self.forward(
            req,
            Target {
                scheme: "http",
                authority,
                path_query,
            },
        )
        .await
    }

    fn handle_connect(self: &Arc<Self>, req: Request<Incoming>) -> Response<PBody> {
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default();
        if authority.is_empty() {
            return text_response(StatusCode::BAD_REQUEST, "Furtex: missing CONNECT target", None);
        }
        let (host, port) = split_authority(&authority, 443);
        if self.is_self_loop(&host, port) {
            let record = self.denied_record(&req, &format!("https://{authority}/"), Some("self-loop".into()));
            self.state.dispatch_record(record);
            return text_response(StatusCode::BAD_REQUEST, "Furtex: self loop", None);
        }
        let deny_rule = {
            let deny = self.state.deny.read().unwrap();
            deny.check(&format!("https://{authority}/"), &authority, "/")
        };
        if let Some(rule) = deny_rule {
            let record =
                self.denied_record(&req, &format!("https://{authority}/"), Some(rule.clone()));
            self.state.dispatch_record(record);
            return text_response(
                StatusCode::FORBIDDEN,
                &format!("Blocked by Furtex deny rule: {rule}"),
                Some(&rule),
            );
        }
        let proxy = self.clone();
        let server_cfg = self.server_cfg.clone();
        let authority_for_task = authority.clone();
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let io = hyper_util::rt::TokioIo::new(upgraded);
                    match TlsAcceptor::from(server_cfg).accept(io).await {
                        Ok(tls) => {
                            let proxy2 = proxy.clone();
                            let authority_inner = authority_for_task.clone();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let proxy2 = proxy2.clone();
                                let authority_inner = authority_inner.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        proxy2.handle_inner(req, authority_inner).await,
                                    )
                                }
                            });
                            if let Err(e) = auto::Builder::new(TokioExecutor::new())
                                .serve_connection_with_upgrades(
                                    hyper_util::rt::TokioIo::new(tls),
                                    svc,
                                )
                                .await
                            {
                                tracing::debug!("inner connection ended: {e}");
                            }
                        }
                        Err(e) => {
                            tracing::debug!("TLS handshake failed for {authority_for_task}: {e}")
                        }
                    }
                }
                Err(e) => tracing::debug!("CONNECT upgrade failed: {e}"),
            }
        });
        Response::builder()
            .status(StatusCode::OK)
            .body(PBody::Empty)
            .unwrap()
    }

    async fn handle_inner(self: Arc<Self>, req: Request<Incoming>, authority: String) -> Response<PBody> {
        let path_query = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        self.forward(
            req,
            Target {
                scheme: "https",
                authority,
                path_query,
            },
        )
        .await
    }

    fn is_self_loop(&self, host: &str, port: u16) -> bool {
        if port != self.proxy_port {
            return false;
        }
        let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host, port)) else {
            return false;
        };
        addrs.into_iter().any(|addr| is_loopback(addr.ip()))
    }

    async fn forward(self: &Arc<Self>, req: Request<Incoming>, target: Target) -> Response<PBody> {
        let cfg = self.state.cfg();
        let method = req.method().clone();
        let url = format!("{}://{}{}", target.scheme, target.authority, target.path_query);
        let path = target
            .path_query
            .split('?')
            .next()
            .unwrap_or("/")
            .to_string();
        let query = target.path_query.split_once('?').map(|(_, q)| q.to_string());

        let (loop_host, loop_port) =
            split_authority(&target.authority, if target.scheme == "https" { 443 } else { 80 });
        if self.is_self_loop(&loop_host, loop_port) {
            let record = self.denied_record(&req, &url, Some("self-loop".into()));
            self.state.dispatch_record(record);
            return text_response(StatusCode::BAD_REQUEST, "Furtex: self loop", None);
        }

        let deny_rule = {
            let deny = self.state.deny.read().unwrap();
            deny.check(&url, &target.authority, &path)
        };
        if let Some(rule) = deny_rule {
            let record = self.denied_record(&req, &url, Some(rule.clone()));
            self.state.dispatch_record(record);
            return text_response(
                StatusCode::FORBIDDEN,
                &format!("Blocked by Furtex deny rule: {rule}"),
                Some(&rule),
            );
        }

        let req_headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let http_version = format!("{:?}", req.version());
        let req_ct = header_text(&req_headers, "content-type").unwrap_or_default();
        let req_enc = header_text(&req_headers, "content-encoding");
        let req_is_text = util::is_text_content_type(&req_ct);
        let req_mime = if req_ct.is_empty() { None } else { Some(req_ct.clone()) };

        let raw_cap = cfg
            .capture
            .text_body_bytes
            .saturating_mul(8)
            .max(cfg.capture.text_body_bytes);
        let (body, acc, done) = Tee::new(req.into_body(), raw_cap);
        let mut upstream = Request::builder().method(method.clone()).uri(&url);
        let mut has_host = false;
        for (k, v) in &req_headers {
            let lower = k.to_ascii_lowercase();
            if HOP_BY_HOP.contains(&lower.as_str()) {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                upstream = upstream.header(name, value);
            }
        }
        if !has_host {
            if let Ok(value) = HeaderValue::from_str(&target.authority) {
                upstream = upstream.header("host", value);
            }
        }
        let upstream = match upstream.body(PBody::Tee(body)) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("building upstream request failed: {e}");
                return text_response(StatusCode::BAD_REQUEST, "Furtex: bad request", None);
            }
        };

        let started = Instant::now();
        let response = self.client.request(upstream).await;
        // The request body is fully sent (or dropped) by now; collect it.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), done).await;
        let (req_total, req_raw, req_raw_capped) = {
            let acc = acc.lock().unwrap();
            (acc.total, acc.raw.clone(), acc.raw_capped)
        };
        let (req_body, req_truncated) = if req_is_text && !req_raw.is_empty() {
            process_body(
                &req_raw,
                req_enc.as_deref(),
                cfg.capture.text_body_bytes,
                req_raw_capped,
            )
        } else {
            (None, false)
        };

        let host = util::host_only(&target.authority).to_string();
        let base = CaptureRecord {
            id: 0,
            ts: util::now_ms(),
            method: method.as_str().to_string(),
            url: url.clone(),
            host: host.clone(),
            path: path.clone(),
            query,
            req_headers,
            req_body,
            req_body_truncated: req_truncated,
            latency_ms: started.elapsed().as_millis() as u64,
            req_body_kind: Some(if req_is_text { "text".into() } else { "binary".into() }),
            req_body_size: req_total,
            req_body_mime: req_mime,
            http_version: Some(http_version),
            ..Default::default()
        };

        let resp = match response {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("upstream error for {url}: {e}");
                let failed = CaptureRecord { status: 502, ..base };
                self.state.dispatch_record(failed);
                return text_response(StatusCode::BAD_GATEWAY, "Furtex: upstream error", None);
            }
        };

        let (parts, body) = resp.into_parts();
        let resp_headers: Vec<(String, String)> = parts
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let resp_ct = header_text(&resp_headers, "content-type").unwrap_or_default();
        let resp_enc = header_text(&resp_headers, "content-encoding");
        let resp_is_text = util::is_text_content_type(&resp_ct);
        let status = parts.status.as_u16();
        let resp_version = format!("{:?}", parts.version);
        let is_static = util::is_static_resource(&resp_ct, &path);
        let content_type = if resp_ct.is_empty() { None } else { Some(resp_ct.clone()) };

        let (tee, acc, done) = Tee::new(body, raw_cap);
        let mut response = Response::builder().status(parts.status);
        for (k, v) in &resp_headers {
            let lower = k.to_ascii_lowercase();
            if HOP_BY_HOP.contains(&lower.as_str()) || lower == "content-length" {
                continue;
            }
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                response = response.header(name, value);
            }
        }
        let response = response
            .body(PBody::Tee(tee))
            .unwrap_or_else(|_| Response::new(PBody::Empty));

        let state = self.state.clone();
        let cap = cfg.capture.text_body_bytes;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(600), done).await;
            let (total, raw, raw_capped) = {
                let acc = acc.lock().unwrap();
                (acc.total, acc.raw.clone(), acc.raw_capped)
            };
            let (resp_body, resp_truncated) = if resp_is_text && !raw.is_empty() {
                process_body(&raw, resp_enc.as_deref(), cap, raw_capped)
            } else {
                (None, false)
            };
            let record = CaptureRecord {
                status,
                resp_headers,
                resp_body,
                resp_body_truncated: resp_truncated,
                latency_ms: started.elapsed().as_millis() as u64,
                content_type: content_type.clone(),
                is_static,
                resp_body_kind: Some(if resp_is_text { "text".into() } else { "binary".into() }),
                resp_body_size: total,
                resp_body_mime: content_type,
                http_version: base.http_version.clone(),
                ..base
            };
            let _ = resp_version;
            state.dispatch_record(record);
        });
        response
    }

    fn denied_record(&self, req: &Request<Incoming>, url: &str, rule: Option<String>) -> CaptureRecord {
        denied_capture(
            req.method().as_str(),
            url,
            req.headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect(),
            Some(format!("{:?}", req.version())),
            rule,
        )
    }
}

/// Build the 403 record written for a request blocked by a deny rule (§6.4).
pub fn denied_capture(
    method: &str,
    url: &str,
    headers: Vec<(String, String)>,
    http_version: Option<String>,
    rule: Option<String>,
) -> CaptureRecord {
    let (_, authority, path, query) = util::split_url(url).unwrap_or(("http", "", "/", None));
    CaptureRecord {
        id: 0,
        ts: util::now_ms(),
        method: method.to_string(),
        url: url.to_string(),
        host: authority.to_string(),
        path: path.to_string(),
        query: query.map(|q| q.to_string()),
        req_headers: headers,
        status: 403,
        denied: rule,
        skipped_deny: false,
        http_version,
        ..Default::default()
    }
}

fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    let host = util::host_only(authority).to_string();
    let port = authority
        .rsplit_once(':')
        .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(default_port);
    (host, port)
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
        }
    }
}

/// Decompress (when needed) and cap a captured body for storage.
pub fn process_body(
    raw: &[u8],
    content_encoding: Option<&str>,
    cap: usize,
    raw_capped: bool,
) -> (Option<String>, bool) {
    use std::io::Read;
    let encoding = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let mut reader: Box<dyn Read> = match encoding.as_str() {
        "gzip" | "x-gzip" => Box::new(flate2::read::GzDecoder::new(raw)),
        "deflate" => Box::new(flate2::read::ZlibDecoder::new(raw)),
        "br" => Box::new(brotli::Decompressor::new(raw, 4096)),
        _ => Box::new(raw),
    };
    let mut out: Vec<u8> = Vec::with_capacity(cap.min(8192));
    let mut buf = [0u8; 8192];
    let mut truncated = raw_capped;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > cap {
                    out.extend_from_slice(&buf[..cap - out.len()]);
                    truncated = true;
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => {
                truncated = true;
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&out).to_string();
    let mut end = text.len();
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (Some(text[..end].to_string()), truncated)
}

impl AppState {
    /// Send a finished record to the analysis worker without blocking.
    pub fn dispatch_record(&self, mut record: CaptureRecord) {
        if record.id == 0 {
            record.id = self.next_id("capture");
        }
        if self.capture_tx.try_send(record).is_err() {
            self.count_dropped();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection() {
        assert!(is_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_loopback("127.5.6.7".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback("10.0.0.1".parse().unwrap()));
        assert!(!is_loopback("::ffff:10.0.0.1".parse().unwrap()));
        assert_eq!(
            split_authority("example.com:443", 80),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            split_authority("example.com", 8080),
            ("example.com".to_string(), 8080)
        );
    }

    #[test]
    fn denied_record_is_403_with_rule() {
        let rec = denied_capture(
            "GET",
            "https://blocked.test/secret?a=1",
            Vec::new(),
            Some("HTTP/1.1".to_string()),
            Some("deny-x".to_string()),
        );
        assert_eq!(rec.status, 403);
        assert_eq!(rec.denied.as_deref(), Some("deny-x"));
        assert_eq!(rec.host, "blocked.test");
        assert_eq!(rec.path, "/secret");
        assert!(rec.resp_body.is_none(), "denied records carry no body");
        assert_eq!(rec.resp_body_size, 0);
    }

    #[test]
    fn gzip_body_is_decoded_and_capped() {
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&b"a".repeat(10_000)).unwrap();
        let gz = enc.finish().unwrap();
        let (body, truncated) = process_body(&gz, Some("gzip"), 100, false);
        assert_eq!(body.unwrap().len(), 100);
        assert!(truncated);
        let (body, truncated) = process_body(b"hello", None, 100, false);
        assert_eq!(body.unwrap(), "hello");
        assert!(!truncated);
    }
}
