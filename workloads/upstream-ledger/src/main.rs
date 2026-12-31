use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use bytes::Bytes;
use clap::Parser;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(
    name = "upstream-ledger",
    about = "Protected upstream ledger verifying secret + monotonic X-Cordon-Epoch (HTTP or rustls HTTPS)"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    #[arg(long, env = "LEDGER_SECRET", default_value = "SENTINEL_CORDON_DEFAULT")]
    secret: String,
    /// Optional PEM certificate chain for native rustls HTTPS mode.
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// Optional PEM private key for native rustls HTTPS mode.
    #[arg(long)]
    tls_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub workload: String,
    pub machine_id: String,
    pub epoch: u64,
    pub req_id: String,
    pub payload: String,
}

#[derive(Debug, Default, Serialize)]
pub struct LedgerState {
    pub highest_epoch: HashMap<String, u64>,
    pub entries: Vec<LedgerEntry>,
    pub stale_rejections: u64,
    pub auth_rejections: u64,
}

#[allow(deprecated)]
fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("opening TLS cert {}", cert_path.display()))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<std::result::Result<_, _>>()
        .context("parsing TLS cert PEM")?;

    let key_file =
        File::open(key_path).with_context(|| format!("opening TLS key {}", key_path.display()))?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .context("parsing TLS key PEM")?
        .context("no private key found in PEM")?;

    let cfg = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring rustls protocol versions")?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .context("building rustls ServerConfig")?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let expected_auth = format!("Bearer {}", args.secret);
    let state = Arc::new(Mutex::new(LedgerState::default()));
    let tls_acceptor = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(load_tls_acceptor(cert, key)?),
        (None, None) => None,
        _ => anyhow::bail!("must provide both --tls-cert and --tls-key for HTTPS mode"),
    };

    let listener = TcpListener::bind(args.listen).await?;
    let proto = if tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };
    println!("upstream-ledger listening on {proto}://{}", args.listen);

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        let expected_auth = expected_auth.clone();
        let tls_acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                let expected_auth = expected_auth.clone();
                async move { Ok::<_, Infallible>(handle(req, &state, &expected_auth).await) }
            });
            if let Some(acceptor) = tls_acceptor {
                if let Ok(tls_stream) = acceptor.accept(stream).await {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tls_stream), svc)
                        .await;
                }
            } else {
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });
    }
}

async fn handle(
    req: Request<Incoming>,
    state: &Arc<Mutex<LedgerState>>,
    expected_auth: &str,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    if method == Method::GET && path == "/healthz" {
        return json_resp(StatusCode::OK, &serde_json::json!({"ok": true}));
    }

    if method == Method::GET && path == "/ledger" {
        let st = state.lock().unwrap();
        return json_resp(StatusCode::OK, &*st);
    }

    if method == Method::POST && path == "/fence" {
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != expected_auth {
            state.lock().unwrap().auth_rejections += 1;
            return json_resp(
                StatusCode::UNAUTHORIZED,
                &serde_json::json!({"error": "invalid-secret"}),
            );
        }
        let workload = req
            .headers()
            .get("x-cordon-workload")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("default")
            .to_owned();
        let epoch: u64 = req
            .headers()
            .get("x-cordon-epoch")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut st = state.lock().unwrap();
        let highest = *st.highest_epoch.get(&workload).unwrap_or(&0);
        if epoch > highest {
            st.highest_epoch.insert(workload.clone(), epoch);
        }
        let effective = *st.highest_epoch.get(&workload).unwrap_or(&0);
        return json_resp(
            StatusCode::OK,
            &serde_json::json!({"ok": true, "workload": workload, "highest_epoch": effective}),
        );
    }

    if method == Method::POST && path == "/write" {
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != expected_auth {
            state.lock().unwrap().auth_rejections += 1;
            return json_resp(
                StatusCode::UNAUTHORIZED,
                &serde_json::json!({"error": "invalid-secret"}),
            );
        }

        let workload = req
            .headers()
            .get("x-cordon-workload")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("default")
            .to_owned();
        let machine_id = req
            .headers()
            .get("x-cordon-machine")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();
        let req_id = req
            .headers()
            .get("x-cordon-req-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let epoch: u64 = req
            .headers()
            .get("x-cordon-epoch")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
            .unwrap_or_default();

        let mut st = state.lock().unwrap();
        let highest = *st.highest_epoch.get(&workload).unwrap_or(&0);
        if epoch < highest {
            st.stale_rejections += 1;
            return json_resp(
                StatusCode::CONFLICT,
                &serde_json::json!({
                    "error": "monotonic-epoch-violation",
                    "received_epoch": epoch,
                    "highest_epoch": highest,
                }),
            );
        }
        if epoch > highest {
            st.highest_epoch.insert(workload.clone(), epoch);
        }
        let seq = (st.entries.len() as u64) + 1;
        let entry = LedgerEntry {
            seq,
            workload,
            machine_id,
            epoch,
            req_id,
            payload: body,
        };
        st.entries.push(entry.clone());
        return json_resp(StatusCode::OK, &entry);
    }

    json_resp(
        StatusCode::NOT_FOUND,
        &serde_json::json!({"error": "not-found"}),
    )
}

fn json_resp<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}
