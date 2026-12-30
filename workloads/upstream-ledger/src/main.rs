use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use bytes::Bytes;
use clap::Parser;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "upstream-ledger", about = "Protected upstream ledger verifying secret + monotonic X-Cordon-Epoch")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    #[arg(long, env = "LEDGER_SECRET", default_value = "SENTINEL_CORDON_DEFAULT")]
    secret: String,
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

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let expected_auth = format!("Bearer {}", args.secret);
    let state = Arc::new(Mutex::new(LedgerState::default()));
    let listener = TcpListener::bind(args.listen).await?;
    println!("upstream-ledger listening on {}", args.listen);

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        let expected_auth = expected_auth.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                let expected_auth = expected_auth.clone();
                async move { Ok::<_, Infallible>(handle(req, &state, &expected_auth).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(true)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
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

    json_resp(StatusCode::NOT_FOUND, &serde_json::json!({"error": "not-found"}))
}

fn json_resp<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}
