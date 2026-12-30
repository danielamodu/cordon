use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use bytes::Bytes;
use clap::Parser;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar, SecretKey, U256};
use rand::rngs::OsRng;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha12Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "ecdsa-signer",
    about = "secp256k1 ECDSA signing service demonstrating userspace ChaCha12 CSPRNG fork nonce-reuse vs Cordon SIGHUP reseed"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8081")]
    listen: SocketAddr,
}

#[derive(Serialize, Deserialize)]
struct SignReq {
    message: String,
}

#[derive(Serialize, Deserialize)]
struct SignResp {
    r: String,
    s: String,
    z: String,
    pubkey: String,
    reseeded: bool,
}

struct SignerState {
    secret_scalar: Scalar,
    pubkey_hex: String,
    /// Mirrors Rust `rand::thread_rng()` (`ChaCha12Rng` seeded from `OsRng` at startup).
    /// Buffers userspace keystream in VM RAM — across a Virtax VM fork (same PID),
    /// two forks draw the exact same nonce `k` unless reseeded on `SIGHUP` by `cordon-agent`!
    rng: Mutex<ChaCha12Rng>,
    reseed_requested: AtomicBool,
}

impl SignerState {
    fn new() -> Self {
        let sk = SecretKey::random(&mut OsRng);
        let secret_scalar = *sk.to_nonzero_scalar();
        let pubkey = (ProjectivePoint::GENERATOR * secret_scalar)
            .to_encoded_point(true);
        let pubkey_hex = hex::encode(pubkey.as_bytes());
        let rng = ChaCha12Rng::from_rng(OsRng).expect("OsRng seed");
        Self {
            secret_scalar,
            pubkey_hex,
            rng: Mutex::new(rng),
            reseed_requested: AtomicBool::new(false),
        }
    }

    fn sign(&self, message: &[u8]) -> SignResp {
        let mut rng = self.rng.lock().unwrap();
        let reseeded = self.reseed_requested.swap(false, Ordering::AcqRel);
        if reseeded {
            *rng = ChaCha12Rng::from_rng(OsRng).expect("OsRng reseed");
        }

        // Hash message to scalar z
        let digest = Sha256::digest(message);
        let z = <Scalar as Reduce<U256>>::reduce_bytes(&digest);

        // Draw non-zero nonce k from userspace ChaCha12Rng
        let k = loop {
            let mut k_bytes = [0u8; 32];
            rng.fill_bytes(&mut k_bytes);
            let cand = <Scalar as Reduce<U256>>::reduce_bytes(&k_bytes.into());
            if !bool::from(cand.is_zero()) {
                break cand;
            }
        };

        // R = k * G; r = R.x mod n
        let r_point = (ProjectivePoint::GENERATOR * k).to_encoded_point(false);
        let r_x = r_point.x().expect("non-identity point");
        let r = <Scalar as Reduce<U256>>::reduce_bytes(r_x);

        // s = k^-1 * (z + r * d) mod n
        let k_inv = k.invert().unwrap();
        let s = k_inv * (z + r * self.secret_scalar);

        SignResp {
            r: hex::encode(r.to_bytes()),
            s: hex::encode(s.to_bytes()),
            z: hex::encode(z.to_bytes()),
            pubkey: self.pubkey_hex.clone(),
            reseeded,
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    let state = Arc::new(SignerState::new());

    // On Unix, listen for SIGHUP from cordon-agent's post-fork hygiene hook to reseed ChaCha12Rng from OsRng!
    #[cfg(unix)]
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    st.reseed_requested.store(true, Ordering::Release);
                    eprintln!("ecdsa-signer: SIGHUP received — queued CSPRNG reseed from OsRng");
                }
            }
        });
    }

    let listener = TcpListener::bind(args.listen).await?;
    println!(
        "ecdsa-signer listening on {} (pubkey={})",
        args.listen, state.pubkey_hex
    );

    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let st = Arc::clone(&st);
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_owned();
                    if method == Method::GET && path == "/pubkey" {
                        let body = serde_json::to_vec(
                            &serde_json::json!({ "pubkey": st.pubkey_hex }),
                        )
                        .unwrap();
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        );
                    }
                    if method == Method::POST && path == "/sign" {
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let msg = serde_json::from_slice::<SignReq>(&bytes)
                            .map(|r| r.message.into_bytes())
                            .unwrap_or_else(|_| bytes.to_vec());
                        let sig = st.sign(&msg);
                        let body = serde_json::to_vec(&sig).unwrap();
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        );
                    }
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}
