use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use cordon_proto::cordon::guest::{InspectRequest, InspectResponse};
use cordon_proto::virtax::cluster::hosted_call_request;
use cordon_proto::virtax::cluster::hosted_client::HostedClient;
use cordon_proto::virtax::cluster::{
    HostedCallRequest, HostedCallStart, HostedChunk, Placed, WhoIsRequest,
};
use cordon_proto::{AttestRequest, AttestResponse, WhoAmIResponse};
use futures::StreamExt;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::RwLock as AsyncRwLock;
use tokio_util::sync::CancellationToken;
use tonic::transport::Channel;

use crate::audit::{AuditEvent, AuditLogger};
use crate::config::HostConfig;
use crate::store::{workload_of, AuthDecision, FenceTarget, Store, StoreError};

#[derive(Clone)]
pub struct HostApp {
    pub store: Store,
    pub config: Arc<HostConfig>,
    pub worker: HostedClient<Channel>,
    pub http_client: reqwest::Client,
    pub audit: AuditLogger,
    workload_locks: Arc<RwLock<HashMap<String, Arc<AsyncRwLock<()>>>>>,
    epoch_tokens: Arc<RwLock<HashMap<(String, u64), CancellationToken>>>,
    /// Strictly `false` in production; enabled only in local unit/integration tests on loopback.
    pub allow_test_peer_header: bool,
}

impl HostApp {
    pub fn new(
        store: Store,
        config: HostConfig,
        worker: HostedClient<Channel>,
        audit: AuditLogger,
        allow_test_peer_header: bool,
    ) -> Result<Self> {
        let mut client_builder = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.upstream_timeout_ms))
            .pool_idle_timeout(Duration::from_secs(30));
        if let Some(ca_path) = &config.ca_cert_pem {
            let pem = std::fs::read(ca_path)
                .with_context(|| format!("reading custom CA PEM {ca_path}"))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .with_context(|| format!("parsing custom CA PEM {ca_path}"))?;
            client_builder = client_builder.add_root_certificate(cert);
        }
        let http_client = client_builder
            .build()
            .context("building upstream reqwest rustls client")?;

        Ok(Self {
            store,
            config: Arc::new(config),
            worker,
            http_client,
            audit,
            workload_locks: Arc::new(RwLock::new(HashMap::new())),
            epoch_tokens: Arc::new(RwLock::new(HashMap::new())),
            allow_test_peer_header,
        })
    }

    fn workload_lock(&self, workload_id: &str) -> Arc<AsyncRwLock<()>> {
        if let Some(l) = self.workload_locks.read().unwrap().get(workload_id) {
            return Arc::clone(l);
        }
        let mut map = self.workload_locks.write().unwrap();
        Arc::clone(
            map.entry(workload_id.to_owned())
                .or_insert_with(|| Arc::new(AsyncRwLock::new(()))),
        )
    }

    fn epoch_token(&self, workload_id: &str, epoch: u64) -> CancellationToken {
        let key = (workload_id.to_owned(), epoch);
        if let Some(t) = self.epoch_tokens.read().unwrap().get(&key) {
            return t.clone();
        }
        let mut map = self.epoch_tokens.write().unwrap();
        map.entry(key).or_default().clone()
    }

    fn cancel_epoch(&self, workload_id: &str, epoch: u64) {
        let key = (workload_id.to_owned(), epoch);
        // Keep the cancelled token in the map so no racing request for the same stale epoch
        // can ever mint a fresh uncanceled token!
        let mut map = self.epoch_tokens.write().unwrap();
        map.entry(key).or_default().cancel();
    }

    fn reset_epoch_token(&self, workload_id: &str, epoch: u64) {
        // Restore a fresh token if a validated transition unexpectedly errored before committing,
        // so a failed promotion can never poison an active workload.
        let mut map = self.epoch_tokens.write().unwrap();
        map.remove(&(workload_id.to_owned(), epoch));
    }

    fn configured_fence_targets(&self) -> Vec<FenceTarget> {
        let mut targets: Vec<FenceTarget> = self
            .config
            .routes
            .iter()
            .filter_map(|(name, r)| {
                if r.fenced {
                    r.fence_url.as_ref().map(|url| FenceTarget {
                        route_name: name.clone(),
                        fence_url: url.clone(),
                    })
                } else {
                    None
                }
            })
            .collect();
        targets.sort();
        targets
    }

    /// Push monotonic `(workload_id, required_epoch)` to every required `FenceTarget` in
    /// deterministic order. Fails closed if any required target is missing, renamed, or changed
    /// in the active configuration (newly added endpoints cannot substitute for original targets).
    ///
    /// # Strict Response Contract
    /// A target acknowledgement is accepted ONLY if:
    /// - HTTP 204 No Content with an empty body, OR
    /// - HTTP 2xx with valid JSON containing BOTH `"workload"` (`== workload_id`) AND
    ///   `"highest_epoch"` (`>= required_epoch`).
    async fn notify_downstream_targets(
        &self,
        workload_id: &str,
        required_epoch: u64,
        required_targets: &[FenceTarget],
    ) -> std::result::Result<(), Vec<String>> {
        if required_targets.is_empty() {
            return Err(vec![
                "pending fence has empty required_targets; explicit admin retirement required"
                    .to_owned(),
            ]);
        }

        let mut sorted_targets: Vec<&FenceTarget> = required_targets.iter().collect();
        sorted_targets.sort();

        let timeout = Duration::from_millis(self.config.upstream_timeout_ms);
        let mut failures = Vec::new();

        for target in sorted_targets {
            let route_name = &target.route_name;
            let Some(route) = self.config.routes.get(route_name) else {
                failures.push(format!(
                    "{route_name}: required fence target missing from active configuration (config drift)"
                ));
                continue;
            };
            if !route.fenced || route.fence_url.as_deref() != Some(target.fence_url.as_str()) {
                failures.push(format!(
                    "{route_name}: required fence_url changed or unfenced in active configuration (config drift)"
                ));
                continue;
            }

            let mut req = self
                .http_client
                .post(&target.fence_url)
                .timeout(timeout)
                .header("x-cordon-workload", workload_id)
                .header("x-cordon-epoch", required_epoch.to_string());
            match (&route.secret_header, &route.secret_env) {
                (Some(hdr), Some(env_name)) => match std::env::var(env_name) {
                    Ok(secret) => {
                        let prefix = route.secret_prefix.as_deref().unwrap_or("");
                        req = req.header(hdr, format!("{prefix}{secret}"));
                    }
                    Err(_) => {
                        failures.push(format!("{route_name}: missing host secret env {env_name}"));
                        continue;
                    }
                },
                (None, None) => {}
                _ => {
                    failures.push(format!("{route_name}: misconfigured secret header/env"));
                    continue;
                }
            }

            let resp = match tokio::time::timeout(timeout, req.send()).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    let kind = if e.is_timeout() {
                        "timeout"
                    } else if e.is_connect() {
                        "connect-error"
                    } else {
                        "transport-error"
                    };
                    failures.push(format!("{route_name}: {kind}"));
                    continue;
                }
                Err(_) => {
                    failures.push(format!("{route_name}: timeout"));
                    continue;
                }
            };

            let status = resp.status();
            if !status.is_success() {
                failures.push(format!("{route_name}: HTTP {}", status.as_u16()));
                continue;
            }

            let body = match tokio::time::timeout(timeout, resp.bytes()).await {
                Ok(Ok(b)) => b,
                Ok(Err(_)) => {
                    failures.push(format!("{route_name}: response-body-read-error"));
                    continue;
                }
                Err(_) => {
                    failures.push(format!("{route_name}: response-body-timeout"));
                    continue;
                }
            };

            // Explicit acknowledgement contract:
            // 1. HTTP 204 No Content with empty body is valid.
            // 2. Otherwise body MUST be valid JSON containing matching `workload` AND `highest_epoch >= required_epoch`.
            if status == StatusCode::NO_CONTENT && body.is_empty() {
                continue;
            }
            if body.is_empty() {
                failures.push(format!(
                    "{route_name}: empty body on HTTP {} (use 204 No Content or JSON ack with workload & highest_epoch)",
                    status.as_u16()
                ));
                continue;
            }
            let json = match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(v) => v,
                Err(_) => {
                    failures.push(format!(
                        "{route_name}: malformed non-JSON fence acknowledgement body"
                    ));
                    continue;
                }
            };
            match json.get("workload").and_then(|v| v.as_str()) {
                Some(wl) if wl == workload_id => {}
                Some(wl) => {
                    failures.push(format!(
                        "{route_name}: workload mismatch (expected '{workload_id}', got '{wl}')"
                    ));
                    continue;
                }
                None => {
                    failures.push(format!(
                        "{route_name}: incomplete JSON ack (missing 'workload' field)"
                    ));
                    continue;
                }
            }
            match json.get("highest_epoch").and_then(|v| v.as_u64()) {
                Some(eff) if eff >= required_epoch => {}
                Some(eff) => {
                    failures.push(format!(
                        "{route_name}: effective epoch {eff} < required {required_epoch}"
                    ));
                    continue;
                }
                None => {
                    failures.push(format!(
                        "{route_name}: incomplete JSON ack (missing 'highest_epoch' field)"
                    ));
                    continue;
                }
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
    }

    /// Retry and clear all durable pending downstream fences (used on host startup recovery
    /// and `POST /admin/fence-sync`). Never clears an outbox entry merely because active config
    /// omits fence URLs; every originally required target must acknowledge (or be explicitly
    /// retired via `POST /admin/fence-retire`).
    pub async fn recover_pending_fences(
        &self,
    ) -> std::result::Result<Vec<(String, u64)>, Vec<String>> {
        let pending = self.store.pending_downstream_fences();
        if pending.is_empty() {
            return Ok(vec![]);
        }
        let mut recovered = Vec::new();
        let mut all_failures = Vec::new();
        for pf in pending {
            let lock = self.workload_lock(&pf.workload_id);
            let _wg = lock.write().await;
            let Some(current) = self
                .store
                .snapshot()
                .pending_downstream_fences
                .get(&pf.workload_id)
                .cloned()
            else {
                continue;
            };
            match self
                .notify_downstream_targets(
                    &current.workload_id,
                    current.required_epoch,
                    &current.required_targets,
                )
                .await
            {
                Ok(()) => {
                    if let Err(e) = self.store.clear_pending_downstream_fence(
                        &current.workload_id,
                        current.required_epoch,
                    ) {
                        all_failures
                            .push(format!("{}: store clear failed: {e}", current.workload_id));
                    } else {
                        recovered.push((current.workload_id, current.required_epoch));
                    }
                }
                Err(fails) => {
                    for f in fails {
                        all_failures.push(format!(
                            "{}@{}: {f}",
                            current.workload_id, current.required_epoch
                        ));
                    }
                }
            }
        }
        if all_failures.is_empty() {
            Ok(recovered)
        } else {
            Err(all_failures)
        }
    }

    fn prune_epoch_tokens(&self, workload_id: &str, active_epoch: u64) {
        // Retain `active_epoch` and `active_epoch - 1` (cancelled) while pruning older epochs
        // so `epoch_tokens` stays O(workloads) rather than growing monotonically forever.
        let keep_floor = active_epoch.saturating_sub(1);
        let mut map = self.epoch_tokens.write().unwrap();
        map.retain(|(w, ep), _| w != workload_id || *ep >= keep_floor);
    }

    async fn verify_attest_via_guest_call(
        &self,
        machine_id: &str,
        claimed_mid_hash: &str,
    ) -> std::result::Result<(), String> {
        // Call back into `cordon-agent` over Virtax's privileged `Hosted/Call` channel
        // (only served by virtax-init's guest service, unreachable to arbitrary guest code).
        let start = HostedCallRequest {
            request: Some(hosted_call_request::Request::Start(HostedCallStart {
                machine: machine_id.to_owned(),
                service: self.config.guest_service_name.clone(),
                method: "/cordon.guest.Status/Inspect".to_owned(),
            })),
        };
        let payload = HostedCallRequest {
            request: Some(hosted_call_request::Request::Chunk(HostedChunk {
                bytes: InspectRequest {}.encode_to_vec(),
            })),
        };
        let mut worker = self.worker.clone();
        let mut stream = worker
            .call(futures::stream::iter(vec![start, payload]))
            .await
            .map_err(|s| format!("Hosted/Call Inspect failed: {}", s.message()))?
            .into_inner();
        let chunk = stream
            .next()
            .await
            .ok_or_else(|| "Hosted/Call Inspect returned empty stream".to_owned())?
            .map_err(|s| format!("Hosted/Call Inspect stream error: {}", s.message()))?;
        let inspect = InspectResponse::decode(chunk.bytes.as_slice())
            .map_err(|e| format!("decoding InspectResponse: {e}"))?;
        if inspect.machine_id_file_hash != claimed_mid_hash {
            return Err(format!(
                "attestation mismatch: guest claimed '{}' but cordon-agent Inspect reported '{}'",
                claimed_mid_hash, inspect.machine_id_file_hash
            ));
        }
        Ok(())
    }

    async fn resolve_caller(
        &self,
        req: &Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Placed, StatusCode> {
        let peer_ip = peer.ip().to_canonical();
        let caller_ip = if self.allow_test_peer_header && peer_ip.is_loopback() {
            req.headers()
                .get("x-cordon-test-peer")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| peer_ip.to_string())
        } else {
            peer_ip.to_string()
        };

        let mut worker = self.worker.clone();
        match worker.who_is(WhoIsRequest { address: caller_ip }).await {
            Ok(resp) => Ok(resp.into_inner()),
            Err(_) => Err(StatusCode::FORBIDDEN),
        }
    }

    pub async fn handle_data_request(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Response<Full<Bytes>> {
        let started = Instant::now();
        let req_id = uuid::Uuid::new_v4().to_string();
        let path = req.uri().path().to_owned();
        let method = req.method().clone();

        if path == "/healthz" {
            return json_response(StatusCode::OK, &serde_json::json!({"ok": true}), false);
        }

        let placed = match self.resolve_caller(&req, peer).await {
            Ok(p) => p,
            Err(code) => {
                return error_response(
                    code,
                    "unknown-caller",
                    "worker WhoIs did not recognize caller IP",
                    true,
                );
            }
        };

        if method == Method::GET && path == "/v1/whoami" {
            let inc = match self
                .store
                .register_or_get(&placed, self.config.require_attest)
            {
                Ok(i) => i,
                Err(e) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "store-error",
                        &e.to_string(),
                        false,
                    )
                }
            };
            let body = WhoAmIResponse {
                machine_id: inc.machine_id,
                from_point: inc.from_point,
                workload: inc.workload_id,
                state: inc.state.as_str().to_owned(),
            };
            return json_response(StatusCode::OK, &body, false);
        }

        if method == Method::POST && path == "/v1/attest" {
            let body_bytes = match read_limited_body(req.into_body(), 1024 * 1024).await {
                Ok(b) => b,
                Err(code) => {
                    return error_response(
                        code,
                        "bad-body",
                        "invalid or oversized attest body",
                        false,
                    )
                }
            };
            let attest_req: AttestRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        &e.to_string(),
                        false,
                    )
                }
            };
            // Validate 32-char lowercase hex machine-id hash (rejects trivial forged payloads like "deadbeef").
            let mid_ok = attest_req.new_machine_id_hash.len() == 32
                && attest_req
                    .new_machine_id_hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit());
            if !mid_ok {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid-machine-id-hash",
                    "new_machine_id_hash must be a 32-character hex string",
                    true,
                );
            }
            // Reject duplicate machine-id hashes already attested by another incarnation in the same workload.
            {
                let wl = workload_of(&placed);
                let snap = self.store.snapshot();
                for (other_id, other_inc) in &snap.incarnations {
                    if other_id != &placed.id && other_inc.workload_id == wl {
                        if let Some(hj) = &other_inc.hygiene_json {
                            if hj.contains(&attest_req.new_machine_id_hash) {
                                return error_response(
                                    StatusCode::FORBIDDEN,
                                    "duplicate-machine-id-hash",
                                    "machine-id hash collides with another incarnation in this workload",
                                    true,
                                );
                            }
                        }
                    }
                }
            }
            // D15: Verify attestation by calling back into `cordon-agent` via Virtax's privileged `Hosted/Call`!
            if self.config.verify_guest_call {
                if let Err(reason) = self
                    .verify_attest_via_guest_call(&placed.id, &attest_req.new_machine_id_hash)
                    .await
                {
                    return error_response(
                        StatusCode::FORBIDDEN,
                        "attestation-verification-failed",
                        &reason,
                        true,
                    );
                }
            }
            let hygiene_json =
                serde_json::to_string(&attest_req).unwrap_or_else(|_| "{}".to_owned());
            // If AutoPromote policy is active, pre-validate that this incarnation is NOT already
            // terminal (FENCED/REVOKED), acquire the workload drain barrier first, and cancel the
            // old epoch ONLY if `store.attest()` commits a promotion (never poison active parent!).
            let (auto_promote_guard, auto_promote_wl, auto_promote_old_ep) =
                if self.config.on_fork == crate::config::OnForkPolicy::AutoPromote {
                    let wl = workload_of(&placed);
                    let snap = self.store.snapshot();
                    if let Some(existing) = snap.incarnations.get(&placed.id) {
                        if matches!(
                            existing.state,
                            crate::store::IncarnationState::Revoked
                                | crate::store::IncarnationState::Fenced
                        ) {
                            return error_response(
                                StatusCode::FORBIDDEN,
                                "terminal-state",
                                &format!(
                                    "incarnation {} is {} and cannot attest",
                                    existing.machine_id,
                                    existing.state.as_str()
                                ),
                                true,
                            );
                        }
                    }
                    let old_ep = snap.workloads.get(&wl).map(|w| w.active_epoch).unwrap_or(0);
                    let already_active = snap
                        .incarnations
                        .get(&placed.id)
                        .map(|i| i.state == crate::store::IncarnationState::Active)
                        .unwrap_or(false);
                    let cancel_handle = if old_ep > 0 && !already_active {
                        let app_clone = self.clone();
                        let wl_clone = wl.clone();
                        let drain_ms = self.config.promote_drain_ms;
                        Some(tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(drain_ms)).await;
                            app_clone.cancel_epoch(&wl_clone, old_ep);
                        }))
                    } else {
                        None
                    };
                    let lock = self.workload_lock(&wl);
                    let wg = lock.write_owned().await;
                    if let Some(h) = cancel_handle {
                        h.abort();
                    }
                    (Some(wg), Some(wl), if already_active { 0 } else { old_ep })
                } else {
                    (None, None, 0)
                };
            let fence_targets = self.configured_fence_targets();
            match self.store.attest_with_fence_outbox(
                &placed,
                &hygiene_json,
                self.config.on_fork,
                &fence_targets,
            ) {
                Ok(inc) => {
                    let mut downstream_err: Option<Vec<String>> = None;
                    if let Some(wl) = auto_promote_wl.as_deref() {
                        if auto_promote_old_ep > 0 && inc.epoch > auto_promote_old_ep {
                            self.cancel_epoch(wl, auto_promote_old_ep);
                            if let Some(pending) = self
                                .store
                                .snapshot()
                                .pending_downstream_fences
                                .get(&inc.workload_id)
                                .cloned()
                            {
                                // Keep `auto_promote_guard` HELD until downstream fencing resolves!
                                match self
                                    .notify_downstream_targets(
                                        &pending.workload_id,
                                        pending.required_epoch,
                                        &pending.required_targets,
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        if let Err(e) = self.store.clear_pending_downstream_fence(
                                            &pending.workload_id,
                                            pending.required_epoch,
                                        ) {
                                            downstream_err =
                                                Some(vec![format!("clear outbox failed: {e}")]);
                                        }
                                    }
                                    Err(fails) => {
                                        downstream_err = Some(fails);
                                    }
                                }
                            }
                        }
                    }
                    drop(auto_promote_guard);
                    if inc.epoch > 0 {
                        self.prune_epoch_tokens(&inc.workload_id, inc.epoch);
                    }
                    if let Some(fails) = downstream_err {
                        return error_response(
                            StatusCode::BAD_GATEWAY,
                            "downstream-fence-failed",
                            &format!(
                                "attestation committed epoch {} but downstream fencing failed (workload blocked until fence-sync): {}",
                                inc.epoch,
                                fails.join("; ")
                            ),
                            true,
                        );
                    }
                    if let Err(e) = self.audit.record(AuditEvent {
                        ts_ms: AuditEvent::now_ms(),
                        req_id,
                        machine_id: inc.machine_id.clone(),
                        from_point: inc.from_point.clone(),
                        workload_id: inc.workload_id.clone(),
                        epoch: inc.epoch,
                        route: "/v1/attest".to_owned(),
                        decision: format!("ATTESTED_{}", inc.state.as_str()),
                        status: 200,
                        latency_us: started.elapsed().as_micros() as u64,
                    }) {
                        tracing::warn!(error = %e, "failed to enqueue attest audit event");
                    }
                    if let Err(e) = self.audit.flush().await {
                        tracing::warn!(error = %e, "failed to flush attest audit log");
                    }
                    let resp = AttestResponse {
                        machine_id: inc.machine_id,
                        workload: inc.workload_id,
                        epoch: inc.epoch,
                        state: inc.state.as_str().to_owned(),
                    };
                    return json_response(StatusCode::OK, &resp, false);
                }
                Err(StoreError::TerminalState(id, st)) => {
                    if let Some(wl) = auto_promote_wl.as_deref() {
                        if auto_promote_old_ep > 0 {
                            self.reset_epoch_token(wl, auto_promote_old_ep);
                        }
                    }
                    drop(auto_promote_guard);
                    return error_response(
                        StatusCode::FORBIDDEN,
                        "terminal-state",
                        &format!("incarnation {id} is {st} and cannot attest"),
                        true,
                    );
                }
                Err(e) => {
                    if let Some(wl) = auto_promote_wl.as_deref() {
                        if auto_promote_old_ep > 0 {
                            self.reset_epoch_token(wl, auto_promote_old_ep);
                        }
                    }
                    drop(auto_promote_guard);
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "attest-error",
                        &e.to_string(),
                        false,
                    );
                }
            }
        }

        if let Some(rest) = path.strip_prefix("/proxy/") {
            return self.handle_proxy(req, placed, rest, req_id, started).await;
        }

        error_response(
            StatusCode::NOT_FOUND,
            "not-found",
            "unknown endpoint",
            false,
        )
    }

    async fn handle_proxy(
        &self,
        req: Request<Incoming>,
        placed: Placed,
        proxy_rest: &str,
        req_id: String,
        started: Instant,
    ) -> Response<Full<Bytes>> {
        let (route_name, upstream_suffix) = match proxy_rest.split_once('/') {
            Some((r, tail)) => (r, format!("/{tail}")),
            None => (proxy_rest, String::new()),
        };

        let Some(route) = self.config.routes.get(route_name) else {
            return error_response(
                StatusCode::NOT_FOUND,
                "unknown-route",
                &format!("no configured route '{route_name}'"),
                false,
            );
        };

        let inc = match self
            .store
            .register_or_get(&placed, self.config.require_attest)
        {
            Ok(i) => i,
            Err(e) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "store-error",
                    &e.to_string(),
                    false,
                )
            }
        };

        // Check label policy if configured.
        if let Some(req_labels) = &route.require_label {
            for (k, v) in req_labels {
                if placed.labels.get(k) != Some(v) {
                    if let Err(e) = self.audit.record(AuditEvent {
                        ts_ms: AuditEvent::now_ms(),
                        req_id,
                        machine_id: inc.machine_id,
                        from_point: inc.from_point,
                        workload_id: inc.workload_id,
                        epoch: inc.epoch,
                        route: route_name.to_owned(),
                        decision: "POLICY_LABEL_DENIED".to_owned(),
                        status: 403,
                        latency_us: started.elapsed().as_micros() as u64,
                    }) {
                        tracing::warn!(error = %e, "failed to enqueue label-denied audit event");
                    }
                    return error_response(
                        StatusCode::FORBIDDEN,
                        "label-denied",
                        "label policy mismatch",
                        true,
                    );
                }
            }
        }

        // Fast-path rejection BEFORE reading body or acquiring workload RwLock.
        let pre_decision = self.store.authorize_request(&inc.machine_id, route.fenced);
        if let Some(rej) = self.reject_if_denied(&pre_decision, &inc, route_name, &req_id, started)
        {
            return rej;
        }

        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let target_url = format!(
            "{}{}{}",
            route.upstream.trim_end_matches('/'),
            upstream_suffix,
            query
        );
        let method = req.method().clone();
        let incoming_headers = req.headers().clone();

        // Read and bound the request body with an explicit timeout BEFORE acquiring the workload
        // RwLock read guard, so a slow/stalled guest body can never starve promote() or revoke()!
        let body_timeout = Duration::from_millis(self.config.upstream_timeout_ms);
        let body_bytes = match tokio::time::timeout(
            body_timeout,
            read_limited_body(req.into_body(), self.config.max_body_bytes),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(code)) => {
                return error_response(
                    code,
                    "body-limit",
                    "request body read failed or exceeded limit",
                    false,
                );
            }
            Err(_) => {
                return error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    "body-timeout",
                    "request body read timed out",
                    true,
                );
            }
        };

        let workload_id = workload_of(&placed);
        let lock = self.workload_lock(&workload_id);
        let _read_guard = if route.fenced {
            Some(lock.read().await)
        } else {
            None
        };

        // Re-check authorization UNDER the per-workload RwLock read guard (linearizability barrier!).
        let decision = self.store.authorize_request(&inc.machine_id, route.fenced);
        let epoch = match &decision {
            AuthDecision::Allowed { epoch, .. } => *epoch,
            _ => {
                return self
                    .reject_if_denied(&decision, &inc, route_name, &req_id, started)
                    .unwrap();
            }
        };

        let cancel_tok = self.epoch_token(&workload_id, epoch);

        let mut out_req = self.http_client.request(method, &target_url);

        // Copy safe headers while STRIPPING Host, Authorization, Connection, and ANY guest-forged X-Cordon-*!
        for (name, value) in &incoming_headers {
            let lower = name.as_str().to_ascii_lowercase();
            if lower == "host"
                || lower == "authorization"
                || lower == "proxy-authorization"
                || lower == "connection"
                || lower == "content-length"
                || lower.starts_with("x-cordon-")
            {
                continue;
            }
            if let Some(secret_hdr) = &route.secret_header {
                if lower == secret_hdr.to_ascii_lowercase() {
                    continue;
                }
            }
            out_req = out_req.header(name, value);
        }

        // Inject host-side secret header (never disclosed to guest); fail closed if half-configured.
        match (&route.secret_header, &route.secret_env) {
            (Some(hdr), Some(env_name)) => match std::env::var(env_name) {
                Ok(secret) => {
                    let prefix = route.secret_prefix.as_deref().unwrap_or("");
                    out_req = out_req.header(hdr, format!("{prefix}{secret}"));
                }
                Err(_) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "missing-host-secret",
                        &format!("host secret env {env_name} not configured"),
                        false,
                    );
                }
            },
            (None, None) => {}
            _ => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "misconfigured-host-secret",
                    "route must specify both secret_header and secret_env or neither",
                    false,
                );
            }
        }

        // Stamp authoritative Cordon identity headers.
        out_req = out_req
            .header("x-cordon-machine", &inc.machine_id)
            .header("x-cordon-workload", &workload_id)
            .header("x-cordon-epoch", epoch.to_string())
            .header("x-cordon-req-id", &req_id)
            .body(body_bytes);

        let upstream_resp = tokio::select! {
            _ = cancel_tok.cancelled() => {
                if let Err(e) = self.audit.record(AuditEvent {
                    ts_ms: AuditEvent::now_ms(),
                    req_id,
                    machine_id: inc.machine_id,
                    from_point: inc.from_point,
                    workload_id,
                    epoch,
                    route: route_name.to_owned(),
                    decision: "CANCELLED_ON_EPOCH_TRANSITION".to_owned(),
                    status: 409,
                    latency_us: started.elapsed().as_micros() as u64,
                }) {
                    tracing::warn!(error = %e, "failed to enqueue cancel audit event");
                }
                return error_response(
                    StatusCode::CONFLICT,
                    "epoch-cancelled",
                    "in-flight request cancelled due to promotion or revocation",
                    true,
                );
            }
            res = out_req.send() => res,
        };

        match upstream_resp {
            Ok(resp) => {
                let status = resp.status();
                let resp_headers = resp.headers().clone();
                if let Some(cl) = resp.content_length() {
                    if cl as usize > self.config.max_body_bytes {
                        return error_response(
                            StatusCode::BAD_GATEWAY,
                            "upstream-too-large",
                            "upstream content-length exceeded limit",
                            false,
                        );
                    }
                }
                // Guard body streaming under the same CancellationToken so a slow-trickling
                // upstream body cannot hold the workload RwLock read guard past promote()/revoke()!
                let bytes_res = tokio::select! {
                    _ = cancel_tok.cancelled() => {
                        return error_response(
                            StatusCode::CONFLICT,
                            "epoch-cancelled",
                            "in-flight response body cancelled due to promotion or revocation",
                            true,
                        );
                    }
                    b = resp.bytes() => b,
                };
                let bytes = match bytes_res {
                    Ok(b) if b.len() <= self.config.max_body_bytes => b,
                    Ok(_) => {
                        return error_response(
                            StatusCode::BAD_GATEWAY,
                            "upstream-too-large",
                            "upstream response exceeded limit",
                            false,
                        );
                    }
                    Err(e) => {
                        return error_response(
                            StatusCode::BAD_GATEWAY,
                            "upstream-read-error",
                            &e.to_string(),
                            false,
                        );
                    }
                };
                let audit_degraded = if let Err(e) = self.audit.record(AuditEvent {
                    ts_ms: AuditEvent::now_ms(),
                    req_id: req_id.clone(),
                    machine_id: inc.machine_id,
                    from_point: inc.from_point,
                    workload_id,
                    epoch,
                    route: route_name.to_owned(),
                    decision: "ALLOWED".to_owned(),
                    status: status.as_u16(),
                    latency_us: started.elapsed().as_micros() as u64,
                }) {
                    tracing::warn!(error = %e, "failed to enqueue allowed audit event");
                    true
                } else {
                    false
                };

                let mut builder = Response::builder().status(status);
                for (name, val) in &resp_headers {
                    let lower = name.as_str().to_ascii_lowercase();
                    if lower == "transfer-encoding"
                        || lower == "connection"
                        || lower == "content-length"
                        || lower == "authorization"
                        || lower == "proxy-authorization"
                        || lower == "set-cookie"
                        || lower.starts_with("x-cordon-")
                    {
                        continue;
                    }
                    if let Some(secret_hdr) = &route.secret_header {
                        if lower == secret_hdr.to_ascii_lowercase() {
                            continue;
                        }
                    }
                    builder = builder.header(name, val);
                }
                builder = builder
                    .header("x-cordon-epoch", epoch.to_string())
                    .header("x-cordon-req-id", req_id);
                if audit_degraded {
                    builder = builder.header("x-cordon-audit-degraded", "true");
                }
                builder.body(Full::new(bytes)).unwrap()
            }
            Err(e) => {
                if let Err(e) = self.audit.record(AuditEvent {
                    ts_ms: AuditEvent::now_ms(),
                    req_id,
                    machine_id: inc.machine_id,
                    from_point: inc.from_point,
                    workload_id,
                    epoch,
                    route: route_name.to_owned(),
                    decision: "UPSTREAM_ERROR".to_owned(),
                    status: 502,
                    latency_us: started.elapsed().as_micros() as u64,
                }) {
                    tracing::warn!(error = %e, "failed to enqueue upstream-error audit event");
                }
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream-error",
                    &e.to_string(),
                    false,
                )
            }
        }
    }

    fn reject_if_denied(
        &self,
        decision: &AuthDecision,
        inc: &crate::store::Incarnation,
        route_name: &str,
        req_id: &str,
        started: Instant,
    ) -> Option<Response<Full<Bytes>>> {
        let (status, code, msg, audit_dec) = match decision {
            AuthDecision::Allowed { .. } => return None,
            AuthDecision::Quarantined => (
                StatusCode::LOCKED,
                "quarantined",
                "incarnation is QUARANTINED until post-fork hygiene attestation completes".to_owned(),
                "DENIED_QUARANTINED",
            ),
            AuthDecision::Revoked => (
                StatusCode::FORBIDDEN,
                "revoked",
                "incarnation or ancestor Point has been permanently REVOKED".to_owned(),
                "DENIED_REVOKED",
            ),
            AuthDecision::StandbyNotPromoted { active_epoch, .. } => (
                StatusCode::CONFLICT,
                "standby-not-promoted",
                format!("incarnation is STANDBY (active epoch is {active_epoch}); promote before fenced writes"),
                "DENIED_STANDBY",
            ),
            AuthDecision::StaleEpoch {
                held_epoch,
                active_epoch,
                ..
            } => (
                StatusCode::CONFLICT,
                "stale-epoch",
                format!("incarnation holds stale epoch {held_epoch}; active epoch is {active_epoch}"),
                "DENIED_STALE_EPOCH",
            ),
            AuthDecision::DownstreamFencePending { required_epoch, .. } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "downstream-fence-pending",
                format!("downstream fencing for epoch {required_epoch} is incomplete; writes are blocked until fence recovery completes"),
                "DENIED_DOWNSTREAM_FENCE_PENDING",
            ),
        };

        if let Err(e) = self.audit.record(AuditEvent {
            ts_ms: AuditEvent::now_ms(),
            req_id: req_id.to_owned(),
            machine_id: inc.machine_id.clone(),
            from_point: inc.from_point.clone(),
            workload_id: inc.workload_id.clone(),
            epoch: inc.epoch,
            route: route_name.to_owned(),
            decision: audit_dec.to_owned(),
            status: status.as_u16(),
            latency_us: started.elapsed().as_micros() as u64,
        }) {
            tracing::warn!(error = %e, "failed to enqueue denied audit event");
        }

        Some(error_response(status, code, &msg, true))
    }

    pub async fn handle_admin_request(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        if let Ok(expected_token) = std::env::var("CORDON_ADMIN_TOKEN") {
            if !expected_token.is_empty() {
                let authorized = req
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .map(|tok| tok == expected_token)
                    .unwrap_or(false);
                if !authorized {
                    return error_response(
                        StatusCode::UNAUTHORIZED,
                        "admin-unauthorized",
                        "missing or invalid CORDON_ADMIN_TOKEN bearer credential",
                        true,
                    );
                }
            }
        }
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();

        if method == Method::GET && path == "/admin/status" {
            let snap = self.store.snapshot();
            return json_response(StatusCode::OK, snap.as_ref(), false);
        }

        if method == Method::GET && path == "/admin/audit" {
            let limit = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("limit="))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100);
            let events = self.audit.recent(limit);
            return json_response(StatusCode::OK, &events, false);
        }

        if method == Method::GET && path == "/admin/audit/stats" {
            let stats = self.audit.stats_snapshot();
            return json_response(StatusCode::OK, &stats, false);
        }

        if method == Method::POST && path == "/admin/fence-sync" {
            match self.recover_pending_fences().await {
                Ok(recovered) => {
                    return json_response(
                        StatusCode::OK,
                        &serde_json::json!({"ok": true, "recovered": recovered}),
                        false,
                    );
                }
                Err(fails) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "downstream-fence-failed",
                        &fails.join("; "),
                        false,
                    );
                }
            }
        }

        if method == Method::POST && path == "/admin/fence-retire" {
            #[derive(Deserialize)]
            struct RetireReq {
                workload_id: String,
                route_name: String,
                fence_url: String,
                reason: String,
            }
            let body = match read_limited_body(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(c) => return error_response(c, "bad-body", "invalid body", false),
            };
            let parsed: RetireReq = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        &e.to_string(),
                        false,
                    );
                }
            };
            if parsed.reason.trim().is_empty() {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "missing-reason",
                    "explicit retirement requires a non-empty audit reason",
                    false,
                );
            }
            let target = FenceTarget {
                route_name: parsed.route_name.clone(),
                fence_url: parsed.fence_url.clone(),
            };
            let lock = self.workload_lock(&parsed.workload_id);
            let _wg = lock.write().await;

            // 1. Verify target is actually pending BEFORE recording any audit event.
            let target_is_pending = self
                .store
                .snapshot()
                .pending_downstream_fences
                .get(&parsed.workload_id)
                .map(|pf| pf.required_targets.contains(&target))
                .unwrap_or(false);
            if !target_is_pending {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "target-not-pending",
                    "specified target is not present in workload's pending fence outbox",
                    false,
                );
            }

            // 2. Durably persist a pre-commit retirement INTENT audit event BEFORE mutating the outbox.
            // Uses `status: 0` (pre-commit intent, never HTTP 200 before SQLite commits).
            // If audit enqueue or fsync fails, the outbox is untouched and the workload remains blocked!
            let audit_req_id = uuid::Uuid::new_v4().to_string();
            if let Err(e) = self.audit.record(AuditEvent {
                ts_ms: AuditEvent::now_ms(),
                req_id: audit_req_id.clone(),
                machine_id: "admin".to_owned(),
                from_point: None,
                workload_id: parsed.workload_id.clone(),
                epoch: 0,
                route: format!("/admin/fence-retire:{}", parsed.route_name),
                decision: format!("FENCE_RETIREMENT_INTENT:{}", parsed.reason.trim()),
                status: 0,
                latency_us: 0,
            }) {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "audit-enqueue-failed",
                    &format!("refusing fence retirement without durable audit record: {e}"),
                    false,
                );
            }
            if let Err(e) = self.audit.flush().await {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "audit-persistence-failed",
                    &format!("refusing fence retirement because audit persistence failed: {e}"),
                    false,
                );
            }

            // 3. Durable retirement intent is now synced on disk -> commit target retirement in SQLite.
            match self
                .store
                .retire_pending_fence_target(&parsed.workload_id, &target)
            {
                Ok(Some(remaining)) => {
                    if let Err(e) = self.audit.record(AuditEvent {
                        ts_ms: AuditEvent::now_ms(),
                        req_id: audit_req_id.clone(),
                        machine_id: "admin".to_owned(),
                        from_point: None,
                        workload_id: parsed.workload_id.clone(),
                        epoch: 0,
                        route: format!("/admin/fence-retire:{}", parsed.route_name),
                        decision: format!("FENCE_TARGET_RETIRED:{}", parsed.reason.trim()),
                        status: 200,
                        latency_us: 0,
                    }) {
                        tracing::warn!(error = %e, "failed to enqueue post-commit fence-retire completion event");
                    } else if let Err(e) = self.audit.flush().await {
                        tracing::warn!(error = %e, "failed to flush post-commit fence-retire completion event");
                    }
                    return json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "workload_id": parsed.workload_id,
                            "retired": target,
                            "remaining_targets": remaining,
                            "audit_req_id": audit_req_id
                        }),
                        false,
                    );
                }
                Ok(None) => {
                    return error_response(
                        StatusCode::NOT_FOUND,
                        "target-not-pending",
                        "specified target is not present in workload's pending fence outbox",
                        false,
                    );
                }
                Err(e) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "retire-error",
                        &e.to_string(),
                        false,
                    );
                }
            }
        }

        if method == Method::POST && path == "/admin/promote" {
            #[derive(Deserialize)]
            struct PromoteReq {
                machine_id: String,
            }
            let body = match read_limited_body(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(c) => return error_response(c, "bad-body", "invalid body", false),
            };
            let parsed: PromoteReq = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        &e.to_string(),
                        false,
                    )
                }
            };

            let snap = self.store.snapshot();
            let Some(inc) = snap.incarnations.get(&parsed.machine_id).cloned() else {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "machine_id not registered",
                    false,
                );
            };
            // Pre-validate candidate state BEFORE cancelling the active epoch's token!
            // Prevents a failed promotion (e.g. QUARANTINED / REVOKED / FENCED candidate)
            // from poisoning the healthy active parent.
            match inc.state {
                crate::store::IncarnationState::Quarantined => {
                    return error_response(
                        StatusCode::CONFLICT,
                        "still-quarantined",
                        &format!("{} is QUARANTINED", inc.machine_id),
                        false,
                    );
                }
                crate::store::IncarnationState::Revoked
                | crate::store::IncarnationState::Fenced => {
                    return error_response(
                        StatusCode::CONFLICT,
                        "terminal-state",
                        &format!("{} is {}", inc.machine_id, inc.state.as_str()),
                        false,
                    );
                }
                crate::store::IncarnationState::Active => {
                    // If a prior promotion committed in SQLite but downstream fencing failed,
                    // retrying /admin/promote completes the pending downstream fence under the write lock!
                    if let Some(pending) = snap
                        .pending_downstream_fences
                        .get(&inc.workload_id)
                        .cloned()
                    {
                        let lock = self.workload_lock(&inc.workload_id);
                        let _wg = lock.write().await;
                        if let Err(fails) = self
                            .notify_downstream_targets(
                                &pending.workload_id,
                                pending.required_epoch,
                                &pending.required_targets,
                            )
                            .await
                        {
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                "downstream-fence-failed",
                                &format!(
                                    "downstream fence retry for epoch {} failed: {}",
                                    pending.required_epoch,
                                    fails.join("; ")
                                ),
                                false,
                            );
                        }
                        if let Err(e) = self.store.clear_pending_downstream_fence(
                            &pending.workload_id,
                            pending.required_epoch,
                        ) {
                            return error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "fence-clear-error",
                                &e.to_string(),
                                false,
                            );
                        }
                    }
                    let res = crate::store::PromoteResult {
                        workload_id: inc.workload_id,
                        machine_id: inc.machine_id,
                        new_epoch: inc.epoch,
                        fenced_machine_id: None,
                    };
                    return json_response(StatusCode::OK, &res, false);
                }
                crate::store::IncarnationState::Standby => {}
            }

            let old_epoch = snap
                .workloads
                .get(&inc.workload_id)
                .map(|w| w.active_epoch)
                .unwrap_or(0);

            // Schedule bounded drain cancellation so a hung upstream cannot starve RwLock::write().
            let app_clone = self.clone();
            let wl_for_cancel = inc.workload_id.clone();
            let drain_ms = self.config.promote_drain_ms;
            let cancel_handle = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(drain_ms)).await;
                if old_epoch > 0 {
                    app_clone.cancel_epoch(&wl_for_cancel, old_epoch);
                }
            });

            let lock = self.workload_lock(&inc.workload_id);
            let _write_guard = lock.write().await;
            cancel_handle.abort();

            let fence_targets = self.configured_fence_targets();
            match self
                .store
                .promote_with_fence_outbox(&parsed.machine_id, &fence_targets)
            {
                Ok(res) => {
                    if old_epoch > 0 {
                        self.cancel_epoch(&inc.workload_id, old_epoch);
                    }
                    self.prune_epoch_tokens(&res.workload_id, res.new_epoch);
                    if let Some(pending) = self
                        .store
                        .snapshot()
                        .pending_downstream_fences
                        .get(&res.workload_id)
                        .cloned()
                    {
                        if let Err(fails) = self
                            .notify_downstream_targets(
                                &pending.workload_id,
                                pending.required_epoch,
                                &pending.required_targets,
                            )
                            .await
                        {
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                "downstream-fence-failed",
                                &format!(
                                    "promotion committed epoch {} but downstream fencing failed (workload blocked until retry/fence-sync): {}",
                                    pending.required_epoch,
                                    fails.join("; ")
                                ),
                                false,
                            );
                        }
                        if let Err(e) = self.store.clear_pending_downstream_fence(
                            &pending.workload_id,
                            pending.required_epoch,
                        ) {
                            return error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "fence-clear-error",
                                &e.to_string(),
                                false,
                            );
                        }
                    }
                    if let Err(e) = self.audit.record(AuditEvent {
                        ts_ms: AuditEvent::now_ms(),
                        req_id: uuid::Uuid::new_v4().to_string(),
                        machine_id: res.machine_id.clone(),
                        from_point: inc.from_point,
                        workload_id: res.workload_id.clone(),
                        epoch: res.new_epoch,
                        route: "/admin/promote".to_owned(),
                        decision: "PROMOTED".to_owned(),
                        status: 200,
                        latency_us: 0,
                    }) {
                        tracing::warn!(error = %e, "failed to enqueue promote audit event");
                    }
                    if let Err(e) = self.audit.flush().await {
                        tracing::warn!(error = %e, "failed to flush promote audit log");
                    }
                    return json_response(StatusCode::OK, &res, false);
                }
                Err(StoreError::StillQuarantined(m)) => {
                    if old_epoch > 0 {
                        self.reset_epoch_token(&inc.workload_id, old_epoch);
                    }
                    return error_response(
                        StatusCode::CONFLICT,
                        "still-quarantined",
                        &format!("{m} is QUARANTINED"),
                        false,
                    );
                }
                Err(StoreError::TerminalState(m, s)) => {
                    if old_epoch > 0 {
                        self.reset_epoch_token(&inc.workload_id, old_epoch);
                    }
                    return error_response(
                        StatusCode::CONFLICT,
                        "terminal-state",
                        &format!("{m} is {s}"),
                        false,
                    );
                }
                Err(StoreError::NotFound(m)) => {
                    if old_epoch > 0 {
                        self.reset_epoch_token(&inc.workload_id, old_epoch);
                    }
                    return error_response(StatusCode::NOT_FOUND, "not-found", &m, false);
                }
                Err(e) => {
                    if old_epoch > 0 {
                        self.reset_epoch_token(&inc.workload_id, old_epoch);
                    }
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "promote-error",
                        &e.to_string(),
                        false,
                    );
                }
            }
        }

        if method == Method::POST && path == "/admin/revoke" {
            #[derive(Deserialize)]
            struct RevokeReq {
                machine_id: Option<String>,
                point_id: Option<String>,
            }
            let body = match read_limited_body(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(c) => return error_response(c, "bad-body", "invalid body", false),
            };
            let parsed: RevokeReq = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        &e.to_string(),
                        false,
                    )
                }
            };

            if let Some(mid) = parsed.machine_id {
                let snap = self.store.snapshot();
                if let Some(inc) = snap.incarnations.get(&mid).cloned() {
                    // Only cancel the target machine's own active epoch — revoking a STANDBY or
                    // QUARANTINED child must NEVER disrupt the workload's ACTIVE parent!
                    let is_active =
                        inc.state == crate::store::IncarnationState::Active && inc.epoch > 0;
                    if is_active {
                        self.cancel_epoch(&inc.workload_id, inc.epoch);
                    }
                    let lock = self.workload_lock(&inc.workload_id);
                    let _wg = lock.write().await;
                    let fence_targets = self.configured_fence_targets();
                    match self
                        .store
                        .revoke_machine_with_fence_outbox(&mid, &fence_targets)
                    {
                        Ok(res) => {
                            if let Some(pending) = self
                                .store
                                .snapshot()
                                .pending_downstream_fences
                                .get(&inc.workload_id)
                                .cloned()
                            {
                                if let Err(fails) = self
                                    .notify_downstream_targets(
                                        &pending.workload_id,
                                        pending.required_epoch,
                                        &pending.required_targets,
                                    )
                                    .await
                                {
                                    return error_response(
                                        StatusCode::BAD_GATEWAY,
                                        "downstream-fence-failed",
                                        &format!(
                                            "revocation committed epoch {} for {} but downstream fencing failed: {}",
                                            pending.required_epoch,
                                            pending.workload_id,
                                            fails.join("; ")
                                        ),
                                        false,
                                    );
                                }
                                if let Err(e) = self.store.clear_pending_downstream_fence(
                                    &pending.workload_id,
                                    pending.required_epoch,
                                ) {
                                    return error_response(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "fence-clear-error",
                                        &e.to_string(),
                                        false,
                                    );
                                }
                            }
                            if let Err(e) = self.audit.flush().await {
                                tracing::warn!(error = %e, "failed to flush revoke-machine audit log");
                            }
                            return json_response(StatusCode::OK, &res, false);
                        }
                        Err(e) => {
                            if is_active {
                                self.reset_epoch_token(&inc.workload_id, inc.epoch);
                            }
                            return error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "revoke-error",
                                &e.to_string(),
                                false,
                            );
                        }
                    }
                } else {
                    return error_response(
                        StatusCode::NOT_FOUND,
                        "not-found",
                        "machine_id not found",
                        false,
                    );
                }
            } else if let Some(pid) = parsed.point_id {
                // Lock-and-revalidate convergence loop: closes the discovery-to-lock race so
                // any descendant registered/promoted while acquiring locks is also locked & cancelled,
                // while still never locking or cancelling unrelated workloads!
                let mut guards = Vec::new();
                let mut locked_wls: Vec<String> = Vec::new();
                let mut cancelled_epochs: Vec<(String, u64)> = Vec::new();

                let final_affected = loop {
                    let affected = match self.store.affected_active_epochs_for_point(&pid) {
                        Ok(v) => v,
                        Err(e) => {
                            for (wl, ep) in &cancelled_epochs {
                                self.reset_epoch_token(wl, *ep);
                            }
                            return error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "revoke-error",
                                &e.to_string(),
                                false,
                            );
                        }
                    };
                    let target_wls: Vec<String> =
                        affected.iter().map(|(wl, _)| wl.clone()).collect();
                    if target_wls == locked_wls {
                        for (wl, active_ep) in &affected {
                            if let Some(ep) = active_ep {
                                if !cancelled_epochs.contains(&(wl.clone(), *ep)) {
                                    self.cancel_epoch(wl, *ep);
                                    cancelled_epochs.push((wl.clone(), *ep));
                                }
                            }
                        }
                        break affected;
                    }
                    // Release prior guards before re-acquiring in strict sorted order (deadlock-free).
                    guards.clear();
                    locked_wls = target_wls;
                    for (wl, active_ep) in &affected {
                        if let Some(ep) = active_ep {
                            if !cancelled_epochs.contains(&(wl.clone(), *ep)) {
                                self.cancel_epoch(wl, *ep);
                                cancelled_epochs.push((wl.clone(), *ep));
                            }
                        }
                    }
                    let locks: Vec<_> =
                        locked_wls.iter().map(|wl| self.workload_lock(wl)).collect();
                    for l in locks {
                        guards.push(l.write_owned().await);
                    }
                };

                let fence_targets = self.configured_fence_targets();
                match self
                    .store
                    .revoke_point_with_fence_outbox(&pid, &fence_targets)
                {
                    Ok(res) => {
                        let snap = self.store.snapshot();
                        let mut all_fails = Vec::new();
                        for (wl, _fence_ep) in &res.fenced_workloads {
                            if let Some(pending) = snap.pending_downstream_fences.get(wl) {
                                match self
                                    .notify_downstream_targets(
                                        &pending.workload_id,
                                        pending.required_epoch,
                                        &pending.required_targets,
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        if let Err(e) = self.store.clear_pending_downstream_fence(
                                            &pending.workload_id,
                                            pending.required_epoch,
                                        ) {
                                            all_fails
                                                .push(format!("{wl}: store clear failed: {e}"));
                                        }
                                    }
                                    Err(fails) => {
                                        for f in fails {
                                            all_fails.push(format!(
                                                "{wl}@{}: {f}",
                                                pending.required_epoch
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        if !all_fails.is_empty() {
                            drop(guards);
                            return error_response(
                                StatusCode::BAD_GATEWAY,
                                "downstream-fence-failed",
                                &format!(
                                    "point revocation committed but downstream fencing failed: {}",
                                    all_fails.join("; ")
                                ),
                                false,
                            );
                        }
                        drop(guards);
                        if let Err(e) = self.audit.flush().await {
                            tracing::warn!(error = %e, "failed to flush revoke-point audit log");
                        }
                        return json_response(StatusCode::OK, &res, false);
                    }
                    Err(e) => {
                        for (wl, active_ep) in &final_affected {
                            if let Some(ep) = active_ep {
                                self.reset_epoch_token(wl, *ep);
                            }
                        }
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "revoke-error",
                            &e.to_string(),
                            false,
                        );
                    }
                }
            } else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "missing-target",
                    "provide machine_id or point_id",
                    false,
                );
            }
        }

        if method == Method::POST && path == "/admin/lineage" {
            #[derive(Deserialize)]
            struct LineageReq {
                point_id: String,
                source_machine_id: String,
            }
            let body = match read_limited_body(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(c) => return error_response(c, "bad-body", "invalid body", false),
            };
            let parsed: LineageReq = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid-json",
                        &e.to_string(),
                        false,
                    )
                }
            };
            match self
                .store
                .record_point_lineage(&parsed.point_id, &parsed.source_machine_id)
            {
                Ok(()) => {
                    return json_response(StatusCode::OK, &serde_json::json!({"ok": true}), false)
                }
                Err(e) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "lineage-error",
                        &e.to_string(),
                        false,
                    )
                }
            }
        }

        error_response(
            StatusCode::NOT_FOUND,
            "not-found",
            "unknown admin endpoint",
            false,
        )
    }

    pub async fn serve_data(self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let app = self.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(app.handle_data_request(req, peer).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }

    pub async fn serve_admin(self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _peer) = listener.accept().await?;
            let app = self.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(app.handle_admin_request(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }
}

async fn read_limited_body(body: Incoming, limit: usize) -> Result<Bytes, StatusCode> {
    let limited = Limited::new(body, limit);
    match limited.collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(_) => Err(StatusCode::PAYLOAD_TOO_LARGE),
    }
}

fn json_response<T: Serialize>(status: StatusCode, body: &T, close: bool) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut b = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if close {
        b = b.header(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
    }
    b.body(Full::new(Bytes::from(bytes))).unwrap()
}

fn error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    close: bool,
) -> Response<Full<Bytes>> {
    let payload = serde_json::json!({
        "error": code,
        "message": message,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut b = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-cordon-error", code);
    if close {
        b = b.header(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
    }
    b.body(Full::new(Bytes::from(bytes))).unwrap()
}
