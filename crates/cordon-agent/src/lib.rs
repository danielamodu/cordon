pub mod hygiene;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordon_proto::cordon::guest::status_server::Status as StatusTrait;
use cordon_proto::cordon::guest::{InspectRequest, InspectResponse};
use cordon_proto::virtax::init::guest_server::Guest;
use cordon_proto::virtax::init::{
    ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest,
};
use cordon_proto::{AttestRequest, WhoAmIResponse};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use crate::hygiene::{linux_ops, regenerate_machine_id, AgentConfig};

#[derive(Default)]
struct AgentState {
    machine_id: String,
    config: AgentConfig,
    frozen: bool,
    freeze_mode: String,
    hygiene_runs: u64,
    hook_generation: u64,
    last_hook: String,
    last_machine_id_hash: String,
    /// Cancellation token for the parent-only post-capture watchdog.
    watchdog_cancel: Option<CancellationToken>,
    /// Optional test peer header override (only for local unit tests).
    test_peer_ip: Option<String>,
    /// When true (unit tests only), use a virtual in-memory freeze/thaw state instead of
    /// mutating the host OS's `/sys/fs/cgroup` or signaling host processes.
    test_virtual_freeze: bool,
}

#[derive(Clone)]
pub struct CordonGuestService {
    state: Arc<Mutex<AgentState>>,
}

impl Default for CordonGuestService {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(AgentState::default())),
        }
    }
}

impl CordonGuestService {
    pub fn with_test_peer_ip(peer_ip: impl Into<String>) -> Self {
        let svc = Self::default();
        let mut st = svc.state.lock().unwrap();
        st.test_peer_ip = Some(peer_ip.into());
        st.test_virtual_freeze = true;
        drop(st);
        svc
    }

    pub fn is_frozen(&self) -> bool {
        self.state.lock().unwrap().frozen
    }

    pub fn hygiene_runs(&self) -> u64 {
        self.state.lock().unwrap().hygiene_runs
    }

    pub fn last_machine_id_hash(&self) -> String {
        self.state.lock().unwrap().last_machine_id_hash.clone()
    }

    /// Spawn a fresh HTTP client with NO connection pool (guarantees zero stale keep-alive sockets after fork).
    fn fresh_http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(2))
            .build()
            .expect("reqwest client")
    }
}

#[tonic::async_trait]
impl Guest for CordonGuestService {
    async fn configure(
        &self,
        request: Request<ConfigureRequest>,
    ) -> Result<Response<ConfigureAnswer>, Status> {
        let req = request.into_inner();
        let cfg = AgentConfig::parse_json(&req.config)
            .map_err(|e| Status::invalid_argument(format!("bad config: {e}")))?;

        let mut st = self.state.lock().unwrap();
        let machine_changed = !st.machine_id.is_empty() && st.machine_id != req.machine;
        if machine_changed {
            // D3: Immediately cancel any cloned parent watchdog if Virtax delivers a new machine_id!
            if let Some(tok) = st.watchdog_cancel.take() {
                tok.cancel();
            }
        }
        st.machine_id = req.machine.clone();
        st.config = cfg;
        info!(machine = %req.machine, why = req.why, "cordon-agent configured");
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(&self, request: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
        let moment = request.into_inner().moment();
        let moment_name = moment.as_str_name().to_owned();

        match moment {
            Hook::BeforeCapture => {
                let (pre_capture_id, cfg, test_peer) = {
                    let mut st = self.state.lock().unwrap();
                    st.hook_generation += 1;
                    st.last_hook = moment_name.clone();
                    if let Some(old) = st.watchdog_cancel.take() {
                        old.cancel();
                    }
                    if st.config.freeze_on_capture {
                        let res = if st.test_virtual_freeze {
                            Ok("virtual-test".to_owned())
                        } else {
                            linux_ops::freeze_workloads()
                        };
                        match res {
                            Ok(mode) => {
                                st.frozen = true;
                                st.freeze_mode = mode;
                            }
                            Err(e) => {
                                warn!(error = %e, "BEFORE_CAPTURE freeze verification failed (fail-closed)");
                                st.frozen = false;
                                return Ok(Response::new(HookAnswer { done: false }));
                            }
                        }
                    }
                    (
                        st.machine_id.clone(),
                        st.config.clone(),
                        st.test_peer_ip.clone(),
                    )
                };

                // D3 & D10: Identity-verified parent-only watchdog.
                // Waits `parent_watchdog_delay_ms` (300 ms) so it never fires before Virtax pauses the VMM,
                // and NEVER thaws on error or timeout — ONLY on HTTP 200 matching `pre_capture_id`!
                if cfg.freeze_on_capture && !pre_capture_id.is_empty() {
                    let cancel = CancellationToken::new();
                    self.state.lock().unwrap().watchdog_cancel = Some(cancel.clone());
                    let state_arc = Arc::clone(&self.state);

                    tokio::spawn(async move {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(cfg.parent_watchdog_delay_ms)) => {}
                        }

                        let client = Self::fresh_http_client();
                        let url = format!("{}/v1/whoami", cfg.host_url.trim_end_matches('/'));
                        loop {
                            if cancel.is_cancelled() {
                                return;
                            }
                            let mut req = client.get(&url).header("connection", "close");
                            if let Some(ip) = &test_peer {
                                req = req.header("x-cordon-test-peer", ip);
                            }
                            if let Ok(resp) = req.send().await {
                                if resp.status().is_success() {
                                    if let Ok(who) = resp.json::<WhoAmIResponse>().await {
                                        // Recheck cancellation AFTER async whoami awaits so a concurrent
                                        // Configure(child) or AFTER_START_FROM_POINT can never race a thaw!
                                        if cancel.is_cancelled() {
                                            return;
                                        }
                                        if who.machine_id == pre_capture_id {
                                            // Confirmed we are the parent resuming after capture -> thaw!
                                            let (mode, virtual_freeze) = {
                                                let st = state_arc.lock().unwrap();
                                                if cancel.is_cancelled() {
                                                    return;
                                                }
                                                (st.freeze_mode.clone(), st.test_virtual_freeze)
                                            };
                                            let thaw_res = if virtual_freeze {
                                                Ok(())
                                            } else {
                                                linux_ops::thaw_workloads(&mode)
                                            };
                                            match thaw_res {
                                                Ok(()) => {
                                                    let mut st = state_arc.lock().unwrap();
                                                    if !cancel.is_cancelled() {
                                                        st.frozen = false;
                                                    }
                                                    info!(machine = %pre_capture_id, "parent verified via whoami; workload thawed");
                                                }
                                                Err(e) => {
                                                    warn!(machine = %pre_capture_id, error = %e, "parent thaw failed; keeping frozen state");
                                                }
                                            }
                                            return;
                                        } else {
                                            // Confirmed we are a forked child -> NEVER thaw from watchdog!
                                            info!(
                                                pre = %pre_capture_id,
                                                actual = %who.machine_id,
                                                "cloned watchdog detected forked child; exiting without thawing"
                                            );
                                            return;
                                        }
                                    }
                                }
                            }
                            tokio::select! {
                                _ = cancel.cancelled() => return,
                                _ = tokio::time::sleep(Duration::from_millis(cfg.poll_interval_ms)) => {}
                            }
                        }
                    });
                }

                Ok(Response::new(HookAnswer { done: true }))
            }

            Hook::AfterStartFromPoint | Hook::AfterWake => {
                // Cancel any cloned parent watchdog immediately and ensure workload stays frozen.
                let (cfg, freeze_mode, test_peer, my_gen, virtual_freeze) = {
                    let mut st = self.state.lock().unwrap();
                    st.hook_generation += 1;
                    st.last_hook = moment_name.clone();
                    if let Some(old) = st.watchdog_cancel.take() {
                        old.cancel();
                    }
                    if !st.frozen && st.config.freeze_on_capture {
                        let res = if st.test_virtual_freeze {
                            Ok("virtual-test".to_owned())
                        } else {
                            linux_ops::freeze_workloads()
                        };
                        match res {
                            Ok(mode) => {
                                st.freeze_mode = mode;
                                st.frozen = true;
                            }
                            Err(e) => {
                                warn!(error = %e, "post-fork freeze verification failed");
                            }
                        }
                    }
                    (
                        st.config.clone(),
                        st.freeze_mode.clone(),
                        st.test_peer_ip.clone(),
                        st.hook_generation,
                        st.test_virtual_freeze,
                    )
                };

                // D10: Spawn a DETACHED task so even if virtax-init cancels the gRPC Hook after 5s,
                // the guest keeps retrying /v1/attest until cordon-host recovers and then thaws!
                let (done_tx, done_rx) = oneshot::channel::<bool>();
                let state_arc = Arc::clone(&self.state);
                let budget_ms = cfg.hook_wait_budget_ms;

                tokio::spawn(async move {
                    let t0 = Instant::now();
                    // Fail-closed: if /etc/machine-id cannot be regenerated, do NOT attest or thaw!
                    let new_id = match regenerate_machine_id(&cfg.machine_id_path) {
                        Ok(id) => id,
                        Err(e) => {
                            warn!(error = %e, "machine-id regeneration failed; keeping workload frozen (fail-closed)");
                            let _ = done_tx.send(false);
                            return;
                        }
                    };
                    crate::hygiene::write_generation_marker(&new_id, my_gen);
                    let sockets_destroyed = if virtual_freeze {
                        0
                    } else {
                        linux_ops::destroy_stale_tcp_sockets()
                    };
                    let signaled_pids = if virtual_freeze {
                        vec![]
                    } else {
                        linux_ops::signal_workloads(cfg.reseed_signal)
                    };
                    let hygiene_ms = t0.elapsed().as_millis() as u64;

                    let attest_payload = AttestRequest {
                        new_machine_id_hash: new_id.clone(),
                        sockets_destroyed,
                        signaled_pids,
                        hook_moment: moment_name,
                        hygiene_ms,
                        freeze_mode: freeze_mode.clone(),
                    };

                    // Publish `last_machine_id_hash` BEFORE calling `/v1/attest` so when `cordon-host`
                    // verifies attestation via `virtax.cluster.Hosted/Call` -> `/cordon.guest.Status/Inspect`,
                    // it observes the newly regenerated 32-hex machine-id immediately (D15).
                    {
                        let mut st = state_arc.lock().unwrap();
                        st.last_machine_id_hash = new_id.clone();
                    }

                    let client = Self::fresh_http_client();
                    let url = format!("{}/v1/attest", cfg.host_url.trim_end_matches('/'));
                    loop {
                        let mut req = client
                            .post(&url)
                            .header("connection", "close")
                            .json(&attest_payload);
                        if let Some(ip) = &test_peer {
                            req = req.header("x-cordon-test-peer", ip);
                        }
                        match req.send().await {
                            Ok(resp) if resp.status().is_success() => {
                                let same_gen = {
                                    let st = state_arc.lock().unwrap();
                                    st.hook_generation == my_gen
                                };
                                if !same_gen {
                                    let _ = done_tx.send(false);
                                    return;
                                }
                                let thaw_res = if virtual_freeze {
                                    Ok(())
                                } else {
                                    linux_ops::thaw_workloads(&freeze_mode)
                                };
                                match thaw_res {
                                    Ok(()) => {
                                        let mut st = state_arc.lock().unwrap();
                                        if st.hook_generation == my_gen {
                                            st.hygiene_runs += 1;
                                            st.frozen = false;
                                            let _ = done_tx.send(true);
                                        } else {
                                            let _ = done_tx.send(false);
                                        }
                                    }
                                    Err(e) => {
                                        warn!(error = %e, "post-fork workload thaw failed; keeping frozen=true");
                                        let _ = done_tx.send(false);
                                    }
                                }
                                return;
                            }
                            Ok(resp) if resp.status().as_u16() == 403 => {
                                // Permanently revoked/fenced: leave workload frozen and stop retrying!
                                warn!("attestation rejected with 403 (revoked/fenced); keeping workload frozen");
                                let _ = done_tx.send(false);
                                return;
                            }
                            _ => {
                                tokio::time::sleep(Duration::from_millis(cfg.poll_interval_ms))
                                    .await;
                            }
                        }
                    }
                });

                let done =
                    match tokio::time::timeout(Duration::from_millis(budget_ms), done_rx).await {
                        Ok(Ok(ok)) => ok,
                        _ => false,
                    };
                Ok(Response::new(HookAnswer { done }))
            }
        }
    }
}

#[tonic::async_trait]
impl StatusTrait for CordonGuestService {
    async fn inspect(
        &self,
        _request: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        let (machine_id, mid_path, cached_hash, frozen, hygiene_runs, last_hook) = {
            let st = self.state.lock().unwrap();
            (
                st.machine_id.clone(),
                st.config.machine_id_path.clone(),
                st.last_machine_id_hash.clone(),
                st.frozen,
                st.hygiene_runs,
                st.last_hook.clone(),
            )
        };
        // Freshly read `/etc/machine-id` from disk so Inspect verifies live guest state,
        // not a stale cached string.
        let live_hash = std::fs::read_to_string(&mid_path)
            .map(|s| s.trim().to_owned())
            .unwrap_or(cached_hash);
        Ok(Response::new(InspectResponse {
            machine_id,
            machine_id_file_hash: live_hash,
            frozen,
            hygiene_runs,
            last_hook,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn agent_regenerates_machine_id_attests_and_enforces_parent_only_watchdog() {
        let tmp = std::env::temp_dir().join(format!("cordon-agent-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mid_path = tmp.join("machine-id");
        std::fs::write(&mid_path, "00000000000000000000000000000000\n").unwrap();

        // Mock cordon-host returning child ID on /v1/whoami (so cloned parent watchdog MUST NOT thaw!)
        // and accepting /v1/attest.
        let attest_hits = Arc::new(AtomicUsize::new(0));
        let whoami_returns_parent = Arc::new(AtomicBool::new(false));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ah = Arc::clone(&attest_hits);
        let wrp = Arc::clone(&whoami_returns_parent);

        let srv = tokio::spawn(async move {
            use bytes::Bytes;
            use http_body_util::Full;
            use hyper::body::Incoming;
            use hyper_util::rt::TokioIo;

            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let ah = Arc::clone(&ah);
                let wrp = Arc::clone(&wrp);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                        let ah = Arc::clone(&ah);
                        let wrp = Arc::clone(&wrp);
                        async move {
                            let path = req.uri().path().to_owned();
                            if path == "/v1/whoami" {
                                let mid = if wrp.load(Ordering::Relaxed) {
                                    "mch_parent"
                                } else {
                                    "mch_child"
                                };
                                let body = serde_json::to_vec(&WhoAmIResponse {
                                    machine_id: mid.to_owned(),
                                    from_point: Some("pnt_1".to_owned()),
                                    workload: "w1".to_owned(),
                                    state: "QUARANTINED".to_owned(),
                                })
                                .unwrap();
                                return Ok::<_, Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                );
                            }
                            if path == "/v1/attest" {
                                ah.fetch_add(1, Ordering::Relaxed);
                                return Ok::<_, Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from_static(
                                            br#"{"machine_id":"mch_child","workload":"w1","epoch":0,"state":"STANDBY"}"#,
                                        )))
                                        .unwrap(),
                                );
                            }
                            Ok::<_, Infallible>(
                                hyper::Response::builder()
                                    .status(404)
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
        });

        let svc = CordonGuestService::with_test_peer_ip("10.64.0.3");
        let cfg = AgentConfig {
            host_url: format!("http://{addr}"),
            machine_id_path: mid_path.clone(),
            freeze_on_capture: true,
            parent_watchdog_delay_ms: 20,
            poll_interval_ms: 10,
            hook_wait_budget_ms: 2000,
            ..Default::default()
        };

        // 1. Configure as parent, trigger BEFORE_CAPTURE -> workload freezes.
        svc.configure(Request::new(ConfigureRequest {
            config: serde_json::to_string(&cfg).unwrap(),
            machine: "mch_parent".to_owned(),
            why: 0,
        }))
        .await
        .unwrap();

        svc.hook(Request::new(HookRequest {
            moment: Hook::BeforeCapture as i32,
        }))
        .await
        .unwrap();
        assert!(svc.is_frozen());

        // Wait past watchdog delay while /v1/whoami returns mch_child -> watchdog MUST NOT thaw child!
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            svc.is_frozen(),
            "cloned watchdog MUST NOT thaw when /v1/whoami returns a different machine_id"
        );

        // 2. Fire AFTER_START_FROM_POINT -> regenerates machine-id, attests, and thaws!
        let ans = svc
            .hook(Request::new(HookRequest {
                moment: Hook::AfterStartFromPoint as i32,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(ans.done);
        assert!(!svc.is_frozen());
        assert_eq!(attest_hits.load(Ordering::Relaxed), 1);
        assert_eq!(svc.hygiene_runs(), 1);

        let new_mid = std::fs::read_to_string(&mid_path).unwrap();
        assert_ne!(new_mid.trim(), "00000000000000000000000000000000");
        assert_eq!(new_mid.trim().len(), 32);

        // 3. Parent thaw test: when /v1/whoami DOES match mch_parent, watchdog thaws parent cleanly!
        whoami_returns_parent.store(true, Ordering::Relaxed);
        svc.hook(Request::new(HookRequest {
            moment: Hook::BeforeCapture as i32,
        }))
        .await
        .unwrap();
        assert!(svc.is_frozen());
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !svc.is_frozen(),
            "parent watchdog must thaw when whoami matches parent"
        );

        srv.abort();
    }
}
