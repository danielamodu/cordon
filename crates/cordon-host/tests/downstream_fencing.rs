use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use cordon_host::audit::AuditLogger;
use cordon_host::config::{HostConfig, OnForkPolicy, RouteConfig};
use cordon_host::mock_worker::MockHosted;
use cordon_host::server::HostApp;
use cordon_host::store::Store;
use cordon_host::transport::connect_worker;
use cordon_proto::virtax::cluster::hosted_client::HostedClient;
use cordon_proto::virtax::cluster::Placed;
use cordon_proto::AttestRequest;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Notify;

fn make_placed(id: &str, wl: &str, from: Option<&str>) -> Placed {
    Placed {
        id: id.to_owned(),
        name: id.to_owned(),
        labels: HashMap::from([("cordon.workload".to_owned(), wl.to_owned())]),
        from: from.map(ToOwned::to_owned),
        ..Default::default()
    }
}

fn attest_payload(hash: &str) -> AttestRequest {
    AttestRequest {
        new_machine_id_hash: hash.to_owned(),
        sockets_destroyed: 0,
        signaled_pids: vec![],
        hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
        hygiene_ms: 1,
        freeze_mode: "cgroup2".to_owned(),
    }
}

/// Configurable real HTTP upstream supporting `/write` (with optional per-workload pause before commit)
/// and `/fence` (with configurable status code, artificial delay, or gate `Notify`).
struct ControllableUpstream {
    highest_epoch: Arc<Mutex<HashMap<String, u64>>>,
    committed: Arc<Mutex<Vec<(String, u64)>>>,
    stale_rejected: Arc<AtomicU64>,
    /// HTTP status code `/fence` should return (200, 401, 500, etc.).
    fence_status: Arc<AtomicU16>,
    /// Artificial sleep (ms) before `/fence` responds (for timeout testing).
    fence_delay_ms: Arc<AtomicU64>,
    /// Optional gate: when set, `/fence` signals `fence_entered` and waits for `fence_release`.
    fence_entered: Arc<Notify>,
    fence_release: Arc<Notify>,
    gate_fence: Arc<std::sync::atomic::AtomicBool>,
    /// Workloads whose Epoch-1 `/write` pauses inside a detached commit task until `resume_writes` fires.
    pause_write_workloads: Arc<Mutex<std::collections::HashSet<String>>>,
    write_paused_count: Arc<AtomicU64>,
    write_paused_notify: Arc<Notify>,
    resume_writes: Arc<Notify>,
}

impl ControllableUpstream {
    async fn spawn() -> (std::net::SocketAddr, Arc<Self>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(Self {
            highest_epoch: Arc::new(Mutex::new(HashMap::new())),
            committed: Arc::new(Mutex::new(Vec::new())),
            stale_rejected: Arc::new(AtomicU64::new(0)),
            fence_status: Arc::new(AtomicU16::new(200)),
            fence_delay_ms: Arc::new(AtomicU64::new(0)),
            fence_entered: Arc::new(Notify::new()),
            fence_release: Arc::new(Notify::new()),
            gate_fence: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pause_write_workloads: Arc::new(Mutex::new(std::collections::HashSet::new())),
            write_paused_count: Arc::new(AtomicU64::new(0)),
            write_paused_notify: Arc::new(Notify::new()),
            resume_writes: Arc::new(Notify::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_clone = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_clone);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        async move {
                            let path = req.uri().path().to_owned();
                            let wl = req
                                .headers()
                                .get("x-cordon-workload")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("default")
                                .to_owned();
                            let ep: u64 = req
                                .headers()
                                .get("x-cordon-epoch")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);

                            if path == "/fence" {
                                if st.gate_fence.load(Ordering::SeqCst) {
                                    st.fence_entered.notify_one();
                                    st.fence_release.notified().await;
                                }
                                let delay = st.fence_delay_ms.load(Ordering::SeqCst);
                                if delay > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay)).await;
                                }
                                let code = st.fence_status.load(Ordering::SeqCst);
                                if code != 200 {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(code)
                                            .body(Full::new(Bytes::from_static(
                                                br#"{"error":"fence-rejected"}"#,
                                            )))
                                            .unwrap(),
                                    );
                                }
                                let effective = {
                                    let mut map = st.highest_epoch.lock().unwrap();
                                    let cur = map.entry(wl.clone()).or_insert(0);
                                    if ep > *cur {
                                        *cur = ep;
                                    }
                                    *cur
                                };
                                let body = serde_json::to_vec(&serde_json::json!({
                                    "ok": true,
                                    "workload": wl,
                                    "highest_epoch": effective
                                }))
                                .unwrap();
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                );
                            }

                            // /write: optionally pause Epoch-1 write in a detached task surviving TCP cancel!
                            let should_pause =
                                ep == 1 && st.pause_write_workloads.lock().unwrap().contains(&wl);
                            if should_pause {
                                let st2 = Arc::clone(&st);
                                let wl2 = wl.clone();
                                let commit_task = tokio::spawn(async move {
                                    st2.write_paused_count.fetch_add(1, Ordering::SeqCst);
                                    st2.write_paused_notify.notify_waiters();
                                    st2.resume_writes.notified().await;
                                    let mut map = st2.highest_epoch.lock().unwrap();
                                    let cur = map.entry(wl2.clone()).or_insert(0);
                                    if ep < *cur {
                                        st2.stale_rejected.fetch_add(1, Ordering::SeqCst);
                                        return false;
                                    }
                                    if ep > *cur {
                                        *cur = ep;
                                    }
                                    st2.committed.lock().unwrap().push((wl2, ep));
                                    true
                                });
                                let ok = commit_task.await.unwrap_or(false);
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(if ok { 200 } else { 409 })
                                        .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                        .unwrap(),
                                );
                            }

                            let mut map = st.highest_epoch.lock().unwrap();
                            let cur = map.entry(wl.clone()).or_insert(0);
                            if ep < *cur {
                                st.stale_rejected.fetch_add(1, Ordering::SeqCst);
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(409)
                                        .body(Full::new(Bytes::from_static(
                                            br#"{"error":"monotonic-epoch-violation"}"#,
                                        )))
                                        .unwrap(),
                                );
                            }
                            if ep > *cur {
                                *cur = ep;
                            }
                            st.committed.lock().unwrap().push((wl, ep));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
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

        (addr, state, handle)
    }
}

#[tokio::test]
async fn adversarial_promotion_fence_failures_401_500_unreachable_timeout_and_recovery() {
    let (up_addr, up, up_handle) = ControllableUpstream::spawn().await;

    // Also reserve a closed port to test unreachable fence_url.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unreachable_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let secret_env = "CORDON_TEST_FENCE_SECRET_NOLEAK";
    std::env::set_var(secret_env, "SUPER_SECRET_SHOULD_NEVER_LEAK_12345");

    // 1. Test unreachable fence endpoint first on its own host instance.
    {
        let mut routes = HashMap::new();
        routes.insert(
            "ledger".to_owned(),
            RouteConfig {
                upstream: format!("http://{up_addr}"),
                fenced: true,
                secret_header: Some("Authorization".to_owned()),
                secret_env: Some(secret_env.to_owned()),
                secret_prefix: Some("Bearer ".to_owned()),
                require_label: None,
                fence_url: Some(format!("http://{unreachable_addr}/fence")),
            },
        );
        let cfg = HostConfig {
            require_attest: false,
            verify_guest_call: false,
            upstream_timeout_ms: 200,
            routes,
            ..Default::default()
        };
        let mock = MockHosted::new();
        mock.register("10.70.0.2", make_placed("mch_u_p", "wl-unreach", None));
        mock.register(
            "10.70.0.3",
            make_placed("mch_u_c", "wl-unreach", Some("pnt_u")),
        );
        let (w_addr, w_h) = mock.spawn_tcp().await;
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let tmp = std::env::temp_dir().join(format!("cordon-unreach-{}", uuid::Uuid::new_v4()));
        let app = HostApp::new(
            Store::open(&tmp.join("cordon.db")).unwrap(),
            cfg,
            HostedClient::new(ch),
            AuditLogger::start(tmp.join("audit.jsonl")),
            true,
        )
        .unwrap();
        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d_addr = dl.local_addr().unwrap();
        let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = al.local_addr().unwrap();
        let dh = tokio::spawn(app.clone().serve_data(dl));
        let ah = tokio::spawn(app.clone().serve_admin(al));
        let client = reqwest::Client::new();

        let _ = client
            .get(format!("http://{d_addr}/v1/whoami"))
            .header("x-cordon-test-peer", "10.70.0.2")
            .send()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("http://{d_addr}/v1/attest"))
                .header("x-cordon-test-peer", "10.70.0.3")
                .json(&attest_payload("11111111111111111111111111111111"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );

        let prom = client
            .post(format!("http://{a_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_u_c"}))
            .send()
            .await
            .unwrap();
        assert_eq!(prom.status().as_u16(), 502);
        let body = prom.text().await.unwrap();
        assert!(body.contains("downstream-fence-failed"));
        assert!(!body.contains("SUPER_SECRET_SHOULD_NEVER_LEAK_12345"));

        // Child MUST be blocked with 503 downstream-fence-pending while fence is incomplete!
        let w = client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.70.0.3")
            .send()
            .await
            .unwrap();
        assert_eq!(w.status().as_u16(), 503);
        assert_eq!(
            w.headers()
                .get("x-cordon-error")
                .and_then(|v| v.to_str().ok()),
            Some("downstream-fence-pending")
        );

        dh.abort();
        ah.abort();
        w_h.abort();
    }

    // 2. Test 401 -> 500 -> Timeout -> Recovery on a live ControllableUpstream.
    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{up_addr}"),
            fenced: true,
            secret_header: Some("Authorization".to_owned()),
            secret_env: Some(secret_env.to_owned()),
            secret_prefix: Some("Bearer ".to_owned()),
            require_label: None,
            fence_url: Some(format!("http://{up_addr}/fence")),
        },
    );
    let cfg = HostConfig {
        require_attest: false,
        verify_guest_call: false,
        upstream_timeout_ms: 150,
        routes,
        ..Default::default()
    };
    let mock = MockHosted::new();
    mock.register("10.70.1.2", make_placed("mch_p1", "wl-fail", None));
    mock.register("10.70.1.3", make_placed("mch_c1", "wl-fail", Some("pnt_f")));
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let tmp = std::env::temp_dir().join(format!("cordon-f401-{}", uuid::Uuid::new_v4()));
    let app = HostApp::new(
        Store::open(&tmp.join("cordon.db")).unwrap(),
        cfg,
        HostedClient::new(ch),
        AuditLogger::start(tmp.join("audit.jsonl")),
        true,
    )
    .unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = dl.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = al.local_addr().unwrap();
    let dh = tokio::spawn(app.clone().serve_data(dl));
    let ah = tokio::spawn(app.clone().serve_admin(al));
    let client = reqwest::Client::new();

    // Parent activates at Epoch 1; child attests to STANDBY.
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.70.1.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{d_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.70.1.3")
            .json(&attest_payload("22222222222222222222222222222222"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // 401 failure on promote -> 502, workload stays blocked (503).
    up.fence_status.store(401, Ordering::SeqCst);
    let r401 = client
        .post(format!("http://{a_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_c1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r401.status().as_u16(), 502);
    assert!(r401.text().await.unwrap().contains("HTTP 401"));
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.70.1.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );

    // 500 failure on retry -> still 502, still blocked (503).
    up.fence_status.store(500, Ordering::SeqCst);
    let r500 = client
        .post(format!("http://{a_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_c1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r500.status().as_u16(), 502);
    assert!(r500.text().await.unwrap().contains("HTTP 500"));

    // Timeout failure on /admin/fence-sync -> still 502, still blocked (503).
    up.fence_status.store(200, Ordering::SeqCst);
    up.fence_delay_ms.store(500, Ordering::SeqCst);
    let rto = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(rto.status().as_u16(), 502);
    assert!(rto.text().await.unwrap().contains("timeout"));
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.70.1.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );

    // Recover downstream -> /admin/fence-sync succeeds (200) and unblocks Epoch-2 writes!
    up.fence_delay_ms.store(0, Ordering::SeqCst);
    let r_ok = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status().as_u16(), 200);
    assert_eq!(*up.highest_epoch.lock().unwrap().get("wl-fail").unwrap(), 2);

    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.70.1.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    dh.abort();
    ah.abort();
    w_h.abort();
    up_handle.abort();
}

#[tokio::test]
async fn adversarial_autopromote_holds_barrier_blocks_epoch2_during_fence_and_rejects_paused_write()
{
    let (up_addr, up, up_handle) = ControllableUpstream::spawn().await;
    up.pause_write_workloads
        .lock()
        .unwrap()
        .insert("wl-ap-fence".to_owned());

    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{up_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: Some(format!("http://{up_addr}/fence")),
        },
    );
    let cfg = HostConfig {
        on_fork: OnForkPolicy::AutoPromote,
        require_attest: false,
        verify_guest_call: false,
        promote_drain_ms: 40,
        upstream_timeout_ms: 2000,
        routes,
        ..Default::default()
    };

    let mock = MockHosted::new();
    mock.register("10.71.0.2", make_placed("mch_ap_p", "wl-ap-fence", None));
    mock.register(
        "10.71.0.3",
        make_placed("mch_ap_c", "wl-ap-fence", Some("pnt_ap")),
    );
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let tmp = std::env::temp_dir().join(format!("cordon-ap-f-{}", uuid::Uuid::new_v4()));
    let app = HostApp::new(
        Store::open(&tmp.join("cordon.db")).unwrap(),
        cfg,
        HostedClient::new(ch),
        AuditLogger::start(tmp.join("audit.jsonl")),
        true,
    )
    .unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = dl.local_addr().unwrap();
    let dh = tokio::spawn(app.clone().serve_data(dl));
    let client = reqwest::Client::new();

    // Register parent (Epoch 1).
    let _ = client
        .get(format!("http://{d_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.71.0.2")
        .send()
        .await
        .unwrap();

    // 1. Send Epoch-1 write -> arrives at upstream and PAUSES before commit.
    let paused_ep1 = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{d_addr}/proxy/ledger/write"))
                .header("x-cordon-test-peer", "10.71.0.2")
                .send()
                .await
                .unwrap()
        }
    });
    while up.write_paused_count.load(Ordering::SeqCst) < 1 {
        up.write_paused_notify.notified().await;
    }

    // 2. Gate `/fence` so we can verify Epoch-2 traffic CANNOT proceed while downstream fencing is in flight!
    up.gate_fence.store(true, Ordering::SeqCst);
    let attest_task = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{d_addr}/v1/attest"))
                .header("x-cordon-test-peer", "10.71.0.3")
                .json(&attest_payload("33333333333333333333333333333333"))
                .send()
                .await
                .unwrap()
        }
    });
    up.fence_entered.notified().await;

    // 3. Attempt Epoch-2 write DURING the downstream-fence transition -> MUST be rejected (503) or blocked!
    let mid_write = client
        .post(format!("http://{d_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.71.0.3")
        .send()
        .await
        .unwrap();
    assert_eq!(
        mid_write.status().as_u16(),
        503,
        "Epoch-2 traffic must be blocked while AutoPromote downstream fencing is in flight!"
    );
    assert!(up.committed.lock().unwrap().is_empty());

    // 4. Release `/fence` -> AutoPromote finishes with 200 OK.
    up.fence_release.notify_one();
    assert_eq!(attest_task.await.unwrap().status().as_u16(), 200);

    // 5. Resume the paused Epoch-1 write -> MUST be rejected (0 stale commits)!
    up.resume_writes.notify_waiters();
    let _ = paused_ep1.await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(up.stale_rejected.load(Ordering::SeqCst), 1);
    assert!(up.committed.lock().unwrap().is_empty());

    // 6. Now Epoch-2 write succeeds cleanly!
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.71.0.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        *up.committed.lock().unwrap(),
        vec![("wl-ap-fence".to_owned(), 2)]
    );

    dh.abort();
    w_h.abort();
    up_handle.abort();
}

#[tokio::test]
async fn adversarial_active_machine_and_multi_workload_point_revocation_fences_paused_writes() {
    let (up_addr, up, up_handle) = ControllableUpstream::spawn().await;
    {
        let mut pw = up.pause_write_workloads.lock().unwrap();
        pw.insert("wl-mrev".to_owned());
        pw.insert("wl-prev-1".to_owned());
        pw.insert("wl-prev-2".to_owned());
    }

    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{up_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: Some(format!("http://{up_addr}/fence")),
        },
    );
    let cfg = HostConfig {
        require_attest: false,
        verify_guest_call: false,
        upstream_timeout_ms: 2000,
        routes,
        ..Default::default()
    };

    let mock = MockHosted::new();
    // Part A: single active machine revocation
    mock.register("10.72.0.2", make_placed("mch_mr", "wl-mrev", None));
    // Part B: two independent workloads both with active machines descended from pnt_shared + unrelated workload
    mock.register(
        "10.72.1.2",
        make_placed("mch_pr1", "wl-prev-1", Some("pnt_shared")),
    );
    mock.register(
        "10.72.2.2",
        make_placed("mch_pr2", "wl-prev-2", Some("pnt_shared")),
    );
    mock.register("10.72.3.2", make_placed("mch_unrel", "wl-unrelated", None));

    let (w_addr, w_h) = mock.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let tmp = std::env::temp_dir().join(format!("cordon-revf-{}", uuid::Uuid::new_v4()));
    let app = HostApp::new(
        Store::open(&tmp.join("cordon.db")).unwrap(),
        cfg,
        HostedClient::new(ch),
        AuditLogger::start(tmp.join("audit.jsonl")),
        true,
    )
    .unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = dl.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = al.local_addr().unwrap();
    let dh = tokio::spawn(app.clone().serve_data(dl));
    let ah = tokio::spawn(app.clone().serve_admin(al));
    let client = reqwest::Client::new();

    // Activate all 4 machines at Epoch 1.
    let _ = client
        .get(format!("http://{d_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.72.0.2")
        .send()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("http://{d_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.72.1.2")
            .json(&attest_payload("44444444444444444444444444444444"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{d_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.72.2.2")
            .json(&attest_payload("55555555555555555555555555555555"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.72.3.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // --- PART A: Active machine revocation ---
    let paused_mr = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{d_addr}/proxy/ledger/write"))
                .header("x-cordon-test-peer", "10.72.0.2")
                .send()
                .await
                .unwrap()
        }
    });
    while up.write_paused_count.load(Ordering::SeqCst) < 1 {
        up.write_paused_notify.notified().await;
    }

    // Revoke active machine -> pushes monotonic fence epoch 2 downstream!
    assert_eq!(
        client
            .post(format!("http://{a_addr}/admin/revoke"))
            .json(&serde_json::json!({"machine_id": "mch_mr"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Repeated revocation is idempotent (200 OK).
    assert_eq!(
        client
            .post(format!("http://{a_addr}/admin/revoke"))
            .json(&serde_json::json!({"machine_id": "mch_mr"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // --- PART B: Multi-workload point revocation ---
    let paused_pr1 = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{d_addr}/proxy/ledger/write"))
                .header("x-cordon-test-peer", "10.72.1.2")
                .send()
                .await
                .unwrap()
        }
    });
    let paused_pr2 = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{d_addr}/proxy/ledger/write"))
                .header("x-cordon-test-peer", "10.72.2.2")
                .send()
                .await
                .unwrap()
        }
    });
    while up.write_paused_count.load(Ordering::SeqCst) < 3 {
        up.write_paused_notify.notified().await;
    }

    // Revoke pnt_shared -> fences BOTH wl-prev-1 AND wl-prev-2 downstream, leaving wl-unrelated intact!
    assert_eq!(
        client
            .post(format!("http://{a_addr}/admin/revoke"))
            .json(&serde_json::json!({"point_id": "pnt_shared"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Resume all 3 paused stale writes -> ALL THREE must be rejected by upstream (0 stale commits)!
    up.resume_writes.notify_waiters();
    let _ = paused_mr.await.unwrap();
    let _ = paused_pr1.await.unwrap();
    let _ = paused_pr2.await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    assert_eq!(up.stale_rejected.load(Ordering::SeqCst), 3);
    assert_eq!(
        *up.committed.lock().unwrap(),
        vec![("wl-unrelated".to_owned(), 1)]
    );

    // Unrelated workload remains 100% operational!
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.72.3.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(up.committed.lock().unwrap().len(), 2);

    dh.abort();
    ah.abort();
    w_h.abort();
    up_handle.abort();
}

#[tokio::test]
async fn adversarial_crash_recovery_blocks_writes_until_pending_fence_recovered() {
    let (up_addr, up, up_handle) = ControllableUpstream::spawn().await;

    let make_cfg = || {
        let mut routes = HashMap::new();
        routes.insert(
            "ledger".to_owned(),
            RouteConfig {
                upstream: format!("http://{up_addr}"),
                fenced: true,
                secret_header: None,
                secret_env: None,
                secret_prefix: None,
                require_label: None,
                fence_url: Some(format!("http://{up_addr}/fence")),
            },
        );
        HostConfig {
            require_attest: false,
            verify_guest_call: false,
            upstream_timeout_ms: 500,
            routes,
            ..Default::default()
        }
    };

    let mock = MockHosted::new();
    mock.register("10.73.0.2", make_placed("mch_cr_p", "wl-crash", None));
    mock.register(
        "10.73.0.3",
        make_placed("mch_cr_c", "wl-crash", Some("pnt_cr")),
    );
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let tmp = std::env::temp_dir().join(format!("cordon-cr-f-{}", uuid::Uuid::new_v4()));
    let db_path = tmp.join("cordon.db");
    let audit_path = tmp.join("audit.jsonl");

    // --- Instance 1: promote while downstream returns 500 -> durable pending fence persisted -> CRASH ---
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let app1 = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d_addr = dl.local_addr().unwrap();
        let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = al.local_addr().unwrap();
        let dh = tokio::spawn(app1.clone().serve_data(dl));
        let ah = tokio::spawn(app1.clone().serve_admin(al));
        let client = reqwest::Client::new();

        let _ = client
            .get(format!("http://{d_addr}/v1/whoami"))
            .header("x-cordon-test-peer", "10.73.0.2")
            .send()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("http://{d_addr}/v1/attest"))
                .header("x-cordon-test-peer", "10.73.0.3")
                .json(&attest_payload("66666666666666666666666666666666"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );

        up.fence_status.store(500, Ordering::SeqCst);
        let prom = client
            .post(format!("http://{a_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_cr_c"}))
            .send()
            .await
            .unwrap();
        assert_eq!(prom.status().as_u16(), 502);

        // Simulate abrupt crash before downstream fence acknowledgement!
        dh.abort();
        ah.abort();
    }

    // --- Instance 2: restart against same SQLite DB -> MUST keep writes blocked until recovered! ---
    let ch2 = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let app2 = HostApp::new(
        Store::open(&db_path).unwrap(),
        make_cfg(),
        HostedClient::new(ch2),
        AuditLogger::start(audit_path),
        true,
    )
    .unwrap();
    let dl2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr2 = dl2.local_addr().unwrap();
    let dh2 = tokio::spawn(app2.clone().serve_data(dl2));
    let client = reqwest::Client::new();

    // Downstream still broken (500): recovery fails and writes stay blocked at 503!
    assert!(app2.recover_pending_fences().await.is_err());
    assert_eq!(
        client
            .post(format!("http://{d_addr2}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.73.0.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );

    // Downstream recovers (200) -> startup/retry recovery completes and unblocks Epoch-2 writes!
    up.fence_status.store(200, Ordering::SeqCst);
    let recovered = app2.recover_pending_fences().await.unwrap();
    assert_eq!(recovered, vec![("wl-crash".to_owned(), 2)]);
    assert_eq!(
        *up.highest_epoch.lock().unwrap().get("wl-crash").unwrap(),
        2
    );

    assert_eq!(
        client
            .post(format!("http://{d_addr2}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.73.0.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Parent remains permanently fenced (409).
    assert_eq!(
        client
            .post(format!("http://{d_addr2}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.73.0.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );

    dh2.abort();
    w_h.abort();
    up_handle.abort();
}

#[tokio::test]
async fn adversarial_config_drift_never_clears_outbox_and_explicit_retirement_works() {
    let (up_a_addr, up_a, up_a_h) = ControllableUpstream::spawn().await;
    let (up_b_addr, up_b, up_b_h) = ControllableUpstream::spawn().await;
    let (up_c_addr, _up_c, up_c_h) = ControllableUpstream::spawn().await;

    let route_for = |addr: std::net::SocketAddr, with_fence: bool| RouteConfig {
        upstream: format!("http://{addr}"),
        fenced: true,
        secret_header: None,
        secret_env: None,
        secret_prefix: None,
        require_label: None,
        fence_url: if with_fence {
            Some(format!("http://{addr}/fence"))
        } else {
            None
        },
    };

    let make_cfg = |routes: HashMap<String, RouteConfig>| HostConfig {
        require_attest: false,
        verify_guest_call: false,
        upstream_timeout_ms: 500,
        routes,
        ..Default::default()
    };

    let mock = MockHosted::new();
    mock.register("10.74.0.2", make_placed("mch_dr_p", "wl-drift", None));
    mock.register(
        "10.74.0.3",
        make_placed("mch_dr_c1", "wl-drift", Some("pnt_dr_1")),
    );
    mock.register(
        "10.74.0.4",
        make_placed("mch_dr_c2", "wl-drift", Some("pnt_dr_2")),
    );
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let tmp = std::env::temp_dir().join(format!("cordon-drift-{}", uuid::Uuid::new_v4()));
    let db_path = tmp.join("cordon.db");
    let audit_path = tmp.join("audit.jsonl");

    let original_routes = || {
        HashMap::from([
            ("ledger_a".to_owned(), route_for(up_a_addr, true)),
            ("ledger_b".to_owned(), route_for(up_b_addr, true)),
        ])
    };

    // 1. Promote c1 while ledger_b returns 500 -> both ledger_a & ledger_b recorded in outbox!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(original_routes()),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d_addr = dl.local_addr().unwrap();
        let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = al.local_addr().unwrap();
        let dh = tokio::spawn(app.clone().serve_data(dl));
        let ah = tokio::spawn(app.clone().serve_admin(al));
        let client = reqwest::Client::new();

        let _ = client
            .get(format!("http://{d_addr}/v1/whoami"))
            .header("x-cordon-test-peer", "10.74.0.2")
            .send()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("http://{d_addr}/v1/attest"))
                .header("x-cordon-test-peer", "10.74.0.3")
                .json(&attest_payload("77777777777777777777777777777777"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );

        up_b.fence_status.store(500, Ordering::SeqCst);
        let prom = client
            .post(format!("http://{a_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_dr_c1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(prom.status().as_u16(), 502);
        dh.abort();
        ah.abort();
    }

    // Make up_b healthy now so any failure below is strictly due to config drift!
    up_b.fence_status.store(200, Ordering::SeqCst);

    // 2a. Restart with ALL fence URLs removed -> MUST fail closed, NOT clear outbox!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let no_fence_routes = HashMap::from([
            ("ledger_a".to_owned(), route_for(up_a_addr, false)),
            ("ledger_b".to_owned(), route_for(up_b_addr, false)),
        ]);
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(no_fence_routes),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let err = app.recover_pending_fences().await.unwrap_err();
        assert!(err.iter().any(|e| e.contains("config drift")));
        assert_eq!(app.store.pending_downstream_fences().len(), 1);
    }

    // 2b. Restart with ONE of the two required URLs (ledger_b) removed -> MUST fail closed!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let missing_b = HashMap::from([("ledger_a".to_owned(), route_for(up_a_addr, true))]);
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(missing_b),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let err = app.recover_pending_fences().await.unwrap_err();
        assert!(err
            .iter()
            .any(|e| e.contains("ledger_b") && e.contains("missing")));
        assert_eq!(app.store.pending_downstream_fences().len(), 1);
    }

    // 2c. Restart with ledger_b's URL CHANGED to up_c_addr -> MUST fail closed!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let changed_b = HashMap::from([
            ("ledger_a".to_owned(), route_for(up_a_addr, true)),
            ("ledger_b".to_owned(), route_for(up_c_addr, true)),
        ]);
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(changed_b),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let err = app.recover_pending_fences().await.unwrap_err();
        assert!(err
            .iter()
            .any(|e| e.contains("ledger_b") && e.contains("changed")));
        assert_eq!(app.store.pending_downstream_fences().len(), 1);
    }

    // 2d. Restart with additional endpoint ledger_c added while original ledger_b is missing -> MUST fail closed!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let sub_c = HashMap::from([
            ("ledger_a".to_owned(), route_for(up_a_addr, true)),
            ("ledger_c".to_owned(), route_for(up_c_addr, true)),
        ]);
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(sub_c),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let err = app.recover_pending_fences().await.unwrap_err();
        assert!(err
            .iter()
            .any(|e| e.contains("ledger_b") && e.contains("missing")));
        assert_eq!(app.store.pending_downstream_fences().len(), 1);
    }

    // 3. Restore original configuration -> recovery succeeds and unblocks Epoch-2 writes!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(original_routes()),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let rec = app.recover_pending_fences().await.unwrap();
        assert_eq!(rec, vec![("wl-drift".to_owned(), 2)]);
        assert!(app.store.pending_downstream_fences().is_empty());
        assert_eq!(
            *up_a.highest_epoch.lock().unwrap().get("wl-drift").unwrap(),
            2
        );
        assert_eq!(
            *up_b.highest_epoch.lock().unwrap().get("wl-drift").unwrap(),
            2
        );

        // Now trigger Epoch 3 while ledger_b is down again, to test explicit retirement!
        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d_addr = dl.local_addr().unwrap();
        let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = al.local_addr().unwrap();
        let dh = tokio::spawn(app.clone().serve_data(dl));
        let ah = tokio::spawn(app.clone().serve_admin(al));
        let client = reqwest::Client::new();

        assert_eq!(
            client
                .post(format!("http://{d_addr}/v1/attest"))
                .header("x-cordon-test-peer", "10.74.0.4")
                .json(&attest_payload("88888888888888888888888888888888"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );
        up_b.fence_status.store(500, Ordering::SeqCst);
        assert_eq!(
            client
                .post(format!("http://{a_addr}/admin/promote"))
                .json(&serde_json::json!({"machine_id": "mch_dr_c2"}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            502
        );
        dh.abort();
        ah.abort();
    }

    // 4. Explicit auditable retirement of decommissioned ledger_b via POST /admin/fence-retire!
    {
        let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
        let only_a = HashMap::from([("ledger_a".to_owned(), route_for(up_a_addr, true))]);
        let app = HostApp::new(
            Store::open(&db_path).unwrap(),
            make_cfg(only_a),
            HostedClient::new(ch),
            AuditLogger::start(audit_path.clone()),
            true,
        )
        .unwrap();
        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let d_addr = dl.local_addr().unwrap();
        let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_addr = al.local_addr().unwrap();
        let dh = tokio::spawn(app.clone().serve_data(dl));
        let ah = tokio::spawn(app.clone().serve_admin(al));
        let client = reqwest::Client::new();

        // Still blocked before explicit retirement.
        assert_eq!(
            client
                .post(format!("http://{d_addr}/proxy/ledger_a/write"))
                .header("x-cordon-test-peer", "10.74.0.4")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            503
        );

        // Explicitly retire ledger_b with audit reason.
        let ret = client
            .post(format!("http://{a_addr}/admin/fence-retire"))
            .json(&serde_json::json!({
                "workload_id": "wl-drift",
                "route_name": "ledger_b",
                "fence_url": format!("http://{up_b_addr}/fence"),
                "reason": "decommissioned ledger_b cluster"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ret.status().as_u16(), 200);

        // Now fence-sync acknowledges ledger_a (Epoch 3) and unblocks writes!
        let sync = client
            .post(format!("http://{a_addr}/admin/fence-sync"))
            .send()
            .await
            .unwrap();
        assert_eq!(sync.status().as_u16(), 200);
        assert_eq!(
            client
                .post(format!("http://{d_addr}/proxy/ledger_a/write"))
                .header("x-cordon-test-peer", "10.74.0.4")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );

        // Confirm pre-commit intent AND post-commit retirement were durably recorded in audit.jsonl.
        let audit_log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_log.contains("FENCE_RETIREMENT_INTENT:decommissioned ledger_b cluster"));
        assert!(audit_log.contains("FENCE_TARGET_RETIRED:decommissioned ledger_b cluster"));

        dh.abort();
        ah.abort();
    }

    w_h.abort();
    up_a_h.abort();
    up_b_h.abort();
    up_c_h.abort();
}

#[tokio::test]
async fn adversarial_strict_fence_response_contract_rejects_malformed_or_incomplete_acks() {
    // Mode: 0 = 200 non-JSON "ok", 1 = 200 empty body, 2 = 200 incomplete JSON {"ok":true},
    //       3 = 200 wrong epoch, 4 = 204 No Content empty body (valid!).
    let mode = Arc::new(AtomicU16::new(0));
    let mode_srv = Arc::clone(&mode);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fence_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let m = Arc::clone(&mode_srv);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |_req: Request<Incoming>| {
                    let cur = m.load(Ordering::SeqCst);
                    async move {
                        let resp = match cur {
                            0 => Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(b"not-json-at-all")))
                                .unwrap(),
                            1 => Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            2 => Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                .unwrap(),
                            3 => Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(
                                    br#"{"workload":"wl-ack","highest_epoch":1}"#,
                                )))
                                .unwrap(),
                            _ => Response::builder()
                                .status(204)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{fence_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: Some(format!("http://{fence_addr}/fence")),
        },
    );
    let cfg = HostConfig {
        require_attest: false,
        verify_guest_call: false,
        upstream_timeout_ms: 500,
        routes,
        ..Default::default()
    };

    let mock = MockHosted::new();
    mock.register("10.75.0.2", make_placed("mch_ak_p", "wl-ack", None));
    mock.register(
        "10.75.0.3",
        make_placed("mch_ak_c", "wl-ack", Some("pnt_ak")),
    );
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let tmp = std::env::temp_dir().join(format!("cordon-ack-{}", uuid::Uuid::new_v4()));
    let app = HostApp::new(
        Store::open(&tmp.join("cordon.db")).unwrap(),
        cfg,
        HostedClient::new(ch),
        AuditLogger::start(tmp.join("audit.jsonl")),
        true,
    )
    .unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = dl.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = al.local_addr().unwrap();
    let dh = tokio::spawn(app.clone().serve_data(dl));
    let ah = tokio::spawn(app.clone().serve_admin(al));
    let client = reqwest::Client::new();

    let _ = client
        .get(format!("http://{d_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.75.0.2")
        .send()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("http://{d_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.75.0.3")
            .json(&attest_payload("99999999999999999999999999999999"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Mode 0: 200 non-JSON body -> rejected (502)!
    let r0 = client
        .post(format!("http://{a_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_ak_c"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status().as_u16(), 502);
    assert!(r0.text().await.unwrap().contains("malformed non-JSON"));

    // Mode 1: 200 empty body -> rejected (502)!
    mode.store(1, Ordering::SeqCst);
    let r1 = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 502);
    assert!(r1.text().await.unwrap().contains("empty body on HTTP 200"));

    // Mode 2: 200 incomplete JSON {"ok":true} -> rejected (502)!
    mode.store(2, Ordering::SeqCst);
    let r2 = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 502);
    assert!(r2.text().await.unwrap().contains("missing 'workload'"));

    // Mode 3: 200 highest_epoch < required_epoch -> rejected (502)!
    mode.store(3, Ordering::SeqCst);
    let r3 = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status().as_u16(), 502);
    assert!(r3
        .text()
        .await
        .unwrap()
        .contains("effective epoch 1 < required 2"));

    // Mode 4: HTTP 204 No Content with empty body -> accepted (200 OK) and clears outbox!
    mode.store(4, Ordering::SeqCst);
    let r4 = client
        .post(format!("http://{a_addr}/admin/fence-sync"))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status().as_u16(), 200);
    assert!(app.store.pending_downstream_fences().is_empty());

    dh.abort();
    ah.abort();
    w_h.abort();
    srv.abort();
}

#[tokio::test]
async fn adversarial_fence_retire_fails_safely_on_audit_enqueue_and_flush_failure_then_recovers() {
    let (up_addr, up, up_h) = ControllableUpstream::spawn().await;

    let make_cfg = || {
        let mut routes = HashMap::new();
        routes.insert(
            "ledger".to_owned(),
            RouteConfig {
                upstream: format!("http://{up_addr}"),
                fenced: true,
                secret_header: None,
                secret_env: None,
                secret_prefix: None,
                require_label: None,
                fence_url: Some(format!("http://{up_addr}/fence")),
            },
        );
        HostConfig {
            require_attest: false,
            verify_guest_call: false,
            upstream_timeout_ms: 500,
            routes,
            ..Default::default()
        }
    };

    let mock = MockHosted::new();
    mock.register("10.76.0.2", make_placed("mch_rt_p", "wl-ret-audit", None));
    mock.register(
        "10.76.0.3",
        make_placed("mch_rt_c", "wl-ret-audit", Some("pnt_rt")),
    );
    let (w_addr, w_h) = mock.spawn_tcp().await;
    let tmp = std::env::temp_dir().join(format!("cordon-ret-audit-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("cordon.db");
    let audit_path = tmp.join("audit.jsonl");

    // Block audit_path by creating a directory at that exact path (simulates audit disk/flush failure).
    std::fs::create_dir_all(&audit_path).unwrap();

    let ch = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let audit = AuditLogger::start_with_limits(audit_path.clone(), 8, 64 * 1024);
    let app = HostApp::new(
        Store::open(&db_path).unwrap(),
        make_cfg(),
        HostedClient::new(ch),
        audit.clone(),
        true,
    )
    .unwrap();
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = dl.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = al.local_addr().unwrap();
    let dh = tokio::spawn(app.clone().serve_data(dl));
    let ah = tokio::spawn(app.clone().serve_admin(al));
    let client = reqwest::Client::new();

    // Create a pending fence with 1 final target ("ledger") by failing downstream fence (500).
    let _ = client
        .get(format!("http://{d_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.76.0.2")
        .send()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("http://{d_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.76.0.3")
            .json(&attest_payload("abababababababababababababababab"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    up.fence_status.store(500, Ordering::SeqCst);
    assert_eq!(
        client
            .post(format!("http://{a_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_rt_c"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        502
    );

    let retire_body = serde_json::json!({
        "workload_id": "wl-ret-audit",
        "route_name": "ledger",
        "fence_url": format!("http://{up_addr}/fence"),
        "reason": "decommissioned ledger"
    });

    // 1. Audit disk/flush failure on final-target retirement -> MUST return 503, outbox MUST stay intact, writes MUST stay 503!
    let r_flush_fail = client
        .post(format!("http://{a_addr}/admin/fence-retire"))
        .json(&retire_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_flush_fail.status().as_u16(), 503);
    assert!(r_flush_fail
        .text()
        .await
        .unwrap()
        .contains("audit-persistence-failed"));
    assert_eq!(app.store.pending_downstream_fences().len(), 1);
    assert_eq!(
        client
            .post(format!("http://{d_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.76.0.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );

    // 2. Audit enqueue failure (shut down audit logger) -> MUST return 503, outbox MUST stay intact!
    let _ = audit.shutdown().await;
    let r_enq_fail = client
        .post(format!("http://{a_addr}/admin/fence-retire"))
        .json(&retire_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_enq_fail.status().as_u16(), 503);
    assert!(r_enq_fail
        .text()
        .await
        .unwrap()
        .contains("audit-enqueue-failed"));
    assert_eq!(app.store.pending_downstream_fences().len(), 1);

    dh.abort();
    ah.abort();

    // 3. Recovery: remove blocking directory at audit_path, restart host with healthy audit logger ->
    //    retirement succeeds (200), durable audit record exists with matching audit_req_id, and writes unblock!
    std::fs::remove_dir(&audit_path).unwrap();
    let ch2 = connect_worker(&format!("tcp://{w_addr}")).await.unwrap();
    let app2 = HostApp::new(
        Store::open(&db_path).unwrap(),
        make_cfg(),
        HostedClient::new(ch2),
        AuditLogger::start(audit_path.clone()),
        true,
    )
    .unwrap();
    let dl2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr2 = dl2.local_addr().unwrap();
    let al2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr2 = al2.local_addr().unwrap();
    let dh2 = tokio::spawn(app2.clone().serve_data(dl2));
    let ah2 = tokio::spawn(app2.clone().serve_admin(al2));

    let r_ok = client
        .post(format!("http://{a_addr2}/admin/fence-retire"))
        .json(&retire_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status().as_u16(), 200);
    let ok_json: serde_json::Value = r_ok.json().await.unwrap();
    let req_id = ok_json["audit_req_id"].as_str().unwrap();
    assert!(app2.store.pending_downstream_fences().is_empty());

    // Verify exact durable pre-commit intent (status 0) and post-commit completion (status 200) on disk.
    let audit_content = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_content.contains(req_id));
    assert!(audit_content.contains("FENCE_RETIREMENT_INTENT:decommissioned ledger"));
    assert!(audit_content.contains("\"status\":0"));
    assert!(audit_content.contains("FENCE_TARGET_RETIRED:decommissioned ledger"));

    // Writes now succeed (200 OK).
    assert_eq!(
        client
            .post(format!("http://{d_addr2}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.76.0.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    dh2.abort();
    ah2.abort();
    w_h.abort();
    up_h.abort();
}
