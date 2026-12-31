use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cordon_host::audit::AuditLogger;
use cordon_host::config::{HostConfig, OnForkPolicy, RouteConfig};
use cordon_host::mock_worker::MockHosted;
use cordon_host::server::HostApp;
use cordon_host::store::Store;
use cordon_host::transport::connect_worker;
use cordon_proto::virtax::cluster::hosted_client::HostedClient;
use cordon_proto::virtax::cluster::Placed;
use cordon_proto::{AttestRequest, WhoAmIResponse};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedUpstreamReq {
    auth: Option<String>,
    cordon_machine: Option<String>,
    cordon_epoch: Option<String>,
    forged_header: Option<String>,
}

async fn spawn_mock_upstream() -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<CapturedUpstreamReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let hdrs = req.headers();
                        let cap = CapturedUpstreamReq {
                            auth: hdrs
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned),
                            cordon_machine: hdrs
                                .get("x-cordon-machine")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned),
                            cordon_epoch: hdrs
                                .get("x-cordon-epoch")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned),
                            forged_header: hdrs
                                .get("x-cordon-forged")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned),
                        };
                        seen.lock().unwrap().push(cap);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"accepted":true}"#)))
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

    (addr, seen, handle)
}

#[tokio::test]
async fn proxy_integration_enforces_quarantine_standby_fencing_and_secret_injection() {
    let secret_env = "CORDON_TEST_PROXY_SECRET";
    let secret_val = "SENTINEL_CORDON_PROXY_9999";
    std::env::set_var(secret_env, secret_val);

    let (upstream_addr, seen, upstream_handle) = spawn_mock_upstream().await;

    let mock_worker = MockHosted::new();
    let mut labels = HashMap::new();
    labels.insert("cordon.workload".to_owned(), "ledger-writer".to_owned());
    mock_worker.register(
        "10.64.0.2",
        Placed {
            id: "mch_parent".to_owned(),
            name: "parent".to_owned(),
            labels: labels.clone(),
            from: None,
            ..Default::default()
        },
    );
    mock_worker.register(
        "10.64.0.3",
        Placed {
            id: "mch_child".to_owned(),
            name: "child".to_owned(),
            labels,
            from: Some("pnt_snap_1".to_owned()),
            ..Default::default()
        },
    );
    mock_worker.set_inspect("mch_child", "a1b2c3d4e5f60718293a4b5c6d7e8f90");
    let (worker_addr, worker_handle) = mock_worker.spawn_tcp().await;

    let tmp = std::env::temp_dir().join(format!("cordon-proxy-int-{}", uuid::Uuid::new_v4()));
    let store = Store::open(&tmp.join("cordon.db")).unwrap();
    let audit = AuditLogger::start(tmp.join("audit.jsonl"));

    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{upstream_addr}"),
            fenced: true,
            secret_header: Some("Authorization".to_owned()),
            secret_env: Some(secret_env.to_owned()),
            secret_prefix: Some("Bearer ".to_owned()),
            require_label: None,
            fence_url: None,
        },
    );
    let cfg = HostConfig {
        on_fork: OnForkPolicy::Standby,
        require_attest: false,
        routes,
        ..Default::default()
    };

    let ch = connect_worker(&format!("tcp://{worker_addr}"))
        .await
        .unwrap();
    let app = HostApp::new(store, cfg, HostedClient::new(ch), audit, true).unwrap();

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let data_handle = tokio::spawn(app.clone().serve_data(data_listener));
    let admin_handle = tokio::spawn(app.clone().serve_admin(admin_listener));

    // Reuse one reqwest client (HTTP/1.1 keep-alive pool) to prove fenced parent is rejected even on reused connections.
    let parent_client = reqwest::Client::builder().http1_only().build().unwrap();
    let child_client = reqwest::Client::builder().http1_only().build().unwrap();
    let admin_client = reqwest::Client::new();

    // 1. Parent (Epoch 1) writes successfully; guest-forged X-Cordon-* and Authorization are stripped; real secret injected.
    let r1 = parent_client
        .post(format!("http://{data_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.2")
        .header("x-cordon-epoch", "999")
        .header("x-cordon-forged", "evil")
        .header("authorization", "Bearer FAKE_GUEST_TOKEN")
        .body(r#"{"tx":1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);
    let r1_body = r1.text().await.unwrap();
    assert!(!r1_body.contains(secret_val), "guest must never see secret");

    {
        let log = seen.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(
            log[0].auth.as_deref(),
            Some("Bearer SENTINEL_CORDON_PROXY_9999")
        );
        assert_eq!(log[0].cordon_machine.as_deref(), Some("mch_parent"));
        assert_eq!(log[0].cordon_epoch.as_deref(), Some("1"));
        assert_eq!(
            log[0].forged_header, None,
            "forged X-Cordon-* must be stripped"
        );
    }

    // 2. Forked child hits /proxy/ledger BEFORE attestation -> 423 Locked (QUARANTINED).
    let r_q = child_client
        .post(format!("http://{data_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .send()
        .await
        .unwrap();
    assert_eq!(r_q.status().as_u16(), 423);

    // 3. Quarantined child can still call GET /v1/whoami.
    let who: WhoAmIResponse = child_client
        .get(format!("http://{data_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who.machine_id, "mch_child");
    assert_eq!(who.state, "QUARANTINED");

    // 4a. Spoofed attestations MUST be rejected (non-32-hex -> 400, mismatched Hosted/Call -> 403)!
    let r_bad_fmt = child_client
        .post(format!("http://{data_addr}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .json(&AttestRequest {
            new_machine_id_hash: "deadbeef".to_owned(),
            sockets_destroyed: 0,
            signaled_pids: vec![],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 1,
            freeze_mode: "cgroup2".to_owned(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_fmt.status().as_u16(), 400);

    let r_spoof = child_client
        .post(format!("http://{data_addr}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .json(&AttestRequest {
            new_machine_id_hash: "ffffffffffffffffffffffffffffffff".to_owned(),
            sockets_destroyed: 0,
            signaled_pids: vec![],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 1,
            freeze_mode: "cgroup2".to_owned(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_spoof.status().as_u16(), 403);

    // 4b. Genuine attestation verified via Hosted/Call Inspect -> moves to STANDBY (still 409 on fenced write until promoted!).
    let r_att = child_client
        .post(format!("http://{data_addr}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .json(&AttestRequest {
            new_machine_id_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90".to_owned(),
            sockets_destroyed: 2,
            signaled_pids: vec![42],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 5,
            freeze_mode: "cgroup2".to_owned(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_att.status().as_u16(), 200);

    let r_standby = child_client
        .post(format!("http://{data_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .send()
        .await
        .unwrap();
    assert_eq!(r_standby.status().as_u16(), 409);
    assert_eq!(
        r_standby
            .headers()
            .get("x-cordon-error")
            .and_then(|v| v.to_str().ok()),
        Some("standby-not-promoted")
    );

    // 5. Promote child via admin API -> Epoch 2.
    let r_prom = admin_client
        .post(format!("http://{admin_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_child"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_prom.status().as_u16(), 200);

    // 6. Parent retries over existing keep-alive client -> 409 stale-epoch + Connection: close!
    let r_fenced = parent_client
        .post(format!("http://{data_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.2")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fenced.status().as_u16(), 409);
    assert_eq!(
        r_fenced
            .headers()
            .get("x-cordon-error")
            .and_then(|v| v.to_str().ok()),
        Some("stale-epoch")
    );

    // 7. Child writes with Epoch 2 -> 200 OK!
    let r_child_ok = child_client
        .post(format!("http://{data_addr}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .send()
        .await
        .unwrap();
    assert_eq!(r_child_ok.status().as_u16(), 200);

    {
        let log = seen.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].cordon_machine.as_deref(), Some("mch_child"));
        assert_eq!(log[1].cordon_epoch.as_deref(), Some("2"));
    }

    data_handle.abort();
    admin_handle.abort();
    worker_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_regression_autopromote_terminal_failure_and_concurrent_point_revocation() {
    let (upstream_addr, _seen, upstream_handle) = spawn_mock_upstream().await;
    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{upstream_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: None,
        },
    );

    let cfg = HostConfig {
        on_fork: OnForkPolicy::AutoPromote,
        require_attest: false,
        verify_guest_call: false,
        promote_drain_ms: 80,
        routes,
        ..Default::default()
    };

    let make_placed = |id: &str, wl: &str, from: Option<&str>| Placed {
        id: id.to_owned(),
        name: id.to_owned(),
        labels: HashMap::from([("cordon.workload".to_owned(), wl.to_owned())]),
        from: from.map(ToOwned::to_owned),
        ..Default::default()
    };

    let mock_worker = MockHosted::new();
    mock_worker.register("10.64.9.2", make_placed("mch_ap_parent", "wl-ap", None));
    mock_worker.register(
        "10.64.9.3",
        make_placed("mch_ap_revoked", "wl-ap", Some("pnt_ap_1")),
    );
    mock_worker.register(
        "10.64.9.4",
        make_placed("mch_ap_child2", "wl-ap", Some("pnt_ap_2")),
    );
    let (worker_addr, worker_handle) = mock_worker.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{worker_addr}"))
        .await
        .unwrap();
    let worker_client = HostedClient::new(ch);

    let tmp = std::env::temp_dir().join(format!("cordon-ap-reg-{}", uuid::Uuid::new_v4()));
    let store = Store::open(&tmp.join("cordon.db")).unwrap();
    let audit = AuditLogger::start(tmp.join("audit.jsonl"));
    let app = HostApp::new(store, cfg, worker_client, audit, true).unwrap();

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let data_handle = tokio::spawn(app.clone().serve_data(data_listener));
    let admin_handle = tokio::spawn(app.clone().serve_admin(admin_listener));

    let client = reqwest::Client::new();

    // Activate parent (Epoch 1).
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.9.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Register & revoke child (mch_ap_revoked -> REVOKED terminal state).
    let _ = client
        .get(format!("http://{data_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.64.9.3")
        .send()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("http://{admin_addr}/admin/revoke"))
            .json(&serde_json::json!({"machine_id": "mch_ap_revoked"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Failed AutoPromote attest from terminal REVOKED child -> 403; active parent MUST NOT be poisoned!
    assert_eq!(
        client
            .post(format!("http://{data_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.64.9.3")
            .json(&AttestRequest {
                new_machine_id_hash: "cccccccccccccccccccccccccccccccc".to_owned(),
                sockets_destroyed: 0,
                signaled_pids: vec![],
                hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
                hygiene_ms: 1,
                freeze_mode: "cgroup2".to_owned(),
            })
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.9.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200,
        "failed AutoPromote attest poisoned active parent!"
    );

    // Concurrent point revocation while child2 auto-promotes from pnt_ap_2:
    // Both operations must serialize cleanly and leave child2 revoked afterward.
    let attest_fut = client
        .post(format!("http://{data_addr}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.9.4")
        .json(&AttestRequest {
            new_machine_id_hash: "dddddddddddddddddddddddddddddddd".to_owned(),
            sockets_destroyed: 0,
            signaled_pids: vec![],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 1,
            freeze_mode: "cgroup2".to_owned(),
        })
        .send();
    let revoke_fut = client
        .post(format!("http://{admin_addr}/admin/revoke"))
        .json(&serde_json::json!({"point_id": "pnt_ap_2"}))
        .send();
    let (r_att, r_rev) = tokio::join!(attest_fut, revoke_fut);
    assert_eq!(r_rev.unwrap().status().as_u16(), 200);
    let _ = r_att.unwrap();

    // After revoke_point("pnt_ap_2"), mch_ap_child2 MUST be rejected with 403!
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.9.4")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    data_handle.abort();
    admin_handle.abort();
    worker_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_integration_hung_upstream_does_not_deadlock_promote() {
    let hung_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hung_addr = hung_listener.local_addr().unwrap();
    let hung_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = hung_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|_req: Request<Incoming>| async move {
                    // Simulate a stalled upstream that hangs for 10 seconds.
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"late"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mock_worker = MockHosted::new();
    let mut labels = HashMap::new();
    labels.insert("cordon.workload".to_owned(), "stalled-wl".to_owned());
    mock_worker.register(
        "10.64.0.2",
        Placed {
            id: "mch_p".to_owned(),
            name: "p".to_owned(),
            labels: labels.clone(),
            from: None,
            ..Default::default()
        },
    );
    mock_worker.register(
        "10.64.0.3",
        Placed {
            id: "mch_c".to_owned(),
            name: "c".to_owned(),
            labels,
            from: Some("pnt_1".to_owned()),
            ..Default::default()
        },
    );
    mock_worker.set_inspect("mch_c", "11223344556677889900aabbccddeeff");
    let (worker_addr, worker_handle) = mock_worker.spawn_tcp().await;

    let tmp = std::env::temp_dir().join(format!("cordon-hung-{}", uuid::Uuid::new_v4()));
    let store = Store::open(&tmp.join("cordon.db")).unwrap();
    let audit = AuditLogger::start(tmp.join("audit.jsonl"));

    let mut routes = HashMap::new();
    routes.insert(
        "hung".to_owned(),
        RouteConfig {
            upstream: format!("http://{hung_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: None,
        },
    );
    let cfg = HostConfig {
        on_fork: OnForkPolicy::Standby,
        promote_drain_ms: 80,
        upstream_timeout_ms: 5000,
        routes,
        ..Default::default()
    };

    let ch = connect_worker(&format!("tcp://{worker_addr}"))
        .await
        .unwrap();
    let app = HostApp::new(store, cfg, HostedClient::new(ch), audit, true).unwrap();
    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let data_handle = tokio::spawn(app.clone().serve_data(data_listener));
    let admin_handle = tokio::spawn(app.clone().serve_admin(admin_listener));

    let client = reqwest::Client::new();
    // Register parent and attest child so child is STANDBY.
    let _ = client
        .get(format!("http://{data_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.64.0.2")
        .send()
        .await
        .unwrap();
    let _ = client
        .post(format!("http://{data_addr}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .json(&AttestRequest {
            new_machine_id_hash: "11223344556677889900aabbccddeeff".to_owned(),
            sockets_destroyed: 0,
            signaled_pids: vec![],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 1,
            freeze_mode: "sigstop".to_owned(),
        })
        .send()
        .await
        .unwrap();

    // Launch a hung Epoch-1 request from parent.
    let stalled_req = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{data_addr}/proxy/hung/op"))
                .header("x-cordon-test-peer", "10.64.0.2")
                .send()
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    // Promote MUST complete quickly (<500 ms) despite the 10-second hung upstream!
    let t0 = std::time::Instant::now();
    let prom = client
        .post(format!("http://{admin_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_c"}))
        .send()
        .await
        .unwrap();
    assert_eq!(prom.status().as_u16(), 200);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(600),
        "promote took too long: {:?}",
        t0.elapsed()
    );

    let stalled_resp = stalled_req.await.unwrap();
    assert_eq!(stalled_resp.status().as_u16(), 409);

    data_handle.abort();
    admin_handle.abort();
    worker_handle.abort();
    hung_handle.abort();
}

#[tokio::test]
async fn proxy_regression_p1_isolation_failed_promote_standby_revoke_point_revoke_and_slow_body() {
    use tokio::io::AsyncWriteExt;

    let make_placed = |id: &str, wl: &str, from: Option<&str>| Placed {
        id: id.to_owned(),
        name: id.to_owned(),
        labels: HashMap::from([("cordon.workload".to_owned(), wl.to_owned())]),
        from: from.map(ToOwned::to_owned),
        ..Default::default()
    };

    let (upstream_addr, _seen, upstream_handle) = spawn_mock_upstream().await;
    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{upstream_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: None,
        },
    );

    let cfg = HostConfig {
        require_attest: false,
        verify_guest_call: false,
        promote_drain_ms: 80,
        upstream_timeout_ms: 3000,
        routes,
        ..Default::default()
    };

    let mock_worker = MockHosted::new();
    // Workload A: parent (10.64.1.2), quarantined child q (10.64.1.3), standby child s (10.64.1.4)
    mock_worker.register("10.64.1.2", make_placed("mch_a_parent", "wl-a", None));
    mock_worker.register(
        "10.64.1.3",
        make_placed("mch_a_quar", "wl-a", Some("pnt_a_q")),
    );
    mock_worker.register(
        "10.64.1.4",
        make_placed("mch_a_standby", "wl-a", Some("pnt_a_s")),
    );
    mock_worker.register(
        "10.64.1.5",
        make_placed("mch_a_prom", "wl-a", Some("pnt_a_p")),
    );
    // Workload B: independent active parent (10.64.2.2)
    mock_worker.register("10.64.2.2", make_placed("mch_b_parent", "wl-b", None));

    let (worker_addr, worker_handle) = mock_worker.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{worker_addr}"))
        .await
        .unwrap();
    let worker_client = HostedClient::new(ch);

    let tmp = std::env::temp_dir().join(format!("cordon-p1-reg-{}", uuid::Uuid::new_v4()));
    let store = Store::open(&tmp.join("cordon.db")).unwrap();
    let audit = AuditLogger::start(tmp.join("audit.jsonl"));
    let app = HostApp::new(store, cfg, worker_client, audit, true).unwrap();

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let data_handle = tokio::spawn(app.clone().serve_data(data_listener));
    let admin_handle = tokio::spawn(app.clone().serve_admin(admin_listener));

    let client = reqwest::Client::new();

    // Activate Workload A parent and Workload B parent.
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.1.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.2.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Register quarantined child (never attested).
    assert_eq!(
        client
            .get(format!("http://{data_addr}/v1/whoami"))
            .header("x-cordon-test-peer", "10.64.1.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // P1 #1: Attempt to promote QUARANTINED child -> 409; active parent A MUST still serve 200 OK!
    assert_eq!(
        client
            .post(format!("http://{admin_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_a_quar"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.1.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200,
        "failed promotion poisoned active parent!"
    );

    // Attest standby child (10.64.1.4).
    assert_eq!(
        client
            .post(format!("http://{data_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.64.1.4")
            .json(&AttestRequest {
                new_machine_id_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                sockets_destroyed: 0,
                signaled_pids: vec![],
                hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
                hygiene_ms: 1,
                freeze_mode: "cgroup2".to_owned(),
            })
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // P1 #2: Revoke STANDBY child -> active parent A MUST still serve 200 OK!
    assert_eq!(
        client
            .post(format!("http://{admin_addr}/admin/revoke"))
            .json(&serde_json::json!({"machine_id": "mch_a_standby"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.1.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200,
        "revoking standby child disrupted active parent!"
    );

    // P1 #3: Revoke Point belonging to Workload A -> Workload B MUST remain 100% operational!
    assert_eq!(
        client
            .post(format!("http://{admin_addr}/admin/revoke"))
            .json(&serde_json::json!({"point_id": "pnt_a_q"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.2.2")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200,
        "revoking Workload A's point disrupted unrelated Workload B!"
    );

    // P1 #4: Slow/stalled request body from parent A MUST NOT block promotion of child (10.64.1.5)!
    assert_eq!(
        client
            .post(format!("http://{data_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.64.1.5")
            .json(&AttestRequest {
                new_machine_id_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                sockets_destroyed: 0,
                signaled_pids: vec![],
                hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
                hygiene_ms: 1,
                freeze_mode: "cgroup2".to_owned(),
            })
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let mut slow_sock = tokio::net::TcpStream::connect(data_addr).await.unwrap();
    slow_sock
        .write_all(
            b"POST /proxy/ledger/write HTTP/1.1\r\nHost: localhost\r\nx-cordon-test-peer: 10.64.1.2\r\nContent-Length: 4096\r\n\r\nhello",
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    let t0 = std::time::Instant::now();
    let prom = client
        .post(format!("http://{admin_addr}/admin/promote"))
        .json(&serde_json::json!({"machine_id": "mch_a_prom"}))
        .send()
        .await
        .unwrap();
    assert_eq!(prom.status().as_u16(), 200);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(500),
        "slow request body blocked promote for {:?}!",
        t0.elapsed()
    );
    drop(slow_sock);

    data_handle.abort();
    admin_handle.abort();
    worker_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_regression_downstream_fence_rejects_already_received_paused_stale_write() {
    let highest_epoch = Arc::new(Mutex::new(0u64));
    let committed_epochs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let stale_rejected = Arc::new(Mutex::new(0u64));
    let req_received = Arc::new(tokio::sync::Notify::new());
    let resume_commit = Arc::new(tokio::sync::Notify::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();

    let he = Arc::clone(&highest_epoch);
    let ce = Arc::clone(&committed_epochs);
    let sr = Arc::clone(&stale_rejected);
    let rr = Arc::clone(&req_received);
    let rc = Arc::clone(&resume_commit);

    let upstream_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let he = Arc::clone(&he);
            let ce = Arc::clone(&ce);
            let sr = Arc::clone(&sr);
            let rr = Arc::clone(&rr);
            let rc = Arc::clone(&rc);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let he = Arc::clone(&he);
                    let ce = Arc::clone(&ce);
                    let sr = Arc::clone(&sr);
                    let rr = Arc::clone(&rr);
                    let rc = Arc::clone(&rc);
                    async move {
                        let path = req.uri().path().to_owned();
                        let ep: u64 = req
                            .headers()
                            .get("x-cordon-epoch")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        if path == "/fence" {
                            let mut h = he.lock().unwrap();
                            if ep > *h {
                                *h = ep;
                            }
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                    .unwrap(),
                            );
                        }
                        // Simulate an upstream server that spawns/continues processing an already-received
                        // write even if the proxy cancels the client TCP connection!
                        if ep == 1 {
                            rr.notify_one();
                            let he2 = Arc::clone(&he);
                            let ce2 = Arc::clone(&ce);
                            let sr2 = Arc::clone(&sr);
                            let rc2 = Arc::clone(&rc);
                            let commit_task = tokio::spawn(async move {
                                rc2.notified().await;
                                let mut h = he2.lock().unwrap();
                                if ep < *h {
                                    *sr2.lock().unwrap() += 1;
                                    return false;
                                }
                                if ep > *h {
                                    *h = ep;
                                }
                                ce2.lock().unwrap().push(ep);
                                true
                            });
                            let ok = commit_task.await.unwrap_or(false);
                            let status = if ok { 200 } else { 409 };
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(br#"{"ok":false}"#)))
                                    .unwrap(),
                            );
                        }
                        let mut h = he.lock().unwrap();
                        if ep < *h {
                            *sr.lock().unwrap() += 1;
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(409)
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"error":"monotonic-epoch-violation"}"#,
                                    )))
                                    .unwrap(),
                            );
                        }
                        if ep > *h {
                            *h = ep;
                        }
                        ce.lock().unwrap().push(ep);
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

    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://{upstream_addr}"),
            fenced: true,
            secret_header: None,
            secret_env: None,
            secret_prefix: None,
            require_label: None,
            fence_url: Some(format!("http://{upstream_addr}/fence")),
        },
    );
    let cfg = HostConfig {
        require_attest: false,
        verify_guest_call: false,
        promote_drain_ms: 50,
        routes,
        ..Default::default()
    };

    let make_placed = |id: &str, wl: &str, from: Option<&str>| Placed {
        id: id.to_owned(),
        name: id.to_owned(),
        labels: HashMap::from([("cordon.workload".to_owned(), wl.to_owned())]),
        from: from.map(ToOwned::to_owned),
        ..Default::default()
    };

    let mock_worker = MockHosted::new();
    mock_worker.register(
        "10.64.8.2",
        make_placed("mch_f_parent", "wl-fence-push", None),
    );
    mock_worker.register(
        "10.64.8.3",
        make_placed("mch_f_child", "wl-fence-push", Some("pnt_f_1")),
    );
    let (worker_addr, worker_handle) = mock_worker.spawn_tcp().await;
    let ch = connect_worker(&format!("tcp://{worker_addr}"))
        .await
        .unwrap();
    let worker_client = HostedClient::new(ch);

    let tmp = std::env::temp_dir().join(format!("cordon-fence-push-{}", uuid::Uuid::new_v4()));
    let store = Store::open(&tmp.join("cordon.db")).unwrap();
    let audit = AuditLogger::start(tmp.join("audit.jsonl"));
    let app = HostApp::new(store, cfg, worker_client, audit, true).unwrap();

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let data_handle = tokio::spawn(app.clone().serve_data(data_listener));
    let admin_handle = tokio::spawn(app.clone().serve_admin(admin_listener));

    let client = reqwest::Client::new();

    // Register parent (Epoch 1) and attest child (STANDBY).
    let _ = client
        .get(format!("http://{data_addr}/v1/whoami"))
        .header("x-cordon-test-peer", "10.64.8.2")
        .send()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("http://{data_addr}/v1/attest"))
            .header("x-cordon-test-peer", "10.64.8.3")
            .json(&AttestRequest {
                new_machine_id_hash: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_owned(),
                sockets_destroyed: 0,
                signaled_pids: vec![],
                hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
                hygiene_ms: 1,
                freeze_mode: "cgroup2".to_owned(),
            })
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // 1. Send Epoch-1 write from parent -> arrives at upstream and PAUSES before commit!
    let paused_parent_write = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .post(format!("http://{data_addr}/proxy/ledger/write"))
                .header("x-cordon-test-peer", "10.64.8.2")
                .send()
                .await
                .unwrap()
        }
    });
    req_received.notified().await;

    // 2. Promote child to Epoch 2 -> cordon-host pushes Epoch 2 to upstream /fence BEFORE returning 200!
    assert_eq!(
        client
            .post(format!("http://{admin_addr}/admin/promote"))
            .json(&serde_json::json!({"machine_id": "mch_f_child"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // 3. Resume the already-received Epoch-1 handler inside the upstream -> MUST be rejected (0 stale commits)!
    resume_commit.notify_one();
    let _ = paused_parent_write.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    assert!(
        committed_epochs.lock().unwrap().is_empty(),
        "already-received stale Epoch 1 write MUST NOT commit after downstream /fence push!"
    );
    assert_eq!(*stale_rejected.lock().unwrap(), 1);

    // 4. Promoted child writes at Epoch 2 -> succeeds!
    assert_eq!(
        client
            .post(format!("http://{data_addr}/proxy/ledger/write"))
            .header("x-cordon-test-peer", "10.64.8.3")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(*committed_epochs.lock().unwrap(), vec![2]);

    data_handle.abort();
    admin_handle.abort();
    worker_handle.abort();
    upstream_handle.abort();
}
