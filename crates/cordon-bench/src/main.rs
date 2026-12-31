mod ecdsa;

use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use cordon_host::config::{HostConfig, OnForkPolicy, RouteConfig};
use cordon_host::mock_worker::MockHosted;
use cordon_proto::virtax::cluster::Placed;
use cordon_proto::AttestRequest;

#[derive(Parser)]
#[command(
    name = "cordon-bench",
    about = "Adversarial correctness & benchmark harness for Cordon"
)]
struct Cli {
    #[command(subcommand)]
    cmd: BenchCmd,
}

#[derive(Subcommand)]
enum BenchCmd {
    /// Run 1,000+ concurrent racing writes across promote(), SIGKILL/restart cordon-host, and verify 0 stale writes
    Fence {
        /// Run fully locally against MockHosted + spawned cordon-host + upstream-ledger
        #[arg(long)]
        local: bool,
        /// Number of total racing write requests across parent and child
        #[arg(long, default_value_t = 1000)]
        requests: usize,
    },
    /// Run live ECDSA nonce-reuse private-key recovery attack against two forked ecdsa-signer VMs
    Ecdsa {
        #[arg(long)]
        fork1: String,
        #[arg(long)]
        fork2: String,
    },
}

fn free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn sibling_bin(name: &str) -> std::path::PathBuf {
    let cur = std::env::current_exe().unwrap();
    let dir = cur.parent().unwrap();
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    dir.join(exe)
}

async fn wait_http_ok(url: &str) -> Result<()> {
    let client = reqwest::Client::new();
    for _ in 0..80 {
        if let Ok(r) = client.get(url).send().await {
            if r.status().is_success() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("timed out waiting for {url}")
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

async fn run_local_fence(total_requests: usize) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("cordon-fence-bench-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp)?;
    let data_dir = tmp.join("virtax-data");
    std::fs::create_dir_all(&data_dir)?;

    let secret_env = "CORDON_BENCH_LEDGER_SECRET";
    let secret_val = format!("SENTINEL_CORDON_{}", uuid::Uuid::new_v4());

    // 1. Spawn upstream-ledger child process
    let ledger_port = free_port();
    let ledger_bin = sibling_bin("upstream-ledger");
    let ledger_child = Command::new(&ledger_bin)
        .arg(format!("--listen=127.0.0.1:{ledger_port}"))
        .arg(format!("--secret={secret_val}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning {}", ledger_bin.display()))?;
    let _ledger_guard = ChildGuard(Some(ledger_child));
    wait_http_ok(&format!("http://127.0.0.1:{ledger_port}/healthz")).await?;

    // 2. Spawn MockHosted worker gRPC server
    let mock = MockHosted::new();
    let mut labels = HashMap::new();
    labels.insert("cordon.workload".to_owned(), "ledger-writer".to_owned());
    mock.register(
        "10.64.0.2",
        Placed {
            id: "mch_parent".to_owned(),
            name: "parent".to_owned(),
            labels: labels.clone(),
            from: None,
            ..Default::default()
        },
    );
    mock.register(
        "10.64.0.3",
        Placed {
            id: "mch_child".to_owned(),
            name: "child".to_owned(),
            labels: labels.clone(),
            from: Some("pnt_snap_1".to_owned()),
            ..Default::default()
        },
    );
    mock.set_inspect("mch_child", "cafebabe0123456789abcdef01234567");
    mock.register(
        "10.64.0.4",
        Placed {
            id: "mch_late_fork".to_owned(),
            name: "late-fork".to_owned(),
            labels,
            from: Some("pnt_snap_1".to_owned()),
            ..Default::default()
        },
    );
    let (worker_addr, worker_handle) = mock.spawn_tcp().await;

    // 3. Write cordon-host config JSON
    let data_port = free_port();
    let admin_port = free_port();
    let mut routes = HashMap::new();
    routes.insert(
        "ledger".to_owned(),
        RouteConfig {
            upstream: format!("http://127.0.0.1:{ledger_port}"),
            fenced: true,
            secret_header: Some("Authorization".to_owned()),
            secret_env: Some(secret_env.to_owned()),
            secret_prefix: Some("Bearer ".to_owned()),
            require_label: None,
            fence_url: Some(format!("http://127.0.0.1:{ledger_port}/fence")),
        },
    );
    let cfg = HostConfig {
        on_fork: OnForkPolicy::Standby,
        require_attest: false,
        promote_drain_ms: 100,
        upstream_timeout_ms: 2000,
        admin_bind: format!("127.0.0.1:{admin_port}"),
        routes,
        ..Default::default()
    };
    let cfg_path = tmp.join("host-config.json");
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg)?)?;

    let spawn_host = || -> Result<Child> {
        let host_bin = sibling_bin("cordon-host");
        Command::new(&host_bin)
            .arg("--listen=127.0.0.1")
            .arg(format!("--port={data_port}"))
            .arg(format!("--config={}", cfg_path.display()))
            .arg(format!("--worker=tcp://{worker_addr}"))
            .arg(format!("--admin-bind=127.0.0.1:{admin_port}"))
            .arg("--allow-test-peer-header")
            .env("VIRTAX_DATA", &data_dir)
            .env(secret_env, &secret_val)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning {}", host_bin.display()))
    };

    let mut host_guard = ChildGuard(Some(spawn_host()?));
    wait_http_ok(&format!("http://127.0.0.1:{data_port}/healthz")).await?;

    let client = reqwest::Client::builder().http1_only().build()?;
    let data_base = format!("http://127.0.0.1:{data_port}");
    let admin_base = format!("http://127.0.0.1:{admin_port}");

    // Register parent (Epoch 1) and attest child (STANDBY).
    let r_p = client
        .post(format!("{data_base}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.2")
        .body("init-parent")
        .send()
        .await?;
    assert_eq!(r_p.status().as_u16(), 200);

    let r_a = client
        .post(format!("{data_base}/v1/attest"))
        .header("x-cordon-test-peer", "10.64.0.3")
        .json(&AttestRequest {
            new_machine_id_hash: "cafebabe0123456789abcdef01234567".to_owned(),
            sockets_destroyed: 1,
            signaled_pids: vec![10],
            hook_moment: "HOOK_AFTER_START_FROM_POINT".to_owned(),
            hygiene_ms: 2,
            freeze_mode: "cgroup2".to_owned(),
        })
        .send()
        .await?;
    assert_eq!(r_a.status().as_u16(), 200);

    // 4. Fire `total_requests` concurrent racing writes from parent & child while promoting mid-flight!
    let parent_ok = Arc::new(AtomicU64::new(0));
    let parent_fenced = Arc::new(AtomicU64::new(0));
    let child_ok = Arc::new(AtomicU64::new(0));
    let child_standby = Arc::new(AtomicU64::new(0));
    let half = total_requests / 2;

    let mut tasks = Vec::with_capacity(total_requests + 1);
    for i in 0..half {
        let c = client.clone();
        let url = format!("{data_base}/proxy/ledger/write");
        let p_ok = Arc::clone(&parent_ok);
        let p_f = Arc::clone(&parent_fenced);
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis((i % 25) as u64)).await;
            if let Ok(resp) = c
                .post(&url)
                .header("x-cordon-test-peer", "10.64.0.2")
                .body(format!("parent-{i}"))
                .send()
                .await
            {
                match resp.status().as_u16() {
                    200 => {
                        p_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    409 | 403 => {
                        p_f.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }));
    }
    for i in 0..half {
        let c = client.clone();
        let url = format!("{data_base}/proxy/ledger/write");
        let c_ok = Arc::clone(&child_ok);
        let c_st = Arc::clone(&child_standby);
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis((i % 25) as u64)).await;
            if let Ok(resp) = c
                .post(&url)
                .header("x-cordon-test-peer", "10.64.0.3")
                .body(format!("child-{i}"))
                .send()
                .await
            {
                match resp.status().as_u16() {
                    200 => {
                        c_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    409 => {
                        c_st.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }));
    }

    // Trigger atomic promotion mid-race!
    let prom_task = tokio::spawn({
        let c = client.clone();
        let url = format!("{admin_base}/admin/promote");
        async move {
            tokio::time::sleep(Duration::from_millis(12)).await;
            let r = c
                .post(&url)
                .json(&serde_json::json!({"machine_id": "mch_child"}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 200);
        }
    });

    for t in tasks {
        let _ = t.await;
    }
    prom_task.await?;

    // 5. Crash-safety test: SIGKILL cordon-host, restart against the SAME VIRTAX_DATA, replay parent!
    if let Some(mut c) = host_guard.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    host_guard.0 = Some(spawn_host()?);
    wait_http_ok(&format!("{data_base}/healthz")).await?;

    let replay = client
        .post(format!("{data_base}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.2")
        .body("post-crash-parent-replay")
        .send()
        .await?;
    assert_eq!(
        replay.status().as_u16(),
        409,
        "parent must remain fenced after cordon-host kill+restart"
    );

    // 6. Revoke point pnt_snap_1 -> child AND late fork from pnt_snap_1 must be rejected 403!
    let rev = client
        .post(format!("{admin_base}/admin/revoke"))
        .json(&serde_json::json!({"point_id": "pnt_snap_1"}))
        .send()
        .await?;
    assert_eq!(rev.status().as_u16(), 200);

    let late_resp = client
        .post(format!("{data_base}/proxy/ledger/write"))
        .header("x-cordon-test-peer", "10.64.0.4")
        .body("late-fork-write")
        .send()
        .await?;
    assert_eq!(
        late_resp.status().as_u16(),
        403,
        "late fork from revoked point must be immediately REVOKED"
    );

    // 7. Verify upstream-ledger linearizability: monotonically non-decreasing epochs, 0 stale rejections!
    let ledger: serde_json::Value = client
        .get(format!("http://127.0.0.1:{ledger_port}/ledger"))
        .send()
        .await?
        .json()
        .await?;
    let entries = ledger["entries"].as_array().unwrap();
    let mut max_seen_epoch = 0u64;
    let mut stale_writes_accepted = 0u64;
    for e in entries {
        let ep = e["epoch"].as_u64().unwrap();
        if ep < max_seen_epoch {
            stale_writes_accepted += 1;
        }
        if ep > max_seen_epoch {
            max_seen_epoch = ep;
        }
    }
    let ledger_stale_rej = ledger["stale_rejections"].as_u64().unwrap_or(0);

    println!(
        "FENCE BENCHMARK PASS: total_requests={} accepted_entries={} parent_ok={} parent_fenced={} child_standby={} child_ok={} crash_replay_status=409 late_fork_revoked_status=403 ledger_stale_rejections={} stale_writes_accepted={}",
        total_requests,
        entries.len(),
        parent_ok.load(Ordering::Relaxed),
        parent_fenced.load(Ordering::Relaxed),
        child_standby.load(Ordering::Relaxed),
        child_ok.load(Ordering::Relaxed),
        ledger_stale_rej,
        stale_writes_accepted
    );

    worker_handle.abort();
    assert_eq!(stale_writes_accepted, 0);
    assert_eq!(ledger_stale_rej, 0);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        BenchCmd::Fence { local, requests } => {
            if local {
                run_local_fence(requests).await?;
            } else {
                bail!("use --local for local mock-worker benchmark (live cluster mode added in Milestone 5)");
            }
        }
        BenchCmd::Ecdsa { fork1, fork2 } => {
            let outcome = ecdsa::run_live_ecdsa_attack(&fork1, &fork2).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
    }
    Ok(())
}
