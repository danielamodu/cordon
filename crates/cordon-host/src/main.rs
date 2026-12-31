use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, Result};
use cordon_host::audit::AuditLogger;
use cordon_host::config::HostConfig;
use cordon_host::server::HostApp;
use cordon_host::store::Store;
use cordon_host::transport::connect_worker;
use cordon_proto::virtax::cluster::hosted_client::HostedClient;
use tokio::net::TcpListener;
use tracing::info;

struct Args {
    listen: IpAddr,
    port: u16,
    config: PathBuf,
    worker: String,
    admin_bind: Option<String>,
    allow_test_peer_header: bool,
}

fn parse_args() -> Result<Args> {
    let mut listen: Option<IpAddr> = None;
    let mut port: u16 = 80;
    let mut config: Option<PathBuf> = None;
    let mut worker: Option<String> = None;
    let mut admin_bind: Option<String> = None;
    let mut allow_test_peer_header = false;

    for arg in std::env::args().skip(1) {
        if let Some(v) = arg.strip_prefix("--listen=") {
            listen = Some(v.parse().context("parsing --listen=")?);
        } else if let Some(v) = arg.strip_prefix("--port=") {
            port = v.parse().context("parsing --port=")?;
        } else if let Some(v) = arg.strip_prefix("--config=") {
            config = Some(PathBuf::from(v));
        } else if let Some(v) = arg.strip_prefix("--worker=") {
            worker = Some(v.to_owned());
        } else if let Some(v) = arg.strip_prefix("--admin-bind=") {
            admin_bind = Some(v.to_owned());
        } else if arg == "--allow-test-peer-header" {
            allow_test_peer_header = true;
        }
    }

    Ok(Args {
        listen: listen.context("missing --listen=<ip>")?,
        port,
        config: config.context("missing --config=<path>")?,
        worker: worker.context("missing --worker=<socket-or-tcp>")?,
        admin_bind,
        allow_test_peer_header,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = parse_args()?;
    let cfg = HostConfig::load_file(&args.config)?;
    let data_dir =
        PathBuf::from(std::env::var("VIRTAX_DATA").unwrap_or_else(|_| "./cordon-data".to_owned()));
    let store = Store::open(&data_dir.join("cordon.db"))?;
    let audit = AuditLogger::start(data_dir.join("audit.jsonl"));

    let channel = connect_worker(&args.worker).await?;
    let worker = HostedClient::new(channel);
    let admin_addr: SocketAddr = args
        .admin_bind
        .unwrap_or_else(|| cfg.admin_bind.clone())
        .parse()
        .context("parsing admin_bind")?;

    if !admin_addr.ip().is_loopback() {
        let token_set = std::env::var("CORDON_ADMIN_TOKEN")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if !token_set {
            anyhow::bail!(
                "refusing to bind non-loopback admin plane ({admin_addr}) without CORDON_ADMIN_TOKEN"
            );
        }
    }

    let app = HostApp::new(store, cfg, worker, audit, args.allow_test_peer_header)?;
    match app.recover_pending_fences().await {
        Ok(recovered) if !recovered.is_empty() => {
            info!(?recovered, "recovered pending downstream fences on startup");
        }
        Ok(_) => {}
        Err(fails) => {
            tracing::warn!(?fails, "pending downstream fences remain incomplete on startup; affected workloads stay blocked (503)");
        }
    }

    let data_addr = SocketAddr::new(args.listen, args.port);
    let data_listener = TcpListener::bind(data_addr)
        .await
        .with_context(|| format!("binding data plane on {data_addr}"))?;
    let admin_listener = TcpListener::bind(admin_addr)
        .await
        .with_context(|| format!("binding admin plane on {admin_addr}"))?;

    info!(%data_addr, %admin_addr, data_dir = %data_dir.display(), "cordon-host listening");

    let app_admin = app.clone();
    tokio::try_join!(
        app.serve_data(data_listener),
        app_admin.serve_admin(admin_listener)
    )?;
    Ok(())
}
