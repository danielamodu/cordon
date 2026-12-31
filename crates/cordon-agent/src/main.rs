use anyhow::{Context, Result};
use cordon_agent::CordonGuestService;
use cordon_proto::cordon::guest::status_server::StatusServer;
use cordon_proto::virtax::init::guest_server::GuestServer;
use tracing::info;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Virtax init passes the Unix socket path as the last argument.
    let target = std::env::args()
        .next_back()
        .context("virtax-init passes socket path as last argument")?;

    let svc = CordonGuestService::default();

    if let Some(addr) = target.strip_prefix("tcp://") {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        info!(%addr, "cordon-agent listening on TCP");
        tonic::transport::Server::builder()
            .add_service(GuestServer::new(svc.clone()))
            .add_service(StatusServer::new(svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await?;
        return Ok(());
    }

    #[cfg(unix)]
    {
        match std::fs::remove_file(&target) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let listener = tokio::net::UnixListener::bind(&target)
            .with_context(|| format!("binding guest service socket {target}"))?;
        info!(socket = %target, "cordon-agent listening on UDS");
        tonic::transport::Server::builder()
            .add_service(GuestServer::new(svc.clone()))
            .add_service(StatusServer::new(svc))
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
            .await?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        anyhow::bail!(
            "Unix socket target '{target}' requires Unix; pass tcp://127.0.0.1:<port> on Windows"
        );
    }
}
