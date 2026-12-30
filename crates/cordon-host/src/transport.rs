use anyhow::Result;
#[cfg(not(unix))]
use anyhow::anyhow;
use tonic::transport::{Channel, Endpoint};

/// Connect to the Virtax worker `Hosted` gRPC service.
///
/// Supports:
/// - `tcp://host:port` or `http://host:port` (all platforms; used in Windows & local tests)
/// - `unix:/path/to/socket` or raw filesystem path `/path/to/socket` (`#[cfg(unix)]`; Virtax production)
pub async fn connect_worker(target: &str) -> Result<Channel> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let ch = Endpoint::from_shared(target.to_owned())?
            .connect()
            .await?;
        return Ok(ch);
    }
    if let Some(addr) = target.strip_prefix("tcp://") {
        let uri = format!("http://{addr}");
        let ch = Endpoint::from_shared(uri)?.connect().await?;
        return Ok(ch);
    }

    #[cfg(unix)]
    {
        use hyper_util::rt::TokioIo;
        use tower::service_fn;

        let path = target.strip_prefix("unix:").unwrap_or(target).to_owned();
        let ch = Endpoint::try_from("http://[::]:50051")?
            .connect_with_connector(service_fn(move |_: tonic::transport::Uri| {
                let path = path.clone();
                async move {
                    let stream = tokio::net::UnixStream::connect(path).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(stream))
                }
            }))
            .await?;
        return Ok(ch);
    }

    #[cfg(not(unix))]
    {
        Err(anyhow!(
            "Unix domain sockets are only supported on Unix targets; use tcp://127.0.0.1:<port> on Windows (got: {target})"
        ))
    }
}
