pub mod audit;
pub mod config;
pub mod server;
pub mod store;
pub mod transport;

pub mod mock_worker {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::{Arc, RwLock};

    use cordon_proto::virtax::cluster::hosted_server::{Hosted, HostedServer};
    use cordon_proto::virtax::cluster::{
        HostedCallRequest, HostedChunk, Placed, WhoIsRequest,
    };
    use futures::Stream;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Request, Response, Status, Streaming};

    #[derive(Clone, Default)]
    pub struct MockHosted {
        by_ip: Arc<RwLock<HashMap<String, Placed>>>,
    }

    impl MockHosted {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn register(&self, ip: impl Into<String>, placed: Placed) {
            self.by_ip.write().unwrap().insert(ip.into(), placed);
        }

        pub fn remove(&self, ip: &str) {
            self.by_ip.write().unwrap().remove(ip);
        }

        pub async fn spawn_tcp(self) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = tonic::transport::Server::builder()
                    .add_service(HostedServer::new(self))
                    .serve_with_incoming(TcpListenerStream::new(listener))
                    .await;
            });
            (addr, handle)
        }
    }

    #[tonic::async_trait]
    impl Hosted for MockHosted {
        async fn who_is(&self, request: Request<WhoIsRequest>) -> Result<Response<Placed>, Status> {
            let ip = request.into_inner().address;
            let map = self.by_ip.read().unwrap();
            match map.get(&ip) {
                Some(placed) => Ok(Response::new(placed.clone())),
                None => Err(Status::not_found(format!(
                    "no machine on this worker has address {ip}"
                ))),
            }
        }

        type CallStream =
            Pin<Box<dyn Stream<Item = Result<HostedChunk, Status>> + Send + 'static>>;

        async fn call(
            &self,
            _request: Request<Streaming<HostedCallRequest>>,
        ) -> Result<Response<Self::CallStream>, Status> {
            Err(Status::unimplemented("mock Call not used in unit tests"))
        }
    }

    #[tokio::test]
    async fn mock_whois_resolves_placed_with_labels_and_from_point() {
        use cordon_proto::virtax::cluster::hosted_client::HostedClient;

        let mock = MockHosted::new();
        let mut labels = HashMap::new();
        labels.insert("cordon.workload".to_owned(), "ledger-writer".to_owned());
        mock.register(
            "10.64.0.2",
            Placed {
                id: "mch_parent_01".to_owned(),
                name: "writer-parent".to_owned(),
                labels: labels.clone(),
                from: None,
                ..Default::default()
            },
        );
        mock.register(
            "10.64.0.3",
            Placed {
                id: "mch_child_02".to_owned(),
                name: "writer-child".to_owned(),
                labels,
                from: Some("pnt_snapshot_01".to_owned()),
                ..Default::default()
            },
        );

        let (addr, handle) = mock.spawn_tcp().await;
        let ch = crate::transport::connect_worker(&format!("tcp://{addr}"))
            .await
            .expect("connect to mock Hosted");
        let mut client = HostedClient::new(ch);

        let parent = client
            .who_is(WhoIsRequest {
                address: "10.64.0.2".to_owned(),
            })
            .await
            .expect("parent WhoIs")
            .into_inner();
        assert_eq!(parent.id, "mch_parent_01");
        assert_eq!(
            parent.labels.get("cordon.workload").map(String::as_str),
            Some("ledger-writer")
        );
        assert_eq!(parent.from, None);

        let child = client
            .who_is(WhoIsRequest {
                address: "10.64.0.3".to_owned(),
            })
            .await
            .expect("child WhoIs")
            .into_inner();
        assert_eq!(child.id, "mch_child_02");
        assert_eq!(child.from.as_deref(), Some("pnt_snapshot_01"));

        let missing = client
            .who_is(WhoIsRequest {
                address: "10.64.0.99".to_owned(),
            })
            .await;
        assert!(missing.is_err());

        handle.abort();
    }
}
