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

    use cordon_proto::cordon::guest::InspectResponse;
    use cordon_proto::virtax::cluster::hosted_call_request;
    use cordon_proto::virtax::cluster::hosted_server::{Hosted, HostedServer};
    use cordon_proto::virtax::cluster::{HostedCallRequest, HostedChunk, Placed, WhoIsRequest};
    use futures::{Stream, StreamExt};
    use prost::Message;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Request, Response, Status, Streaming};

    #[derive(Clone, Default)]
    pub struct MockHosted {
        by_ip: Arc<RwLock<HashMap<String, Placed>>>,
        inspect_by_machine: Arc<RwLock<HashMap<String, InspectResponse>>>,
    }

    impl MockHosted {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn register(&self, ip: impl Into<String>, placed: Placed) {
            self.by_ip.write().unwrap().insert(ip.into(), placed);
        }

        pub fn set_inspect(&self, machine_id: impl Into<String>, hash: impl Into<String>) {
            let mid = machine_id.into();
            self.inspect_by_machine.write().unwrap().insert(
                mid.clone(),
                InspectResponse {
                    machine_id: mid,
                    machine_id_file_hash: hash.into(),
                    frozen: true,
                    hygiene_runs: 1,
                    last_hook: "HOOK_AFTER_START_FROM_POINT".to_owned(),
                },
            );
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

        type CallStream = Pin<Box<dyn Stream<Item = Result<HostedChunk, Status>> + Send + 'static>>;

        async fn call(
            &self,
            request: Request<Streaming<HostedCallRequest>>,
        ) -> Result<Response<Self::CallStream>, Status> {
            let mut stream = request.into_inner();
            let first = stream
                .next()
                .await
                .ok_or_else(|| Status::invalid_argument("missing start frame"))??;
            let Some(hosted_call_request::Request::Start(start)) = first.request else {
                return Err(Status::invalid_argument("first frame must be Start"));
            };
            let inspect = self
                .inspect_by_machine
                .read()
                .unwrap()
                .get(&start.machine)
                .cloned()
                .ok_or_else(|| Status::not_found(format!("no inspect for {}", start.machine)))?;
            let chunk = HostedChunk {
                bytes: inspect.encode_to_vec(),
            };
            Ok(Response::new(Box::pin(futures::stream::iter(vec![Ok(
                chunk,
            )]))))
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
