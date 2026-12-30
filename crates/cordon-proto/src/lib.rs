#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod virtax {
    pub mod machine {
        tonic::include_proto!("virtax.machine");
    }
    pub mod cluster {
        tonic::include_proto!("virtax.cluster");
    }
    pub mod init {
        tonic::include_proto!("virtax.init");
    }
}

pub mod cordon {
    pub mod guest {
        tonic::include_proto!("cordon.guest");
    }
}

use serde::{Deserialize, Serialize};

/// Shared response for `GET /v1/whoami` (allowed even while QUARANTINED).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhoAmIResponse {
    pub machine_id: String,
    pub from_point: Option<String>,
    pub workload: String,
    pub state: String,
}

/// Shared request for `POST /v1/attest` from `cordon-agent` to `cordon-host`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestRequest {
    pub new_machine_id_hash: String,
    pub sockets_destroyed: u64,
    pub signaled_pids: Vec<i32>,
    pub hook_moment: String,
    pub hygiene_ms: u64,
    pub freeze_mode: String,
}

/// Shared response for `POST /v1/attest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestResponse {
    pub machine_id: String,
    pub workload: String,
    pub epoch: u64,
    pub state: String,
}
