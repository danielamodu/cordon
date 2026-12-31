use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostConfig {
    /// Policy on `/v1/attest` for a forked VM when a workload already has an active epoch:
    /// `"standby"` (default, safe) or `"auto-promote"`.
    pub on_fork: OnForkPolicy,
    /// Require `/v1/attest` even for freshly booted VMs (`from == None`).
    pub require_attest: bool,
    /// Upstream HTTP request timeout in milliseconds (prevents hung upstreams from stalling promote).
    pub upstream_timeout_ms: u64,
    /// Maximum drain window before cancelling prior-epoch in-flight requests on `promote()`.
    pub promote_drain_ms: u64,
    /// Maximum proxy request/response body size in bytes.
    pub max_body_bytes: usize,
    /// Admin API bind address (host-only loopback by default).
    pub admin_bind: String,
    /// Optional path to a custom root CA PEM file for verified upstream rustls TLS.
    pub ca_cert_pem: Option<String>,
    /// Verify `/v1/attest` by calling back into `cordon-agent` via `virtax.cluster.Hosted/Call`
    /// (`/cordon.guest.Status/Inspect`). Enabled by default so arbitrary guest processes cannot spoof attest.
    #[serde(default = "default_true")]
    pub verify_guest_call: bool,
    /// Guest service name to invoke via `Hosted/Call` during attestation verification.
    #[serde(default = "default_guest_service")]
    pub guest_service_name: String,
    /// Named proxy routes (`GET/POST http://<host_at>/proxy/<route>/<rest>`).
    pub routes: HashMap<String, RouteConfig>,
}

fn default_guest_service() -> String {
    "cordon-agent".to_owned()
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            on_fork: OnForkPolicy::Standby,
            require_attest: false,
            upstream_timeout_ms: 2000,
            promote_drain_ms: 100,
            max_body_bytes: 10 * 1024 * 1024,
            admin_bind: "127.0.0.1:9400".to_owned(),
            ca_cert_pem: None,
            verify_guest_call: true,
            guest_service_name: default_guest_service(),
            routes: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OnForkPolicy {
    Standby,
    AutoPromote,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Upstream base URL, e.g. `https://ledger.internal:8443` or `http://10.64.0.10:8080`.
    pub upstream: String,
    /// Whether requests on this route require active fencing epoch ownership (default: true).
    #[serde(default = "default_true")]
    pub fenced: bool,
    /// Optional header name to inject with secret value (e.g. `Authorization`).
    pub secret_header: Option<String>,
    /// Environment variable name holding the secret (populated from Virtax secret store).
    pub secret_env: Option<String>,
    /// Optional prefix before secret value (e.g. `"Bearer "`).
    pub secret_prefix: Option<String>,
    /// Optional label requirement: `labels[key] == value`.
    pub require_label: Option<HashMap<String, String>>,
    /// Optional downstream fence notification endpoint (e.g. `https://ledger/fence`).
    /// When set, `cordon-host` pushes `(X-Cordon-Workload, X-Cordon-Epoch)` on every promotion
    /// before returning 200 OK so even already-received slow upstream writes are rejected.
    #[serde(default)]
    pub fence_url: Option<String>,
}

fn default_true() -> bool {
    true
}

impl HostConfig {
    /// Load from `--config=<path>`. Handles Virtax's `"null"` JSON file cleanly when `config` is omitted.
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading host config {}", path.display()))?;
        Self::parse_json(&raw)
    }

    pub fn parse_json(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Self::default());
        }
        let cfg: Self = serde_json::from_str(trimmed).context("parsing host config JSON")?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_virtax_null_config_without_panicking() {
        let cfg = HostConfig::parse_json("null").expect("null config");
        assert_eq!(cfg.on_fork, OnForkPolicy::Standby);
        assert_eq!(cfg.upstream_timeout_ms, 2000);
        assert!(cfg.routes.is_empty());
    }
}
