# Cordon

**Virtax made live VM memory forking fast (90 ms). Cordon makes it safe.**

Cordon is a native Rust **host service + guest service** runtime layer for [Virtax](https://github.com/boxd-sh/virtax) that restores the uniqueness and security invariants broken by cloning live VM memory (`Point` forks): userspace randomness, external write authority, upstream secret isolation, `/etc/machine-id`, and stale pre-fork sockets.

---

## Live Proof Summary (Measured on Virtax `0.1.28`)

Every figure below was captured live on a real Virtax `0.1.28` cluster (`m7i-flex.large`, Linux `7.0.0-1021-aws`, `/dev/kvm`) — see [BENCHMARKS.md](BENCHMARKS.md) and the committed raw logs in [`evidence/`](evidence/).

| Invariant | Naive Virtax Fork | With Cordon |
| :--- | :--- | :--- |
| **ECDSA Signing (`ChaCha12` userspace CSPRNG)** | **Private key `d` stolen live in <1 s** (`nonce_reused: true`, `pubkey_verified: true`) | **`0/10` nonce collisions**, key recovery fails |
| **Node.js `v20.15.1` `crypto.randomBytes()` & `randomUUID()`** | **100% bit-for-bit identical across forks** (`pid: 1` never changes) | Detected & remediated via post-fork hygiene hook |
| **Split-Brain Write Authority** | Both parent & child write concurrently | Live Virtax **1,000-req cross-VM race** (`500` parent + `500` child across `promote()`): parent `500× 409`, child `500× 200`, **`0` stale writes accepted** (survives `SIGKILL`) |
| **Host-Verified Guest Attestation (`Hosted/Call`)** | Self-asserted guest POSTs | `cordon-host` verifies `machine_id_hash` via Virtax `Hosted/Call` → `/cordon.guest.Status/Inspect`; live spoof tests return **`400` / `403`** |
| **Direct Upstream Egress Bypass** | `5/5` direct connections succeed (`eth0=all`) | **`0/5` direct bypasses** (`eth0=none`), `100%` routed via `169.254.169.250` |
| **Upstream Secret in Guest RAM / Environ** | Exposed (`1` hit in guest env) | **`0` hits in guest environ, `0` hits in guest RAM** |
| **Post-Fork Zombie Keep-Alive Socket (cooperative `SIGHUP` client)** | **`3,006.18 ms`** (`TimeoutError`) | **`1.67 ms`** (`SIGHUP` pool reset on `HOOK_AFTER_START_FROM_POINT`) |
| **Proxy Overhead (`WhoIs` + `AuthSnapshot` + Secret Inject)** | `0.43 ms` p50 direct | **`1.17 ms` p50** (+`0.74 ms` overhead, `502.6 req/s`) |
| **Guest Hygiene Latency (`cgroup2` freeze → attest → thaw)** | — | **`6–18 ms`** |

---

## What It Does

Virtax's `Point` primitive clones live RAM, CPU registers, open sockets, and userspace heap state in milliseconds. Virtax's own [`build/fork` documentation](https://docs.virtax.dev/build/fork#watch-out-for) warns that while the guest kernel reseeds `/dev/urandom`, **userspace PRNGs (OpenSSL DRBG in Node.js, `Math.random`, Python `random`, Rust `ChaCha12`), `/etc/machine-id`, stale keep-alive sockets, credentials in RAM, and external write authority are silently cloned.**

Cordon solves all four using Virtax's native extension surfaces — **with zero modifications to Virtax core**:

```text
  Parent VM (10.64.0.4, Epoch 1 -> FENCED)        Child VM (10.64.0.5, from: pnt_X -> ACTIVE Epoch 2)
  ┌──────────────────────────┐                    ┌──────────────────────────────────────┐
  │ cordon-agent (gRPC Guest)│                    │ cordon-agent (virtax.init.Guest)     │
  │ before-capture: freeze   │  Point Fork (90ms) │ 1. Wakes FROZEN (cgroup2 / SIGSTOP)  │
  │ parent-only /v1/whoami   │ ─────────────────> │ 2. Regenerates /etc/machine-id       │
  │   watchdog thaws parent  │                    │ 3. Signals SIGHUP (PRNG + pool reset)│
  └────────────┬─────────────┘                    │ 4. POST 169.254.169.250/v1/attest    │
               │ --egress eth0=none               │ 5. Thaws workload ONLY after attest  │
               ▼                                  └──────────────────┬───────────────────┘
  ┌──────────────────────────────────────────────────────────────────▼───────────────────┐
  │ cordon-host (Virtax host_service at 169.254.169.250:80, admin 127.0.0.1:9400)        │
  │ 1. Unspoofable caller auth: gRPC virtax.cluster.Hosted/WhoIs(peer_ip) -> Placed      │
  │ 2. State machine: QUARANTINED (423) -> STANDBY (409) -> ACTIVE -> FENCED / REVOKED   │
  │ 3. Durable SQLite WAL ($VIRTAX_DATA) + 0-fsync AuthSnapshot + per-workload RwLock    │
  │ 4. Strips guest Authorization/X-Cordon-*, injects host secret (Virtax secret store)  │
  └──────────────────────────────────────────┬───────────────────────────────────────────┘
                                             │ Real Upstream HTTP/TLS
                                             ▼
                                  Protected Upstream Ledger
```

### Key Engineering Highlights
1. **Unspoofable Identity & Host-Verified Attestation (`WhoIs` + `Hosted/Call`):** Every request to `169.254.169.250` calls `virtax.cluster.Hosted/WhoIs(peer_ip.to_canonical())` on `--worker=` (zero IP caching) to obtain Virtax's authoritative `Placed { id, name, labels, from }`. On `/v1/attest`, `cordon-host` validates the 32-hex hash format, rejects duplicate hashes across incarnations, and calls back into the guest's privileged `cordon-agent` via `virtax.cluster.Hosted/Call` (`/cordon.guest.Status/Inspect`) so an unprivileged workload cannot forge attestation.
2. **`cgroup2` Freeze Barrier & Identity-Verified Parent Watchdog:** Because Virtax's `enum Hook` has `BEFORE_CAPTURE`, `AFTER_START_FROM_POINT`, and `AFTER_WAKE` (no `AFTER_CAPTURE`), `cordon-agent` self-mounts `cgroup2`, freezes workloads on `BEFORE_CAPTURE`, and uses a pre-pause-safe (`300 ms`) watchdog that thaws **only** when `GET /v1/whoami` returns `200 OK` matching `pre_capture_machine_id` (re-checking cancellation after the await). Cloned watchdogs in child VMs detect the new `machine_id` and exit without thawing; only `AFTER_START_FROM_POINT` (detached from Virtax's 5 s `HOOK_WAIT` timeout) thaws the child after hygiene + `/v1/attest`.
3. **Linearizable Fencing + Bounded In-Flight Drain:** `STANDBY` prevents split-brain before `promote()`. A per-workload `tokio::sync::RwLock` + per-`(workload, epoch)` `CancellationToken` (guarding both upstream headers and response body streaming) drains or cancels prior-epoch in-flight requests across `promote()`, `AutoPromote`, and `revoke_point()` before committing to SQLite WAL (`synchronous=FULL`), while steady-state `/proxy/*` reads an immutable in-memory `AuthSnapshot` with **0 disk `fsync`s**.
4. **Multi-Generation & Late-Fork Point Revocation + Fail-Closed Secrets:** `cordon-ctl revoke --point <pnt_id>` revokes all existing descendants recursively and records the Point in `revoked_points` so any future VM forked from that Point is immediately `REVOKED` (`403`). Upstream secrets fail closed if misconfigured, and response secret headers are stripped before returning to the guest.

---

## How to Run It

### 1. Local Verification (`$0`, Windows or Linux — no Virtax cluster required)
Runs unit tests, `MockHosted` proxy integration tests, ECDSA `ChaCha12` key-recovery proof, and the 1,000-request concurrent fencing + `SIGKILL` crash-recovery harness:
```bash
cargo test --workspace
cargo run -p cordon-bench -- fence --local --requests 1000
```

### 2. Live on a Virtax Single-Node Server (Linux x86-64 or arm64, KVM + kernel ≥ 6.17)
```bash
# 1. Install build tools, rustup (musl), crane registry, and vx
./scripts/setup-a1-metal.sh

# 2. Bring up single-node Virtax cluster
./scripts/install-virtax-one.sh

# 3. Compile static musl binaries & push FROM scratch OCI images to local crane registry
PRIVATE_IP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
./scripts/push-images.sh "${PRIVATE_IP}:5000"

# 4. Deploy upstream-ledger VM, Virtax secret store, cordon-host, and cordon-agent
./scripts/deploy-cordon-live.sh

# 5. Run live Attack -> Defense proofs & benchmarks
./scripts/burst1-run.sh
./scripts/burst1-part2.sh
./scripts/burst2-bench.sh
./scripts/verify-ac7-ac8.sh
./scripts/live-1000-fence.sh
```

---

## What Was Built During the Hackathon

**100% of Cordon was written from scratch during the Virtax Holiday Hackathon (Dec 30, 2026 – Jan 2, 2027):**
- `crates/cordon-proto/` — `tonic`/`prost` bindings for Virtax `Hosted`, `Guest`, `Cluster`, and `cordon.guest.Status` protos (vendored Virtax protos carry their upstream Apache-2.0 `proto/LICENSE`).
- `crates/cordon-host/` — Native Virtax `host_service` (`169.254.169.250`), SQLite WAL fencing & lineage store, `AuthSnapshot`, `RwLock` drain barrier, `CancellationToken`, HTTP→TLS credential proxy, buffered JSONL audit log, and admin API.
- `crates/cordon-agent/` — Native Virtax `guest_service` (`virtax.init.Guest`), `cgroup2` self-mount + convergent `SIGSTOP` freezer, parent-only watchdog, detached attestation loop, atomic `/etc/machine-id` regeneration, Netlink `SOCK_DESTROY`, and `SIGHUP` hygiene signaling.
- `crates/cordon-ctl/` — Operator CLI (`status`, `promote`, `revoke`, `lineage`, `audit`).
- `crates/cordon-bench/` — Live secp256k1 ECDSA nonce-reuse key-recovery attacker (`k256`) and 1,000-request concurrent fencing + crash-recovery harness.
- `workloads/` — `upstream-ledger`, `ecdsa-signer`, and Node.js / Python / Go fork-PRNG probes.
- `deploy/` & `scripts/` — Single-node Virtax config, `FROM scratch` `crane` packaging, and automated live verification suite.

---

## Honest Scope & Limitations
- **Single-worker authority:** `cordon-host` persists fencing state in local `$VIRTAX_DATA` SQLite WAL (single-worker cluster). Multi-worker deployment requires replicating `workloads` / `revoked_points` over Raft or a shared store.
- **HTTP/TLS proxy in v1:** Cordon proxies HTTP/1.1 with host-originated `rustls` TLS; wire-protocol database auth proxying (e.g. Postgres SCRAM-SHA-256) is out of scope for v1.
- **Userspace PRNG reset requires cooperative signal handling (or worker recycle):** Because `CONFIG_INET_DIAG_DESTROY` is absent in Virtax's stock guest kernel and userspace DRBGs cannot be safely mutated out-of-band without runtime cooperation, workloads must handle `SIGHUP` (standard reload convention) or run under a supervisor recycled on `SIGHUP`.
- **Secret non-possession scope:** Upstream credentials are never delivered to guest workloads and scan at `0` hits in guest `/proc/<pid>/{environ,mem}`, assuming the application does not receive credentials through another out-of-band channel.

## License
Apache-2.0. Vendored Virtax `.proto` definitions in `proto/` retain their original Apache-2.0 license (`proto/LICENSE`).
