<div align="center">
  <br />
  <img src="assets/cordon-logo.png" alt="Cordon Logo" width="240" />

  <h1>CORDON</h1>

  <p><strong>Virtax forks live microVMs in 90 ms. Cordon stops forked clones from reusing keys, split-braining HTTP writes, or holding upstream secrets.</strong></p>

  <p>
    Post-fork HTTP fencing, host-injected secrets, and cooperative/OpenSSL PRNG reseeding for
    <a href="https://github.com/boxd-sh/virtax">Virtax</a> microVMs —<br />
    built as a native Rust <code>host_service</code> + <code>guest_service</code> with zero changes to Virtax core.
  </p>

  <p>
    <a href="#live-proof-summary">Live Proof</a> ·
    <a href="docs/ARCHITECTURE.md">Architecture</a> ·
    <a href="docs/VIRTAX_FINDINGS.md">Virtax Findings</a> ·
    <a href="#verify-locally-60-seconds-0">Verify Locally (60s)</a> ·
    <a href="BENCHMARKS.md">Benchmarks &amp; Raw Logs</a>
  </p>

  <p>
    <img src="https://img.shields.io/badge/rust-1.80%2B-orange?style=flat-square" alt="Rust" />
    <img src="https://img.shields.io/badge/virtax-0.1.28%20live%20verified-2ea043?style=flat-square" alt="Virtax 0.1.28" />
    <img src="https://img.shields.io/badge/tests-37%2F37%20passing-2ea043?style=flat-square" alt="Tests Passing" />
    <img src="https://img.shields.io/badge/stale%20writes-0%20%2F%201%2C000-0969da?style=flat-square" alt="0 Stale Writes" />
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License Apache-2.0" />
  </p>
</div>

<br />

---

## The Problem (In 10 Seconds)

When Virtax forks a running microVM from a `Point`, it clones **live RAM, CPU registers, open sockets, and userspace heap state** in ~90 ms.

Virtax's own [`build/fork` docs](https://docs.virtax.dev/build/fork#watch-out-for) warn what happens next: while the guest kernel reseeds `/dev/urandom`, **everything that must be unique in userspace and across the network is silently duplicated**:

- **Cloned userspace PRNGs** → Node.js `crypto.randomBytes()`, `crypto.randomUUID()`, Python `random`, and Rust `ChaCha12` emit identical outputs across forks — enabling **live ECDSA private-key theft in <1 second**.
- **Split-brain write authority** → Both parent and forked child believe they own the active lease and write concurrently to external APIs.
- **Cloned secrets in RAM & Points** → API tokens stored in guest memory are duplicated into every snapshot and descendant VM.
- **Duplicate `/etc/machine-id` & zombie keep-alive sockets** → Clones stall for seconds on dead pre-fork TCP sockets and collide on host identity.

**Cordon addresses all four using Virtax's native `host_service`, `guest_service`, `WhoIs`, `Hosted/Call`, and eBPF `--egress` primitives — with zero changes to Virtax core** (see [Honest Scope & Limitations](#honest-scope--limitations) for exact boundaries).

<br />

---

## Live Proof Summary

Every number below was measured live on **Virtax `0.1.28`** (`m7i-flex.large`, Linux `7.0.0-1021-aws`, `/dev/kvm`). Full tables are in [BENCHMARKS.md](BENCHMARKS.md) and raw logs are committed in [`evidence/`](evidence/).

<br />

| Invariant | Naive Virtax Fork | With Cordon | Raw Evidence |
| :--- | :--- | :--- | :--- |
| **ECDSA Signing (`ChaCha12` CSPRNG)** | **Private key `d` stolen live in <1 s** (`pubkey_verified: true`) | **`0/10` nonce collisions**; key recovery fails | [`ecdsa-naive.json`](evidence/ecdsa-naive.json) · [`ecdsa-cordon.json`](evidence/ecdsa-cordon.json) |
| **Node.js `v20.15.1` `randomBytes` / `randomUUID`** | **100% bit-for-bit identical** across 3 naive forks (`pid: 1` unchanged) | **`0/15` collisions** (5 forks × 3 draws) via `LD_PRELOAD=libcordon_reseed.so` (V8 `Math.random()` still duplicated across all 5 forks) | [`t8-2-nodejs-reseed.log`](evidence/t8-2-nodejs-reseed.log) · [`t8-2-nodejs-reseed.json`](evidence/t8-2-nodejs-reseed.json) |
| **Live 1,000-Req Cross-VM Fencing** | Split-brain: parent & child write concurrently | Parent **`500× 409`**, child **`500× 200`**, **`0` stale writes** (plus separate `SIGKILL` crash-recovery proof) | [`live-1000-fence.log`](evidence/live-1000-fence.log) · [`burst2-bench.log`](evidence/burst2-bench.log) |
| **Host-Verified Attestation (`Hosted/Call`)** | Self-asserted guest POSTs | Verified via `Hosted/Call` → `Inspect`; spoofs rejected (**`400` / `403`**) | [`live-1000-fence.log`](evidence/live-1000-fence.log) |
| **Direct Upstream Egress Bypass** | `5/5` direct connections succeed (`eth0=all`) | **`0/5` direct bypasses** (`eth0=none`); `100%` via `169.254.169.250` | [`burst1-part2.log`](evidence/burst1-part2.log) |
| **Upstream Secret in Guest RAM & Host `pool.img` Points** | Exposed (`1` hit in guest environ; **`260` hits** in host `pool.img` baseline Point) | **`0` hits in guest env/RAM; `0` hits in full 30.06 GB host `/var/lib/virtax/pool.img` scan** | [`burst2-bench.log`](evidence/burst2-bench.log) · [`t8-3-host-point-scan.json`](evidence/t8-3-host-point-scan.json) |
| **Zombie Keep-Alive Recovery** | **`3,006.18 ms`** (`TimeoutError`) | **`1.67 ms`** (`SIGHUP` pool reset on `AFTER_START_FROM_POINT`) | [`burst2-bench.log`](evidence/burst2-bench.log) |
| **Proxy Overhead & Guest Hygiene** | `0.43 ms` p50 direct | **`1.17 ms` p50** (`+0.74 ms`, `502.6 req/s`) · Hygiene **`6–18 ms`** | [`burst2-bench.log`](evidence/burst2-bench.log) |

<br />

---

## How It Works (In 30 Seconds)

Cordon splits the job between two small Rust binaries wired into Virtax's native service hooks: **`cordon-agent`** inside the guest VM and **`cordon-host`** on the worker host at `169.254.169.250`.

1. **Before a `Point` is captured:** `cordon-agent` freezes the guest workload in `cgroup2`, so any forked clone wakes up **frozen** instead of immediately reusing stale RNG state or firing duplicate requests.
2. **When a forked child boots:** `cordon-agent` gives it a fresh `/etc/machine-id`, signals cooperative PRNG/pool reseeding (`SIGHUP`), and attests to `cordon-host`. `cordon-host` calls back over Virtax's privileged `Hosted/Call` channel to verify the guest before allowing it to thaw into **`STANDBY`** (`409` on writes).
3. **On every HTTP request:** Guests run with `--egress eth0=none` and talk only to `169.254.169.250`. `cordon-host` identifies the caller live via `Hosted/WhoIs`, enforces single-active-writer epoch fencing, injects the upstream secret host-side over TLS, and forwards the request.

<br />

```text
  Parent VM (Epoch 1 -> FENCED)                       Child VM (from: pnt_X -> STANDBY -> ACTIVE Epoch 2)
  ┌──────────────────────────────┐                    ┌──────────────────────────────────────────┐
  │ cordon-agent (guest_service) │                    │ cordon-agent (virtax.init.Guest)         │
  │ BEFORE_CAPTURE:              │  Point Fork (90ms) │ 1. Wakes FROZEN (cgroup2 frozen=1)       │
  │  - freeze workload (cgroup2) │ ─────────────────> │ 2. Regenerates /etc/machine-id (128-bit) │
  │  - parent-only /v1/whoami    │                    │ 3. Resets PRNG/pools (SIGHUP + Netlink)  │
  │    watchdog thaws parent     │                    │ 4. POST 169.254.169.250/v1/attest        │
  └──────────────┬───────────────┘                    │ 5. Thaws ONLY after host verifies        │
                 │ --egress eth0=none                 └────────────────────┬─────────────────────┘
                 ▼                                                         ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────────┐
  │ cordon-host (Virtax host_service at 169.254.169.250:80 · admin 127.0.0.1:9400)               │
  │                                                                                              │
  │  1. Unspoofable Identity  -> Live gRPC Hosted/WhoIs(peer_ip) per request (0 IP caching)      │
  │  2. Verified Attestation  -> Host calls back via Hosted/Call -> /cordon.guest.Status/Inspect │
  │  3. Epoch-Aware Fencing   -> QUARANTINED (423) -> STANDBY (409) -> ACTIVE -> FENCED/REVOKED  │
  │  4. Durable + Fast Path   -> SQLite WAL ($VIRTAX_DATA) + 0-fsync AuthSnapshot + RwLock drain │
  │  5. Host-Injected Secrets -> Strips guest auth/X-Cordon-*, injects host secret over TLS      │
  └──────────────────────────────────────────────┬───────────────────────────────────────────────┘
                                                 │ Real Upstream HTTP / TLS
                                                 ▼
                                      Protected Upstream Service
```

<br />

### Under the Hood (Four Engineering Pillars)

1. **Unspoofable Identity & Host-Verified Attestation** — *Guests cannot impersonate siblings or forge hygiene completion.*
   - Every request to `169.254.169.250` runs a live `virtax.cluster.Hosted/WhoIs(peer_ip.to_canonical())` lookup over the worker UDS (zero IP caching).
   - On `/v1/attest`, `cordon-host` rejects bad/duplicate hashes and calls back into `cordon-agent` via Virtax's privileged `Hosted/Call` (`/cordon.guest.Status/Inspect`) to verify the freshly read `/etc/machine-id` hash.

2. **`cgroup2` Freeze Barrier & Parent-Only Watchdog** — *Forked children stay frozen until verified, while parents resume cleanly.*
   - Because Virtax has `BEFORE_CAPTURE` and `AFTER_START_FROM_POINT` (no `AFTER_CAPTURE`), `cordon-agent` freezes the workload in `cgroup2` (`frozen 1` verified) and starts a `300 ms`-delayed watchdog that thaws **only** when `GET /v1/whoami` matches `pre_capture_machine_id`.
   - Cloned watchdogs inside forked children see the child's new `machine_id` and exit without thawing; only the generation-guarded post-fork pipeline thaws the child after verified `/v1/attest`.

3. **Proxy-Boundary & Epoch-Aware Fencing** — *Only one active writer per workload, durable across crashes.*
   - Forked children attest into `STANDBY` (`409`) until promoted.
   - `promote()`, `AutoPromote`, and `revoke_point()` block competing workload traffic via a per-workload `RwLock`, abort in-flight proxy I/O, commit `Epoch + 1` and a durable pending-fence obligation to SQLite WAL (`synchronous=FULL`), and push the new epoch to configured `fence_url` endpoints before allowing new writes.
   - Steady-state `/proxy/*` reads an immutable in-memory `AuthSnapshot` (**0 disk `fsync`s**).

4. **Multi-Generation Revocation & Host-Injected Secrets** — *Kill an entire fork subtree in one command; keep upstream tokens off the guest path.*
   - `point_lineage` is recorded explicitly at capture time (`cordon-ctl lineage`), so `cordon-ctl revoke --point <pnt>` recursively revokes children, grandchildren, and future late forks (`403`).
   - Guests run with `--egress eth0=none` and never receive upstream credentials through Cordon's proxy path; `cordon-host` injects secrets host-side, fails closed if misconfigured, and strips `Authorization` / `Set-Cookie` / `X-Cordon-*` headers on responses.

<br />

---

## Verify Locally (60 Seconds, $0)

No Virtax cluster, Linux host, or AWS account required — runs on **Linux, macOS, or Windows** (`protoc` is vendored via `protoc-bin-vendored`):

```bash
git clone https://github.com/danielamodu/cordon.git
cd cordon

# 1. Run all 37 unit + integration tests
#    (MockHosted WhoIs, Hosted/Call spoof rejection, P1/P2 isolation regressions,
#     downstream /fence paused-write rejection, failure-safe cgroup freeze/thaw cleanup,
#     bounded audit queue + saturation/shutdown, late point lineage, ECDSA recovery)
cargo test --workspace

# 2. Run zero-warning clippy check
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run the 1,000-request concurrent fencing + SIGKILL crash-recovery harness
cargo build --bin cordon-host --bin upstream-ledger
cargo run -p cordon-bench -- fence --local --requests 1000
```

**Expected output:**
```text
test result: ok. 37 passed; 0 failed (across all workspace crates)
FENCE BENCHMARK PASS: total_requests=1000 accepted_entries=502 parent_ok=1 parent_fenced=499 child_standby=0 child_ok=500 crash_replay_status=409 late_fork_revoked_status=403 ledger_stale_rejections=0 stale_writes_accepted=0
```

<br />

---

## Reproduce Live on Virtax `0.1.28`

> **Compatibility:** Tested live on **Virtax `0.1.28`** (protos vendored from `boxd-sh/virtax` in [`proto/`](proto/)). All scripts honor `VIRTAX_API` and `VIRTAX_API_KEY` and contain **0 hardcoded IPs**.

### Option A — On an Existing Virtax Node (Judges)

1. Build and push the static `musl` OCI images (`cordon-host`, `cordon-agent`, `cordon-workload`) to a registry reachable by your worker (`./scripts/push-images.sh <REGISTRY_HOST>`).
2. Create a Virtax secret store and upstream secret:
   ```bash
   STORE_ID=$(vx secret store create --name cordon-secrets --json | jq -r .id)
   printf '%s' "your-upstream-secret" | vx secret set "${STORE_ID}/ledger-secret"
   ```
3. Add the native `host_services` and `guest_services` stanzas to your `cluster.toml` and run `virtax-install up cluster.toml`:
   ```toml
   [[cluster.host_services]]
   name = "cordon-host"
   at = "169.254.169.250"
   image = "<REGISTRY_HOST>/cordon-host:1"
   command = ["/cordon-host"]
   config = { on_fork = "standby", require_attest = true, upstream_timeout_ms = 2000, promote_drain_ms = 100, max_body_bytes = 10485760, admin_bind = "127.0.0.1:9400", routes = { ledger = { upstream = "http://<UPSTREAM_ADDR>", fenced = true, secret_header = "Authorization", secret_env = "LEDGER_SECRET", secret_prefix = "Bearer " } } }
   variables = { RUST_LOG = "info", LEDGER_SECRET = { store = "<STORE_ID>", name = "ledger-secret" } }

   [[cluster.guest_services]]
   name = "cordon-agent"
   image = "<REGISTRY_HOST>/cordon-agent:1"
   command = ["/cordon-agent"]
   hooks = ["before-capture", "after-start-from-point", "after-wake"]
   ```
4. Launch any workload VM with `--egress eth0=none --service cordon-agent --label cordon.workload=<name>` and send requests to `http://169.254.169.250/proxy/ledger/...`.

<details>
<summary><strong>Option B — Full Single-Node Reproduction From Scratch (EC2 / Bare-Metal Linux KVM)</strong></summary>

**Prerequisites:** Linux host (`x86_64` or `aarch64`) with `/dev/kvm`, kernel `≥ 6.17`, and `≥ 64 GiB` disk.

```bash
# One-command bootstrap: preflight -> toolchain -> Virtax 0.1.28 -> build/push -> deploy -> smoke check
./scripts/bootstrap-live.sh   # or: make bootstrap-live

# Run the live Attack -> Defense verification suite (AC1-AC8 + 1,000-req cross-VM race)
make verify-live

# Or run the <=2:45 end-to-end live demo
make demo
```

</details>

<br />

---

## What Was Built During the Hackathon

**100% of Cordon was written from scratch during the Virtax Holiday Hackathon (Dec 30, 2026 – Jan 2, 2027).**

The **core runtime is just two native Rust binaries** (`cordon-host` + `cordon-agent`) plus an operator CLI (`cordon-ctl`); everything in `cordon-bench/`, `workloads/`, and `scripts/` is the **independent proof & attack harness** used to verify every claim live.

<br />

| Path | Description |
| :--- | :--- |
| [`crates/cordon-proto/`](crates/cordon-proto/) | `tonic`/`prost` bindings for Virtax `Hosted`, `Guest`, `Cluster`, and `cordon.guest.Status` protos |
| [`crates/cordon-host/`](crates/cordon-host/) | Native Virtax `host_service` (`169.254.169.250`), SQLite WAL store, `AuthSnapshot`, `RwLock` drain barrier, `Hosted/Call` verifier, HTTP→TLS secret proxy, JSONL audit log |
| [`crates/cordon-agent/`](crates/cordon-agent/) | Native Virtax `guest_service` (`virtax.init.Guest`), `cgroup2` self-mount + `frozen=1` poll, parent-only watchdog, generation-guarded detached attestation, `/etc/machine-id` regen, Netlink `SOCK_DESTROY` + `SIGHUP` |
| [`crates/cordon-ctl/`](crates/cordon-ctl/) | Operator CLI (`status`, `promote`, `revoke`, `lineage`, `audit`) |
| [`crates/cordon-bench/`](crates/cordon-bench/) | Live secp256k1 ECDSA nonce-reuse key-recovery attacker (`k256`) & 1,000-request concurrent fencing + crash harness |
| [`workloads/`](workloads/) | `upstream-ledger`, `ecdsa-signer` (`ChaCha12` userspace CSPRNG), and Node.js / Python / Go fork-PRNG probes |
| [`deploy/`](deploy/) & [`scripts/`](scripts/) | Pinned Virtax `0.1.28` single-node manifest, `FROM scratch` `crane` packaging, and automated live verification suite |
| [`evidence/`](evidence/) | Committed raw live logs and JSON outputs from Virtax `0.1.28` |

<br />

---

## Honest Scope & Limitations

- **Node.js & non-OpenSSL PRNG coverage:** `libcordon_reseed.so` (`LD_PRELOAD`) covers dynamically linked OpenSSL 3 `RAND_bytes*` calls through `libcrypto.so.3` (verified on Alpine Node.js `v20.15.1`: `0/15` collisions across 5 forks × 3 draws for `crypto.randomBytes()` and `crypto.randomUUID()`). It does **not** reseed V8 `Math.random()` — in the same live run, `Math.random()` produced the same output across all five protected forks (one unique value), demonstrating that V8 PRNG state remained duplicated. It also does **not** automatically remediate Python `random`, Go `math/rand`, or statically linked Rust `ChaCha12`. Those require application-specific handling (e.g. a `SIGHUP` reseed handler as in `ecdsa-signer`), a replacement kernel randomness source (`os.urandom()` / `getrandom(2)`), or process recycling.
- **Host secret-scan scope:** Secret isolation was verified across guest `/proc/<pid>/environ` and `/proc/<pid>/mem` (baseline: `1` hit vs. Cordon: `0` hits) and a complete `30,064,771,072`-byte binary scan of host `/var/lib/virtax/pool.img` (positive control baseline Point `pnt_79d55e8682d7bc660fd0`: `260` hits; Cordon-protected Point `pnt_a1a823b1f0b4c2575266` after a live `HTTP 200` proxy write: `0` hits). Host control-plane storage (`/var/lib/virtax/control`, `sentinel-cordon.txt`) intentionally holds the secret so `cordon-host` can inject it on egress and is distinct from guest isolation. This does not claim universal secret absence if an application obtains credentials out-of-band.
- **Downstream fencing boundary:** Epoch-aware upstreams implementing `fence_url` and monotonic `X-Cordon-Epoch` validation (like `upstream-ledger`) receive active epoch pushes on promotion and revocation, rejecting even writes already received and paused before commit (`409 monotonic-epoch-violation`). Arbitrary third-party upstreams receive **proxy-boundary fencing only**: Cordon stops forwarding stale requests after promotion and aborts in-flight proxy I/O, but cannot cancel a write already received by an uncooperative upstream.
- **Stock Virtax kernel `SOCK_DESTROY`:** Virtax's stock guest kernel omits `CONFIG_INET_DIAG_DESTROY` (`ss -K` returns `EINVAL`). AC8 stale keep-alive socket recovery (`3,006.18 ms` → `1.67 ms`) therefore requires cooperative `SIGHUP` pool reset on `HOOK_AFTER_START_FROM_POINT`.
- **Single-worker authority:** `cordon-host` persists fencing state in local `$VIRTAX_DATA` SQLite WAL (designed for single-worker clusters). Multi-worker deployment requires replicating `workloads` / `revoked_points` via Raft or a shared store.
- **HTTP/TLS-only proxy in v1:** Cordon proxies HTTP/1.1 with host-originated `rustls` TLS; wire-protocol database auth proxying (e.g. Postgres SCRAM-SHA-256) is out of scope for v1.

<br />

---

## License

Apache-2.0. Vendored Virtax `.proto` definitions in [`proto/`](proto/) retain their upstream Apache-2.0 license ([`proto/LICENSE`](proto/LICENSE)).
