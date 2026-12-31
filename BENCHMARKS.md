# Cordon — Verified Live Benchmarks & Empirical Proofs (`BENCHMARKS.md`)

All measurements below were captured live on **Virtax `0.1.28`** running on a single-node **AWS `m7i-flex.large`** (`2` Intel x86-64 vCPUs, `8 GiB` RAM, `NestedVirtualization=enabled`, `/dev/kvm`, Ubuntu 26.04 LTS kernel `7.0.0-1021-aws`, `virtax_host.ko` ABI 2, Intel APICv active, `64 GiB` GP3 EBS) on **2026-12-30 – 2026-12-31 UTC**. Raw command outputs are committed in [`evidence/`](evidence/). Zero numbers are extrapolated or simulated except where explicitly labeled `(local mock-worker harness)`.

---

## 1. Headline Security & Correctness Invariants (AC1–AC8)

| Criterion | Test | Baseline (No Cordon) | With Cordon | Proof Command |
| :--- | :--- | :--- | :--- | :--- |
| **AC1** | Live secp256k1 ECDSA fork exploit (Rust `ChaCha12` userspace CSPRNG) | **Private key `d` recovered live** (`nonce_reused: true`, `pubkey_verified: true`, `d = d38bd78d...acc27cb`) | **`0/10` nonce collisions**, `nonce_reused: false`, key recovery fails | `scripts/burst1-run.sh` + `scripts/burst2-bench.sh` |
| **AC2** | Real runtime Fork-PRNG collision matrix on Virtax `Point` forks | Node `v20.15.1` `Math.random`, `crypto.randomBytes(16)`, `crypto.randomUUID()` **all collide 100%** (3/3 naive forks); Python `random` collides | `LD_PRELOAD=/usr/local/lib/libcordon_reseed.so` covers dynamically linked OpenSSL 3 `RAND_bytes*` (`libcrypto.so.3`) for Node `v20.15.1` (**`0/15` collisions** across 5 forks × 3 draws; `/proc/1/maps` verified); V8 `Math.random()` remained duplicated across all 5 forks, and Python `random`, Go `math/rand`, and static Rust `ChaCha12` require app handling, kernel RNG, or process recycling | `scripts/burst1-part2.sh` + `evidence/t8-2-nodejs-reseed.log` |
| **AC3** | Host-verified quarantine + post-fork hygiene (`cgroup2` freeze → hygiene → `Hosted/Call` `/v1/attest` → thaw) | Clones inherit identical `/etc/machine-id` & run immediately | `freeze_mode: "cgroup2"`, distinct 128-bit `/etc/machine-id`, `hygiene_ms = 6 ms`, `423 Locked` pre-attest; live `Hosted/Call` Inspect verification (`STANDBY`), spoofed attest rejected (`400` bad format, `403` hash mismatch) | `scripts/burst1-part2.sh` + `scripts/live-1000-fence.sh` |
| **AC4** | Proxy-boundary & epoch-aware fencing (`STANDBY` → `promote()` → `FENCED`) | Split-brain: both parent & child write concurrently | Live Virtax **1,000-req concurrent cross-VM race** (`500` parent + `500` child across mid-race `promote()`): parent `500× 409`, child `500× 200`, **`stale_writes_accepted = 0`**, **`ledger_stale_rejections = 0`**; plus 1,000-req local mock-worker + crash harness (`stale_writes_accepted = 0`) | `scripts/live-1000-fence.sh` + `cordon-bench fence --local` |
| **AC5** | Crash safety (`SIGKILL` `cordon-host` PID `21357` → auto-restart PID `22827`) | In-memory authority loses fencing state on crash | SQLite WAL in `$VIRTAX_DATA`: parent replay remains **`409`**, child remains **`200`** | `scripts/burst2-bench.sh` |
| **AC6** | Network boundary (positive control vs `--egress eth0=none`) | Direct upstream bypass possible (`5/5` on positive control) | Positive control (`eth0=all`): **`5/5`** direct; Cordon VM (`eth0=none`): **`0/5`** direct, **`100%`** via `169.254.169.250` | `scripts/burst1-part2.sh` |
| **AC7** | Guest secret exposure and host Point scan (guest `/proc/<pid>/{environ,mem}` + host `/var/lib/virtax/pool.img`) | `baseline_env_hits = 1`; **`260` hits** in host `/var/lib/virtax/pool.img` baseline Point (`pnt_79d55e8682d7bc660fd0`) | **`cordon_guest_env_hits = 0`, `cordon_guest_ram_hits = 0`, `cordon_host_pool_img_hits = 0`** across full `30,064,771,072`-byte scan (`pnt_a1a823b1f0b4c2575266`) | `scripts/verify-ac7-ac8.sh` + `evidence/t8-3-host-point-scan.log` |
| **AC8** | Zombie keep-alive socket recovery after fork | **`3,006.18 ms`** (`TimeoutError` on stale pre-fork socket) | **`1.67 ms`** (`0` timeouts — **1,800× faster** via `SIGHUP` pool reset) | `scripts/verify-ac7-ac8.sh` |

---

## 2. Empirical Virtax Runtime Fork-PRNG Compatibility Matrix (AC2)

Captured live on Virtax `0.1.28` by booting each runtime inside an OCI microVM, warming its RNG, capturing a `Point`, forking two independent VMs (`fork1`, `fork2`), and drawing immediately after fork:

| Runtime & Version | API Tested | Fork 1 Output | Fork 2 Output | Collided Across Virtax Fork? | Why |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Node.js `v20.15.1`** | `Math.random()` | `0.31401675268052` | `0.31401675268052` | **YES (100% identical)** | V8 XorShift128+ state lives in cloned userspace heap |
| **Node.js `v20.15.1`** | `crypto.randomBytes(16)` | `8f7909c115459b0c7d7acbf316df69d5` | `8f7909c115459b0c7d7acbf316df69d5` | **YES (100% identical)** | OpenSSL 3 DRBG only reseeds on PID change (`pid: 1` in both forks!) |
| **Node.js `v20.15.1`** | `crypto.randomUUID()` | `a40219d0-6705-41a6-865a-db04d0cb9505` | `a40219d0-6705-41a6-865a-db04d0cb9505` | **YES (100% identical)** | Backed by cloned OpenSSL 3 DRBG |
| **Python `3.12.13`** | `random.getrandbits(128)` | `9a818e792340b756c2b6f67fb6814c70` | `9a818e792340b756c2b6f67fb6814c70` | **YES (100% identical)** | Mersenne Twister state lives in cloned userspace heap |
| **Python `3.12.13`** | `os.urandom(16)` | `336e41d090e7c0daaf3fa7bb6566342b` | `0c2ba110d8a7512d10f65b877f148757` | **No (unique)** | Calls kernel `getrandom()`, which Virtax's `virtax-reseed` kthread reseeds |
| **Rust (`rand_chacha`)** | `ChaCha12Rng` (same core as `rand::thread_rng()`) | `r = identical` -> key `d` recovered | `r = identical` -> key `d` recovered | **YES (key stolen)** | 64 KiB thread-local userspace buffer relies on PID-change detection |

---

## 3. Latency & Overhead Benchmarks (Live on `m7i-flex.large` Nested KVM)

### 3.1 Proxy Overhead (`cordon-host` at `169.254.169.250`)
- **Direct host → `upstream-ledger` overlay (`n = 200`):** `p50 = 0.43 ms`, `p99 = 0.75 ms`
- **Guest → `cordon-host` `/proxy/ledger/write` → `upstream-ledger` (`n = 100`, live `WhoIs` UDS + in-memory `AuthSnapshot` + secret injection + ledger write):**
  - **`p50 = 1.17 ms`** (**+0.74 ms median overhead**)
  - **`p95 = 1.38 ms`**
  - **`mean = 1.99 ms`**, **`502.6 req/s`** (single-threaded Python client inside 1-vCPU nested guest)

### 3.2 Fork-to-Attested & Hygiene Latency (`n = 10` sequential Virtax forks)
- **Guest hygiene (`cordon-agent` `cgroup2` freeze → `/etc/machine-id` → `SIGHUP` → `/v1/attest` → thaw):** **`6–18 ms`**
- **End-to-end `vx disk copy` + `vx machine create --point --wait` + `cordon-agent` attested:** **`p50 = 243 ms`** (range `224–373 ms` across 9 monotonic samples on nested KVM)
- **10/10 ECDSA forks unique nonces:** **`10/10` (`0` collisions)**

### 3.3 Instant Revocation Latency
- `cordon-ctl revoke --machine <id>` → first `403 Forbidden` (measured via `vx machine exec curl`): **`117 ms`** (dominated by `vx machine exec` round-trip; host-side `AuthSnapshot` invalidation is sub-millisecond).

### 3.4 1,000-Request Concurrent Fencing Proofs

#### Live Virtax `0.1.28` Cross-VM Race (`scripts/live-1000-fence.sh`, raw log in [`evidence/live-1000-fence.log`](evidence/live-1000-fence.log))
Real parent VM (`mch_e9dda954de1ba1836d3f`, Epoch 1) and forked child VM (`mch_5e795f7b98d2276445a9`, Epoch 2) firing 1,000 concurrent writes through `169.254.169.250/proxy/ledger/write` → `upstream-ledger` VM (`10.64.0.2:8080`) while `cordon-ctl promote` executes mid-race:
```text
Child mch_5e795f7b98d2276445a9 state after real Hosted/Call Inspect verification: STANDBY (expected STANDBY)
Live spoof tests: bad_format_http=400 (expected 400), mismatched_hosted_call_http=403 (expected 403)
{"role": "parent", "n": 500, "counts": {"200": 0, "409": 500, "other": 0}}
{"role": "child", "n": 500, "counts": {"200": 500, "409": 0, "other": 0}}
LIVE_1000_FENCE_VERIFIED: workload=live-fence-1k-1798673374 total_accepted=501 epoch1_writes=1 epoch2_writes=500 ledger_stale_rejections=0 stale_writes_accepted=0
```

#### Local Mock-Worker + `SIGKILL` Crash-Recovery Harness (`cordon-bench fence --local`)
```text
FENCE BENCHMARK PASS: total_requests=1000 accepted_entries=502 parent_ok=1 parent_fenced=499 child_standby=0 child_ok=500 crash_replay_status=409 late_fork_revoked_status=403 ledger_stale_rejections=0 stale_writes_accepted=0
```

---

## 4. Notable Virtax Kernel Finding (Documented in `DECISIONS.md` D14)
During live verification on Virtax `0.1.28`, `ss -K` (`NETLINK_SOCK_DIAG` / `SOCK_DESTROY`) inside the guest returned `RTNETLINK answers: Invalid argument`, indicating Virtax's custom guest kernel does not enable `CONFIG_INET_DIAG_DESTROY`. `cordon-agent` therefore implements both Netlink `SOCK_DESTROY` (for custom kernels that enable it) and deterministic `SIGHUP` signaling on `HOOK_AFTER_START_FROM_POINT`, which reduced post-fork keep-alive request latency from **`3,006.18 ms` (`TimeoutError`)** to **`1.67 ms`** (**1,800× speedup**).

---

## 5. Release-Candidate Live Evidence (T8.2 & T8.3 on Commit `82a375c`)

### 5.1 T8.2 — Live Node.js `v20.15.1` `LD_PRELOAD` OpenSSL 3 Interposer ([`evidence/t8-2-nodejs-reseed.log`](evidence/t8-2-nodejs-reseed.log), [`evidence/t8-2-nodejs-reseed.json`](evidence/t8-2-nodejs-reseed.json))
- **Runtime:** Alpine `nodejs 20.15.1-r0` dynamically linked against `/lib/libcrypto.so.3` (`ldd /usr/bin/node`).
- **Naive control (3 independent Virtax forks from `pnt_410d284f19ba8e0aba97`, no `LD_PRELOAD`):** `1/3` unique `crypto.randomBytes(16)` and `1/3` unique `crypto.randomUUID()` (100% collision reproduced).
- **Cordon `LD_PRELOAD=/usr/local/lib/libcordon_reseed.so` (5 independent Virtax forks × 3 sequential HTTP draws from `pnt_ff21dc556cca50162b5a`):**
  - `/proc/1/maps` confirms `/usr/local/lib/libcordon_reseed.so` mapped in `pid 1` in all 5 child VMs.
  - `Math.random()` produced the same output across all five protected forks (one unique value, `0.20382686280472417`), demonstrating that V8 PRNG state remained duplicated while all 5 resumed from the identical V8 heap snapshot.
  - `crypto.randomBytes(16)`: **`5/5` unique** on first draw, **`15/15` unique** across all draws (valid 32-hex).
  - `crypto.randomUUID()`: **`5/5` unique** on first draw, **`15/15` unique** across all draws (valid RFC 4122 UUIDv4).

### 5.2 T8.3 — Live Host `/var/lib/virtax/pool.img` Point Storage Scan ([`evidence/t8-3-host-point-scan.log`](evidence/t8-3-host-point-scan.log), [`evidence/t8-3-host-point-scan.json`](evidence/t8-3-host-point-scan.json))
- **Target:** `/var/lib/virtax/pool.img` (`30,064,771,072` bytes sparse, `2.2 GiB` allocated, `mode 600`, `root:root`; `/var/lib/virtax/storage/memory` verified empty at `4.0K`).
- **Scanner:** Constant-memory 8 MiB chunked streaming binary scanner with overlap, asserting `bytes_scanned == st_size` (`30,064,771,072`) to prevent silent OOM truncation (note: GNU `grep -a` hit OOM `rc=137` on the 28 GiB sparse image).
- **Pre-capture scan:** `complete_scan = true` (`34.405 s`), `baseline_hits = 0`, `cordon_hits = 0`.
- **Positive control (`pnt_79d55e8682d7bc660fd0` from baseline VM holding 42-byte sentinel):** **`260` hits** detected at exact byte offsets (`7616409901`, `7622984728`, `7623073848`, ...).
- **Cordon-protected Point (`pnt_a1a823b1f0b4c2575266` from `--egress eth0=none --service cordon-agent` VM after live `HTTP 200` secret-injected proxy write):** **`0` hits** across all `30,064,771,072` bytes (`complete_scan = true`, `30.484 s`, single pass alongside the 260-hit positive control). Host control-plane secret stores (`/var/lib/virtax/control`, `sentinel-cordon.txt`) are outside scan scope.
