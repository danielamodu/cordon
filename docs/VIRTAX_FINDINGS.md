# Virtax `0.1.28` Empirical & Source-Audited Findings

During the build and live verification of Cordon on **Virtax `0.1.28`** (Ubuntu 26.04 LTS, kernel `7.0.0-1021-aws`, `/dev/kvm`, `virtax_host.ko` ABI 2), we audited Virtax's source tree (`boxd-sh/virtax`) and tested real runtime behavior across `Point` forks. This document records the non-obvious hypervisor, eBPF, and guest-kernel behaviors that shaped Cordon's design.

---

## 1. Empirical Fork-PRNG Findings (Real Virtax `Point` Forks)

Virtax's guest kernel runs a `virtax-reseed` kthread that reseeds the kernel CRNG on fork, so `os.urandom()` / `getrandom(2)` are unique across forks. However, **because a VM fork preserves the exact PID (`pid: 1`) and userspace heap**, every PID-gated userspace DRBG/PRNG collides 100% bit-for-bit:

| Runtime | API | Virtax `0.1.28` Behavior |
| :--- | :--- | :--- |
| **Node.js `v20.15.1`** | `crypto.randomBytes(16)` | **100% identical across forks** (OpenSSL 3 DRBG only reseeds on PID change) |
| **Node.js `v20.15.1`** | `crypto.randomUUID()` | **100% identical across forks** (backed by OpenSSL 3 DRBG) |
| **Node.js `v20.15.1`** | `Math.random()` | **100% identical across forks** (V8 XorShift128+ heap state) |
| **Python `3.12.13`** | `random.getrandbits(128)` | **100% identical across forks** (Mersenne Twister heap state) |
| **Python `3.12.13`** | `os.urandom(16)` | **Unique** (direct kernel `getrandom(2)` syscall) |
| **Rust (`rand_chacha`)** | `ChaCha12Rng` (core of `thread_rng`) | **100% identical** → live secp256k1 ECDSA private key `d` recovered in <1 s |

---

## 2. Guest Kernel Finding: `CONFIG_INET_DIAG_DESTROY` Absent

When testing stale pre-fork TCP socket cleanup inside Virtax `0.1.28` microVMs, `ss -K` (`NETLINK_SOCK_DIAG` / `SOCK_DESTROY`) returned:

```text
RTNETLINK answers: Invalid argument
```

This indicates Virtax's stock guest kernel does not compile in `CONFIG_INET_DIAG_DESTROY`.
- **Cordon's response:** `cordon-agent` still issues raw Netlink `SOCK_DESTROY` (for custom kernels that enable it) and deterministically signals `SIGHUP` on `HOOK_AFTER_START_FROM_POINT` so HTTP clients immediately drop stale pre-fork keep-alive pools (measured drop: **`3,006.18 ms` `TimeoutError` → `1.67 ms`**).

---

## 3. Virtax eBPF `node-guard` vs. `--egress` Testing Trap

Auditing `worker/ebpf/src/machine.rs` showed Virtax's `node-guard` drops guest → host (`Destination::ThisHost`) traffic (`Reason::Node`) *before* evaluating `egress::allows()`.
- Placing a protected upstream on the bare worker host IP would make `--egress eth0=none` appear to block traffic even when `--egress eth0=all` is set.
- **Cordon's response:** `upstream-ledger` runs in its own isolated microVM (`10.64.0.2:8080`, exposed via `vx port`), and AC6 tests a **positive control** (`eth0=all` → `5/5` direct) against **Cordon** (`eth0=none` → `0/5` direct, `100%` via `169.254.169.250`).

---

## 4. `virtax-init` Hook Semantics & `HOOK_WAIT = 5s`

Auditing `guest/init/src/services.rs` and `worker/bin/src/work.rs` revealed three critical lifecycle details:
1. **No `AFTER_CAPTURE` hook:** `enum Hook` has only `BEFORE_CAPTURE`, `AFTER_START_FROM_POINT`, and `AFTER_WAKE`. Cordon uses a `300 ms`-delayed, `/v1/whoami`-verified parent-only watchdog to thaw the parent after capture without ever thawing a forked child.
2. **`HOOK_WAIT = 5s` timeout:** If `cordon-host` is restarting for >5 s during a fork, `virtax-init` cancels the gRPC `Hook` call. Cordon spawns its post-fork hygiene + `/v1/attest` loop in a **detached, generation-guarded `tokio::spawn` task** so the guest retries safely until `cordon-host` recovers.
3. **Omitted `--config` arrives as `"null"`:** When a service has no `config` stanza, Virtax passes the literal JSON string `"null"`. Both `cordon-host` and `cordon-agent` treat `""` and `"null"` as `Default::default()`.
4. **`cgroup2` not mounted in minimal OCI guests:** `virtax-init` (`drop_into_image`) does not mount `/sys/fs/cgroup`. `cordon-agent` self-mounts `cgroup2`, creates `/sys/fs/cgroup/cordon-workload`, and polls `cgroup.events` for `frozen 1` (with `SIGSTOP` fallback).

---

## 5. `Reach::Public` Registry SSRF Rules & Link-Local IP Choice

- **Registry binding:** `vx disk from-image` enforces `Reach::Public` (`worker/images/src/reach_tests.rs`), which unconditionally blocks `127.0.0.1` even with credentials, and blocks private cluster IPs unless registered via `vx registry-credential`. Cordon binds `crane registry serve` on `<PRIVATE_ENI_IP>:5000` and registers a cluster credential.
- **Host service IP (`169.254.169.250`):** Binding `169.254.169.254/32` on AWS EC2 shadows EC2's own IMDSv2 for host tooling. Virtax's eBPF `maps::is_service` routes any configured `HostService.at` identically before `egress::allows`, so Cordon defaults to `169.254.169.250` (configurable).
