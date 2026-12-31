# Cordon — System Architecture

Cordon is a native Rust **`host_service` + `guest_service`** runtime layer for [Virtax](https://github.com/boxd-sh/virtax) microVMs. It restores the uniqueness, authorization, and secret-isolation invariants violated when Virtax clones live VM memory via `Point` forks — **with zero modifications to Virtax core**.

---

## 1. Component Topology

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Virtax Worker Node                                                           │
│                                                                              │
│  ┌────────────────────────────────────┐   ┌────────────────────────────────┐ │
│  │ Parent VM (mch_parent, Epoch 1)    │   │ Child VM (mch_child, Epoch 2)  │ │
│  │  • cordon-agent (virtax.init.Guest)│   │  • cordon-agent (Guest + Status│ │
│  │  • --egress eth0=none              │   │  • wakes FROZEN (cgroup2)      │ │
│  │  • workload + libcordon_reseed.so  │   │  • hygiene -> /v1/attest ->thaw│ │
│  └─────────────────┬──────────────────┘   └───────────────┬────────────────┘ │
│                    │ HTTP to 169.254.169.250:80           │                  │
│                    ▼                                      ▼                  │
│  ┌────────────────────────────────────────────────────────────────────────┐  │
│  │ cordon-host (Virtax host_service · 169.254.169.250:80)                 │  │
│  │  • Live per-request Hosted/WhoIs(peer_ip.to_canonical()) over worker   │  │
│  │    UDS (--worker=) — zero IP caching                                   │  │
│  │  • Bidirectional attestation check via Hosted/Call ->                  │  │
│  │    /cordon.guest.Status/Inspect                                        │  │
│  │  • SQLite WAL ($VIRTAX_DATA/cordon.db, synchronous=FULL) +             │  │
│  │    0-fsync in-memory AuthSnapshot                                      │  │
│  │  • Per-workload tokio::sync::RwLock + per-(workload,epoch)             │  │
│  │    CancellationToken (guards headers + response body streaming)        │  │
│  │  • HTTP -> rustls TLS secret-injecting proxy (strips auth/X-Cordon-*)  │  │
│  │  • Admin plane (127.0.0.1:9400, optional CORDON_ADMIN_TOKEN)           │  │
│  └────────────────────────────────────┬───────────────────────────────────┘  │
└───────────────────────────────────────┼──────────────────────────────────────┘
                                        │ Real Upstream HTTP / rustls TLS
                                        ▼
                            Protected Upstream Service
```

---

## 2. Incarnation State Machine (`crates/cordon-host/src/store.rs`)

Every VM incarnation `(machine_id, workload_id, from_point)` moves strictly through a crash-safe SQLite WAL state machine:

```text
  Fresh VM (from_point = None, epoch 0):
    boot ──► ACTIVE (Epoch 1) ──[promote(child)]──► FENCED (terminal, 409)
                              ──[revoke]──────────► REVOKED (terminal, 403)

  Forked VM (from_point = Some(pnt_X)):
    if ancestor(pnt_X) in revoked_points:
      ──► REVOKED immediately (terminal, 403)
    else:
      ──► QUARANTINED (423 Locked on all /proxy/*; /v1/whoami & /v1/attest allowed)
          ──[Hosted/Call-verified /v1/attest]──► STANDBY (409 on fenced writes; reads OK)
              ──[cordon-ctl promote]──► ACTIVE (Epoch N+1; prior ACTIVE -> FENCED)
              ──[cordon-ctl revoke]───► REVOKED (terminal, 403)
```

### Linearizability & Crash Safety
- **Single-writer invariant:** At most one incarnation per `workload_id` is `ACTIVE` at any instant.
- **In-flight drain barrier:** Fenced `/proxy/*` requests hold a per-workload `RwLock::read()` guard and select against `epoch_tokens[(workload, epoch)]` across both upstream headers and response body streaming. `promote()`, `AutoPromote`, and `revoke_point()` acquire `RwLock::write()` and cancel prior-epoch tokens before committing the new epoch to SQLite WAL (`synchronous=FULL`).
- **Zero-fsync hot path:** Every mutating SQLite transaction (`BEGIN IMMEDIATE`) publishes an immutable `Arc<AuthSnapshot>`. Steady-state `/proxy/*` authorization reads `AuthSnapshot` in memory with **0 SQLite disk writes**.
- **Explicit capture-time multi-generation lineage:** `point_lineage` is recorded explicitly at capture time (`cordon-ctl lineage <pnt> <source_machine>` / `/admin/lineage`) rather than inferred from whichever machine happens to be active later. `revoke_point(pnt)` uses a deadlock-free lock-and-revalidate convergence loop over affected workloads, performs a recursive BFS over descendants, and persists `pnt` in `revoked_points` so late forks are rejected immediately.

---

## 3. Guest Lifecycle & Freeze Protocol (`crates/cordon-agent/`)

Virtax's `virtax.init.Guest` gRPC `Hook` enum defines `BEFORE_CAPTURE`, `AFTER_START_FROM_POINT`, and `AFTER_WAKE` (there is no `AFTER_CAPTURE` hook). Cordon bridges this cleanly:

1. **`BEFORE_CAPTURE`:**
   - Self-mounts `cgroup2` at `/sys/fs/cgroup` and moves user workload PIDs (strictly excluding PID 1, `cordon-agent`, `/virtax/services/*`, and kernel threads) into `/sys/fs/cgroup/cordon-workload`.
   - Writes `1` to `cgroup.freeze` and polls `cgroup.events` for `frozen 1` (with convergent multi-pass `SIGSTOP` fallback).
   - Spawns a **parent-only thaw watchdog** delayed by `300 ms` (exceeding the `<2 ms` UDS pause hop). It polls `GET /v1/whoami` and thaws **only** on `200 OK` matching `pre_capture_machine_id` (re-checking cancellation after async awaits). A cloned watchdog inside a forked child observes the child's new `machine_id` and exits without thawing.
2. **`AFTER_START_FROM_POINT` / `AFTER_WAKE`:**
   - Increments `hook_generation`, cancels any cloned parent watchdog, and spawns a **detached** pipeline (immune to Virtax's `5 s` `HOOK_WAIT` gRPC cancellation).
   - Atomically regenerates `/etc/machine-id` (128-bit `OsRng`, fail-closed on error) and `/run/cordon/generation`.
   - Attempts pure-Rust Netlink `SOCK_DESTROY` on stale TCP sockets and delivers `SIGHUP` to workload PIDs for cooperative PRNG/pool reset.
   - Publishes `last_machine_id_hash` to its gRPC `cordon.guest.Status/Inspect` endpoint, then calls `POST 169.254.169.250/v1/attest`.
   - `cordon-host` calls back over Virtax's privileged `Hosted/Call` channel to verify `Inspect.machine_id_file_hash == AttestRequest.new_machine_id_hash`.
   - Only after `200 OK` (and `hook_generation` match) does `cordon-agent` thaw the workload.

---

## 4. Userspace PRNG Remediation (`libcordon_reseed.so` + `SIGHUP`)

Virtax's kernel `virtax-reseed` kthread reseeds `/dev/urandom` on fork, but userspace CSPRNGs (`OpenSSL 3 DRBG` in Node.js, Rust `ChaCha12` `ThreadRng`, Python `random`) detect fork only via PID change — which never changes across a VM fork (`pid: 1` in both clones).

Cordon addresses both layers with explicit scope boundaries:
- **Dynamically linked OpenSSL 3 runtimes (`libcrypto.so.3`):** `workloads/cordon-reseed/cordon_reseed.c` builds `/usr/local/lib/libcordon_reseed.so` (`LD_PRELOAD`), interposing `RAND_bytes`, `RAND_priv_bytes`, `RAND_bytes_ex`, and `RAND_priv_bytes_ex` to draw directly from Linux `getrandom(2)` — verified at **0/15 fork collisions on unmodified Alpine Node.js `v20.15.1` `crypto.randomBytes()` and `crypto.randomUUID()`**. It does **not** reseed V8 `Math.random()`.
- **Non-OpenSSL userspace PRNGs & connection pools:** Python `random`, Go `math/rand`, statically linked Rust `ChaCha12`, and stale HTTP keep-alive pools are not remediated by `libcordon_reseed.so`; they require application-specific handling (such as `SIGHUP` reseed/pool-reset handlers on `HOOK_AFTER_START_FROM_POINT`), a kernel randomness source (`os.urandom()` / `getrandom(2)`), or process recycling.

---

## 5. Crate Layout

| Crate | Role |
| :--- | :--- |
| `crates/cordon-proto` | `tonic`/`prost` codegen for vendored Virtax protos + `cordon.guest.Status` |
| `crates/cordon-host` | Native Virtax `host_service`, SQLite WAL store, `Hosted/Call` verifier, HTTP→TLS secret proxy, admin API |
| `crates/cordon-agent` | Native Virtax `guest_service` (`Guest` + `Status`), `cgroup2` freezer, parent watchdog, Netlink + `SIGHUP` hygiene |
| `crates/cordon-ctl` | Operator CLI (`status`, `promote`, `revoke`, `lineage`, `audit`) |
| `crates/cordon-bench` | Live secp256k1 ECDSA nonce-reuse key-recovery attacker (`k256`) + 1,000-req fencing harness |
| `workloads/upstream-ledger` | Protected HTTP / `rustls` HTTPS ledger enforcing Bearer secret + monotonic `X-Cordon-Epoch` |
| `workloads/ecdsa-signer` | secp256k1 signer using `ChaCha12` userspace CSPRNG (reseeds from `OsRng` on `SIGHUP`) |
| `workloads/cordon-reseed` | `LD_PRELOAD` OpenSSL 3 `RAND_bytes*` → `getrandom(2)` interposer for unmodified runtimes |
