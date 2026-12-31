use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use cordon_proto::virtax::cluster::Placed;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::OnForkPolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncarnationState {
    Quarantined,
    Standby,
    Active,
    Fenced,
    Revoked,
}

impl IncarnationState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quarantined => "QUARANTINED",
            Self::Standby => "STANDBY",
            Self::Active => "ACTIVE",
            Self::Fenced => "FENCED",
            Self::Revoked => "REVOKED",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "QUARANTINED" => Ok(Self::Quarantined),
            "STANDBY" => Ok(Self::Standby),
            "ACTIVE" => Ok(Self::Active),
            "FENCED" => Ok(Self::Fenced),
            "REVOKED" => Ok(Self::Revoked),
            other => anyhow::bail!("unknown incarnation state: {other}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incarnation {
    pub machine_id: String,
    pub workload_id: String,
    pub name: String,
    pub from_point: Option<String>,
    pub epoch: u64,
    pub state: IncarnationState,
    pub created_at: i64,
    pub attested_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub hygiene_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workload {
    pub workload_id: String,
    pub active_epoch: u64,
    pub active_machine_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FenceTarget {
    pub route_name: String,
    pub fence_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFence {
    pub workload_id: String,
    pub required_epoch: u64,
    pub required_targets: Vec<FenceTarget>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthSnapshot {
    pub workloads: HashMap<String, Workload>,
    pub incarnations: HashMap<String, Incarnation>,
    pub revoked_points: HashSet<String>,
    /// Durable outbox of `(workload_id -> PendingFence)` transitions whose downstream
    /// `fence_url` acknowledgements are still incomplete. While present, all fenced writes
    /// for `workload_id` are blocked with `503 downstream-fence-pending` — even across crashes
    /// and configuration drift.
    #[serde(default)]
    pub pending_downstream_fences: HashMap<String, PendingFence>,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("incarnation not found: {0}")]
    NotFound(String),
    #[error("incarnation {0} is in terminal state {1} and cannot transition")]
    TerminalState(String, String),
    #[error("incarnation {0} is still QUARANTINED and must attest before promotion")]
    StillQuarantined(String),
    #[error("database error: {0}")]
    Db(#[from] anyhow::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allowed {
        workload_id: String,
        epoch: u64,
    },
    Quarantined,
    Revoked,
    StandbyNotPromoted {
        workload_id: String,
        active_epoch: u64,
    },
    StaleEpoch {
        workload_id: String,
        held_epoch: u64,
        active_epoch: u64,
    },
    DownstreamFencePending {
        workload_id: String,
        required_epoch: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteResult {
    pub workload_id: String,
    pub machine_id: String,
    pub new_epoch: u64,
    pub fenced_machine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeResult {
    pub revoked_machines: Vec<String>,
    pub revoked_points: Vec<String>,
    /// `(workload_id, fence_epoch)` pairs whose active writer was revoked and whose monotonic
    /// downstream fencing epoch was advanced.
    #[serde(default)]
    pub fenced_workloads: Vec<(String, u64)>,
}

/// Crash-safe durable SQLite WAL store + immutable in-memory `AuthSnapshot` for 0-fsync hot-path reads.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    snapshot: Arc<RwLock<Arc<AuthSnapshot>>>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn workload_of(placed: &Placed) -> String {
    if let Some(w) = placed.labels.get("cordon.workload") {
        if !w.trim().is_empty() {
            return w.trim().to_owned();
        }
    }
    if !placed.name.trim().is_empty() {
        return placed.name.trim().to_owned();
    }
    placed.id.clone()
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating db dir {}", parent.display()))?;
            }
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("opening sqlite db {}", db_path.display()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS workloads (
                workload_id TEXT PRIMARY KEY,
                active_epoch INTEGER NOT NULL,
                active_machine_id TEXT
            );

            CREATE TABLE IF NOT EXISTS incarnations (
                machine_id TEXT PRIMARY KEY,
                workload_id TEXT NOT NULL,
                name TEXT NOT NULL,
                from_point TEXT,
                epoch INTEGER NOT NULL,
                state TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                attested_at INTEGER,
                revoked_at INTEGER,
                hygiene_json TEXT
            );

            CREATE TABLE IF NOT EXISTS revoked_points (
                point_id TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS point_lineage (
                point_id TEXT PRIMARY KEY,
                source_machine_id TEXT NOT NULL,
                recorded_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_downstream_fences (
                workload_id TEXT PRIMARY KEY,
                required_epoch INTEGER NOT NULL,
                required_targets_json TEXT NOT NULL DEFAULT '[]',
                updated_at INTEGER NOT NULL
            );
            ",
        )
        .context("initializing cordon sqlite schema")?;
        // Forward-compatible migration for existing DBs created before T8.13.
        let _ = conn.execute(
            "ALTER TABLE pending_downstream_fences ADD COLUMN required_targets_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );

        let snap = load_snapshot(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            snapshot: Arc::new(RwLock::new(Arc::new(snap))),
        })
    }

    /// Zero-disk-I/O snapshot read for `/proxy/*` hot path.
    pub fn snapshot(&self) -> Arc<AuthSnapshot> {
        Arc::clone(&self.snapshot.read().unwrap())
    }

    fn publish_snapshot(&self, conn: &Connection) -> Result<()> {
        let snap = load_snapshot(conn)?;
        *self.snapshot.write().unwrap() = Arc::new(snap);
        Ok(())
    }

    /// Register an incarnation on first sighting (or return existing).
    /// Enforces `QUARANTINED` on forks (`from.is_some()`) and immediate `REVOKED` if any ancestor point was revoked.
    pub fn register_or_get(&self, placed: &Placed, require_attest: bool) -> Result<Incarnation> {
        // Fast path: already known in snapshot (no SQLite lock or write needed).
        if let Some(existing) = self.snapshot().incarnations.get(&placed.id) {
            return Ok(existing.clone());
        }

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if let Some(existing) = get_incarnation_tx(&tx, &placed.id)? {
            tx.commit()?;
            return Ok(existing);
        }

        let workload_id = workload_of(placed);
        let ts = now_ms();
        let from_point = placed.from.clone().filter(|s| !s.is_empty());

        ensure_workload_tx(&tx, &workload_id)?;
        let workload = get_workload_tx(&tx, &workload_id)?.unwrap();

        let is_revoked_lineage = match from_point.as_deref() {
            Some(pt) => is_point_or_ancestor_revoked_tx(&tx, pt)?,
            None => false,
        };

        let (state, epoch, revoked_at) = if is_revoked_lineage {
            (IncarnationState::Revoked, 0u64, Some(ts))
        } else if from_point.is_some() || require_attest {
            (IncarnationState::Quarantined, 0u64, None)
        } else if workload.active_epoch == 0 {
            tx.execute(
                "UPDATE workloads SET active_epoch = 1, active_machine_id = ?1 WHERE workload_id = ?2",
                params![placed.id, workload_id],
            )?;
            (IncarnationState::Active, 1u64, None)
        } else {
            (IncarnationState::Standby, 0u64, None)
        };

        tx.execute(
            "INSERT INTO incarnations (machine_id, workload_id, name, from_point, epoch, state, created_at, attested_at, revoked_at, hygiene_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, NULL)",
            params![
                placed.id,
                workload_id,
                placed.name,
                from_point,
                epoch as i64,
                state.as_str(),
                ts,
                revoked_at
            ],
        )?;

        let inc = get_incarnation_tx(&tx, &placed.id)?.unwrap();
        tx.commit()?;
        self.publish_snapshot(&conn)?;
        Ok(inc)
    }

    /// Record `point_id -> source_machine_id` so multi-generation subtree revocation works.
    pub fn record_point_lineage(&self, point_id: &str, source_machine_id: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO point_lineage (point_id, source_machine_id, recorded_at) VALUES (?1, ?2, ?3)",
            params![point_id, source_machine_id, now_ms()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Complete post-fork hygiene attestation for `machine_id`.
    /// Transitions `QUARANTINED -> ACTIVE` (if workload has `active_epoch == 0` or `AutoPromote`),
    /// otherwise `QUARANTINED -> STANDBY` (preserving <=1 active writer invariant).
    pub fn attest(
        &self,
        placed: &Placed,
        hygiene_json: &str,
        on_fork: OnForkPolicy,
    ) -> std::result::Result<Incarnation, StoreError> {
        self.attest_with_fence_outbox(placed, hygiene_json, on_fork, &[])
    }

    pub fn attest_with_fence_outbox(
        &self,
        placed: &Placed,
        hygiene_json: &str,
        on_fork: OnForkPolicy,
        required_targets: &[FenceTarget],
    ) -> std::result::Result<Incarnation, StoreError> {
        let _ = self.register_or_get(placed, true)?;

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(anyhow::Error::from)?;

        let inc = get_incarnation_tx(&tx, &placed.id)?
            .ok_or_else(|| StoreError::NotFound(placed.id.clone()))?;

        match inc.state {
            IncarnationState::Revoked | IncarnationState::Fenced => {
                return Err(StoreError::TerminalState(
                    inc.machine_id,
                    inc.state.as_str().to_owned(),
                ));
            }
            IncarnationState::Active | IncarnationState::Standby => {
                tx.execute(
                    "UPDATE incarnations SET attested_at = COALESCE(attested_at, ?1), hygiene_json = ?2 WHERE machine_id = ?3",
                    params![now_ms(), hygiene_json, placed.id],
                )
                .map_err(anyhow::Error::from)?;
                let updated = get_incarnation_tx(&tx, &placed.id)?.unwrap();
                tx.commit().map_err(anyhow::Error::from)?;
                self.publish_snapshot(&conn)?;
                return Ok(updated);
            }
            IncarnationState::Quarantined => {}
        }

        let ts = now_ms();
        let workload = get_workload_tx(&tx, &inc.workload_id)?.unwrap();

        if workload.active_epoch == 0 {
            tx.execute(
                "UPDATE workloads SET active_epoch = 1, active_machine_id = ?1 WHERE workload_id = ?2",
                params![inc.machine_id, inc.workload_id],
            )
            .map_err(anyhow::Error::from)?;
            tx.execute(
                "UPDATE incarnations SET state = ?1, epoch = 1, attested_at = ?2, hygiene_json = ?3 WHERE machine_id = ?4",
                params![IncarnationState::Active.as_str(), ts, hygiene_json, inc.machine_id],
            )
            .map_err(anyhow::Error::from)?;
        } else if on_fork == OnForkPolicy::AutoPromote {
            let new_epoch = workload.active_epoch + 1;
            if let Some(prev) = workload.active_machine_id.as_deref() {
                if prev != inc.machine_id {
                    tx.execute(
                        "UPDATE incarnations SET state = ?1 WHERE machine_id = ?2 AND state = ?3",
                        params![
                            IncarnationState::Fenced.as_str(),
                            prev,
                            IncarnationState::Active.as_str()
                        ],
                    )
                    .map_err(anyhow::Error::from)?;
                }
            }
            tx.execute(
                "UPDATE workloads SET active_epoch = ?1, active_machine_id = ?2 WHERE workload_id = ?3",
                params![new_epoch as i64, inc.machine_id, inc.workload_id],
            )
            .map_err(anyhow::Error::from)?;
            tx.execute(
                "UPDATE incarnations SET state = ?1, epoch = ?2, attested_at = ?3, hygiene_json = ?4 WHERE machine_id = ?5",
                params![
                    IncarnationState::Active.as_str(),
                    new_epoch as i64,
                    ts,
                    hygiene_json,
                    inc.machine_id
                ],
            )
            .map_err(anyhow::Error::from)?;
            if !required_targets.is_empty() && workload.active_epoch > 0 {
                upsert_pending_fence_tx(&tx, &inc.workload_id, new_epoch, required_targets, ts)?;
            }
        } else {
            tx.execute(
                "UPDATE incarnations SET state = ?1, attested_at = ?2, hygiene_json = ?3 WHERE machine_id = ?4",
                params![IncarnationState::Standby.as_str(), ts, hygiene_json, inc.machine_id],
            )
            .map_err(anyhow::Error::from)?;
        }

        let updated = get_incarnation_tx(&tx, &placed.id)?.unwrap();
        tx.commit().map_err(anyhow::Error::from)?;
        self.publish_snapshot(&conn)?;
        Ok(updated)
    }

    /// Atomically promote a `STANDBY` (or already `ACTIVE`) incarnation to the next monotonic epoch,
    /// permanently fencing the previous active incarnation.
    pub fn promote(&self, machine_id: &str) -> std::result::Result<PromoteResult, StoreError> {
        self.promote_with_fence_outbox(machine_id, &[])
    }

    pub fn promote_with_fence_outbox(
        &self,
        machine_id: &str,
        required_targets: &[FenceTarget],
    ) -> std::result::Result<PromoteResult, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(anyhow::Error::from)?;

        let inc = get_incarnation_tx(&tx, machine_id)?
            .ok_or_else(|| StoreError::NotFound(machine_id.to_owned()))?;

        match inc.state {
            IncarnationState::Quarantined => {
                return Err(StoreError::StillQuarantined(inc.machine_id));
            }
            IncarnationState::Revoked | IncarnationState::Fenced => {
                return Err(StoreError::TerminalState(
                    inc.machine_id,
                    inc.state.as_str().to_owned(),
                ));
            }
            IncarnationState::Active | IncarnationState::Standby => {}
        }

        let workload = get_workload_tx(&tx, &inc.workload_id)?.unwrap();
        let new_epoch = workload.active_epoch + 1;
        let mut fenced_machine_id = None;

        if let Some(prev) = workload.active_machine_id.as_deref() {
            if prev != inc.machine_id {
                tx.execute(
                    "UPDATE incarnations SET state = ?1 WHERE machine_id = ?2 AND state = ?3",
                    params![
                        IncarnationState::Fenced.as_str(),
                        prev,
                        IncarnationState::Active.as_str()
                    ],
                )
                .map_err(anyhow::Error::from)?;
                fenced_machine_id = Some(prev.to_owned());
            }
        }

        tx.execute(
            "UPDATE workloads SET active_epoch = ?1, active_machine_id = ?2 WHERE workload_id = ?3",
            params![new_epoch as i64, inc.machine_id, inc.workload_id],
        )
        .map_err(anyhow::Error::from)?;

        tx.execute(
            "UPDATE incarnations SET state = ?1, epoch = ?2 WHERE machine_id = ?3",
            params![
                IncarnationState::Active.as_str(),
                new_epoch as i64,
                inc.machine_id
            ],
        )
        .map_err(anyhow::Error::from)?;

        if !required_targets.is_empty() {
            upsert_pending_fence_tx(&tx, &inc.workload_id, new_epoch, required_targets, now_ms())?;
        }

        tx.commit().map_err(anyhow::Error::from)?;
        self.publish_snapshot(&conn)?;

        Ok(PromoteResult {
            workload_id: inc.workload_id,
            machine_id: inc.machine_id,
            new_epoch,
            fenced_machine_id,
        })
    }

    /// Permanently revoke a specific machine incarnation.
    pub fn revoke_machine(
        &self,
        machine_id: &str,
    ) -> std::result::Result<RevokeResult, StoreError> {
        self.revoke_machine_with_fence_outbox(machine_id, &[])
    }

    /// Permanently revoke a specific machine incarnation. If the machine was the workload's
    /// active writer, atomically advances the workload's monotonic fencing epoch and records
    /// a durable pending downstream fence entry with `required_targets`.
    pub fn revoke_machine_with_fence_outbox(
        &self,
        machine_id: &str,
        required_targets: &[FenceTarget],
    ) -> std::result::Result<RevokeResult, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(anyhow::Error::from)?;

        let inc = get_incarnation_tx(&tx, machine_id)?
            .ok_or_else(|| StoreError::NotFound(machine_id.to_owned()))?;
        let ts = now_ms();
        let workload = get_workload_tx(&tx, &inc.workload_id)?;
        let was_active = workload
            .as_ref()
            .and_then(|w| w.active_machine_id.as_deref())
            == Some(inc.machine_id.as_str());

        tx.execute(
            "UPDATE incarnations SET state = ?1, revoked_at = COALESCE(revoked_at, ?2) WHERE machine_id = ?3",
            params![IncarnationState::Revoked.as_str(), ts, inc.machine_id],
        )
        .map_err(anyhow::Error::from)?;

        let mut fenced_workloads = Vec::new();
        if was_active {
            let fence_epoch = workload.map(|w| w.active_epoch + 1).unwrap_or(1);
            tx.execute(
                "UPDATE workloads SET active_epoch = ?1, active_machine_id = NULL WHERE workload_id = ?2 AND active_machine_id = ?3",
                params![fence_epoch as i64, inc.workload_id, inc.machine_id],
            )
            .map_err(anyhow::Error::from)?;
            if !required_targets.is_empty() {
                upsert_pending_fence_tx(&tx, &inc.workload_id, fence_epoch, required_targets, ts)?;
            }
            fenced_workloads.push((inc.workload_id.clone(), fence_epoch));
        }

        tx.commit().map_err(anyhow::Error::from)?;
        self.publish_snapshot(&conn)?;

        Ok(RevokeResult {
            revoked_machines: vec![inc.machine_id],
            revoked_points: vec![],
            fenced_workloads,
        })
    }

    /// Resolve which workloads are actually descended from `point_id`, returning sorted
    /// `(workload_id, active_epoch_if_active_machine_is_affected)` pairs so `revoke_point`
    /// never locks or cancels unrelated workloads (nor an unaffected active parent).
    pub fn affected_active_epochs_for_point(
        &self,
        point_id: &str,
    ) -> Result<Vec<(String, Option<u64>)>> {
        let conn = self.conn.lock().unwrap();
        let mut points_seen = HashSet::new();
        let mut machines_seen = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(point_id.to_owned());

        while let Some(pt) = queue.pop_front() {
            if !points_seen.insert(pt.clone()) {
                continue;
            }
            let mut stmt =
                conn.prepare("SELECT machine_id FROM incarnations WHERE from_point = ?1")?;
            let rows = stmt.query_map(params![pt], |r| r.get::<_, String>(0))?;
            let children: Vec<String> = rows.collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            for m in children {
                if machines_seen.insert(m.clone()) {
                    let mut pstmt = conn.prepare(
                        "SELECT point_id FROM point_lineage WHERE source_machine_id = ?1",
                    )?;
                    let prows = pstmt.query_map(params![m], |r| r.get::<_, String>(0))?;
                    for child_pt in prows {
                        queue.push_back(child_pt?);
                    }
                }
            }
        }

        let snap = self.snapshot();
        let mut affected: HashMap<String, Option<u64>> = HashMap::new();
        for mid in &machines_seen {
            if let Some(inc) = snap.incarnations.get(mid) {
                let entry = affected.entry(inc.workload_id.clone()).or_insert(None);
                if inc.state == IncarnationState::Active && inc.epoch > 0 {
                    *entry = Some(inc.epoch);
                }
            }
        }
        let mut out: Vec<(String, Option<u64>)> = affected.into_iter().collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Permanently revoke a Point and all existing (multi-generation) + future descendants forked from it.
    pub fn revoke_point(&self, point_id: &str) -> std::result::Result<RevokeResult, StoreError> {
        self.revoke_point_with_fence_outbox(point_id, &[])
    }

    /// Permanently revoke a Point and its descendants; for every workload whose active writer is
    /// revoked, atomically advances that workload's monotonic fencing epoch and records a durable
    /// pending downstream fence entry with `required_targets`.
    pub fn revoke_point_with_fence_outbox(
        &self,
        point_id: &str,
        required_targets: &[FenceTarget],
    ) -> std::result::Result<RevokeResult, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(anyhow::Error::from)?;
        let ts = now_ms();

        let mut points_to_revoke = HashSet::new();
        let mut machines_to_revoke = HashSet::new();
        let mut point_queue = VecDeque::new();
        point_queue.push_back(point_id.to_owned());

        while let Some(pt) = point_queue.pop_front() {
            if !points_to_revoke.insert(pt.clone()) {
                continue;
            }
            let mut stmt = tx
                .prepare("SELECT machine_id FROM incarnations WHERE from_point = ?1")
                .map_err(anyhow::Error::from)?;
            let rows = stmt
                .query_map(params![pt], |r| r.get::<_, String>(0))
                .map_err(anyhow::Error::from)?;
            let child_machines: Vec<String> = rows
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(anyhow::Error::from)?;
            drop(stmt);

            for m in child_machines {
                if machines_to_revoke.insert(m.clone()) {
                    // Find any points captured from this descendant machine (multi-generation)
                    let mut pstmt = tx
                        .prepare("SELECT point_id FROM point_lineage WHERE source_machine_id = ?1")
                        .map_err(anyhow::Error::from)?;
                    let prows = pstmt
                        .query_map(params![m], |r| r.get::<_, String>(0))
                        .map_err(anyhow::Error::from)?;
                    for child_pt in prows {
                        point_queue.push_back(child_pt.map_err(anyhow::Error::from)?);
                    }
                }
            }
        }

        let mut revoked_points: Vec<String> = points_to_revoke.into_iter().collect();
        revoked_points.sort();
        for pt in &revoked_points {
            tx.execute(
                "INSERT OR IGNORE INTO revoked_points (point_id, revoked_at) VALUES (?1, ?2)",
                params![pt, ts],
            )
            .map_err(anyhow::Error::from)?;
        }

        let mut revoked_machines: Vec<String> = machines_to_revoke.into_iter().collect();
        revoked_machines.sort();
        let mut fenced_map: HashMap<String, u64> = HashMap::new();
        for m in &revoked_machines {
            let inc_opt = get_incarnation_tx(&tx, m)?;
            tx.execute(
                "UPDATE incarnations SET state = ?1, revoked_at = COALESCE(revoked_at, ?2) WHERE machine_id = ?3",
                params![IncarnationState::Revoked.as_str(), ts, m],
            )
            .map_err(anyhow::Error::from)?;
            if let Some(inc) = inc_opt {
                if let Some(wl) = get_workload_tx(&tx, &inc.workload_id)? {
                    if wl.active_machine_id.as_deref() == Some(m.as_str()) {
                        let fence_epoch = wl.active_epoch + 1;
                        tx.execute(
                            "UPDATE workloads SET active_epoch = ?1, active_machine_id = NULL WHERE workload_id = ?2 AND active_machine_id = ?3",
                            params![fence_epoch as i64, inc.workload_id, m],
                        )
                        .map_err(anyhow::Error::from)?;
                        if !required_targets.is_empty() {
                            upsert_pending_fence_tx(
                                &tx,
                                &inc.workload_id,
                                fence_epoch,
                                required_targets,
                                ts,
                            )?;
                        }
                        fenced_map.insert(inc.workload_id, fence_epoch);
                    }
                }
            }
        }

        tx.commit().map_err(anyhow::Error::from)?;
        self.publish_snapshot(&conn)?;

        let mut fenced_workloads: Vec<(String, u64)> = fenced_map.into_iter().collect();
        fenced_workloads.sort_by(|a, b| a.0.cmp(&b.0));

        Ok(RevokeResult {
            revoked_machines,
            revoked_points,
            fenced_workloads,
        })
    }

    /// Clear a durable pending downstream fence entry ONLY if `required_epoch <= acked_epoch`.
    pub fn clear_pending_downstream_fence(
        &self,
        workload_id: &str,
        acked_epoch: u64,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM pending_downstream_fences WHERE workload_id = ?1 AND required_epoch <= ?2",
            params![workload_id, acked_epoch as i64],
        )?;
        tx.commit()?;
        self.publish_snapshot(&conn)?;
        Ok(())
    }

    /// Explicitly retire a decommissioned downstream target from a workload's pending fence outbox.
    /// Returns the remaining unacknowledged targets (empty means the outbox entry was cleared).
    pub fn retire_pending_fence_target(
        &self,
        workload_id: &str,
        target: &FenceTarget,
    ) -> Result<Option<Vec<FenceTarget>>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT required_epoch, required_targets_json FROM pending_downstream_fences WHERE workload_id = ?1",
                params![workload_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((_ep, json)) = existing else {
            tx.commit()?;
            return Ok(None);
        };
        let mut targets: Vec<FenceTarget> = serde_json::from_str(&json).unwrap_or_default();
        let before = targets.len();
        targets.retain(|t| t != target);
        if targets.len() == before {
            tx.commit()?;
            return Ok(None);
        }
        if targets.is_empty() {
            tx.execute(
                "DELETE FROM pending_downstream_fences WHERE workload_id = ?1",
                params![workload_id],
            )?;
        } else {
            let new_json = serde_json::to_string(&targets)?;
            tx.execute(
                "UPDATE pending_downstream_fences SET required_targets_json = ?1, updated_at = ?2 WHERE workload_id = ?3",
                params![new_json, now_ms(), workload_id],
            )?;
        }
        tx.commit()?;
        self.publish_snapshot(&conn)?;
        Ok(Some(targets))
    }

    /// Return all incomplete durable downstream fences sorted deterministically by `workload_id`.
    pub fn pending_downstream_fences(&self) -> Vec<PendingFence> {
        let snap = self.snapshot();
        let mut out: Vec<PendingFence> = snap.pending_downstream_fences.values().cloned().collect();
        out.sort_by(|a, b| a.workload_id.cmp(&b.workload_id));
        out
    }

    /// Hot-path authorization decision using immutable `AuthSnapshot` (0 disk I/O).
    pub fn authorize_request(&self, machine_id: &str, fenced_route: bool) -> AuthDecision {
        let snap = self.snapshot();
        let Some(inc) = snap.incarnations.get(machine_id) else {
            return AuthDecision::Quarantined;
        };

        if let Some(pt) = inc.from_point.as_deref() {
            if snap.revoked_points.contains(pt) {
                return AuthDecision::Revoked;
            }
        }

        let active_epoch = snap
            .workloads
            .get(&inc.workload_id)
            .map(|w| w.active_epoch)
            .unwrap_or(0);

        match inc.state {
            IncarnationState::Quarantined => AuthDecision::Quarantined,
            IncarnationState::Revoked => AuthDecision::Revoked,
            IncarnationState::Fenced => AuthDecision::StaleEpoch {
                workload_id: inc.workload_id.clone(),
                held_epoch: inc.epoch,
                active_epoch,
            },
            IncarnationState::Standby => {
                if fenced_route {
                    AuthDecision::StandbyNotPromoted {
                        workload_id: inc.workload_id.clone(),
                        active_epoch,
                    }
                } else {
                    AuthDecision::Allowed {
                        workload_id: inc.workload_id.clone(),
                        epoch: inc.epoch,
                    }
                }
            }
            IncarnationState::Active => {
                if fenced_route {
                    if let Some(pending) = snap.pending_downstream_fences.get(&inc.workload_id) {
                        return AuthDecision::DownstreamFencePending {
                            workload_id: inc.workload_id.clone(),
                            required_epoch: pending.required_epoch,
                        };
                    }
                }
                let is_owner = snap
                    .workloads
                    .get(&inc.workload_id)
                    .and_then(|w| w.active_machine_id.as_deref())
                    == Some(inc.machine_id.as_str());
                if fenced_route && (!is_owner || inc.epoch != active_epoch) {
                    AuthDecision::StaleEpoch {
                        workload_id: inc.workload_id.clone(),
                        held_epoch: inc.epoch,
                        active_epoch,
                    }
                } else {
                    AuthDecision::Allowed {
                        workload_id: inc.workload_id.clone(),
                        epoch: inc.epoch,
                    }
                }
            }
        }
    }
}

fn upsert_pending_fence_tx(
    tx: &rusqlite::Transaction<'_>,
    workload_id: &str,
    required_epoch: u64,
    new_targets: &[FenceTarget],
    ts: i64,
) -> Result<()> {
    let existing: Option<(i64, String)> = tx
        .query_row(
            "SELECT required_epoch, required_targets_json FROM pending_downstream_fences WHERE workload_id = ?1",
            params![workload_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (merged_epoch, mut merged_targets): (u64, Vec<FenceTarget>) = match existing {
        Some((old_ep, old_json)) => {
            let old_targets: Vec<FenceTarget> = serde_json::from_str(&old_json).unwrap_or_default();
            ((old_ep as u64).max(required_epoch), old_targets)
        }
        None => (required_epoch, Vec::new()),
    };
    for t in new_targets {
        if !merged_targets.contains(t) {
            merged_targets.push(t.clone());
        }
    }
    merged_targets.sort();
    let targets_json = serde_json::to_string(&merged_targets)?;
    tx.execute(
        "INSERT INTO pending_downstream_fences (workload_id, required_epoch, required_targets_json, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(workload_id) DO UPDATE SET
           required_epoch = excluded.required_epoch,
           required_targets_json = excluded.required_targets_json,
           updated_at = excluded.updated_at",
        params![workload_id, merged_epoch as i64, targets_json, ts],
    )?;
    Ok(())
}

fn ensure_workload_tx(tx: &rusqlite::Transaction<'_>, workload_id: &str) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO workloads (workload_id, active_epoch, active_machine_id) VALUES (?1, 0, NULL)",
        params![workload_id],
    )?;
    Ok(())
}

fn get_workload_tx(tx: &rusqlite::Transaction<'_>, workload_id: &str) -> Result<Option<Workload>> {
    let w = tx
        .query_row(
            "SELECT workload_id, active_epoch, active_machine_id FROM workloads WHERE workload_id = ?1",
            params![workload_id],
            |r| {
                Ok(Workload {
                    workload_id: r.get(0)?,
                    active_epoch: r.get::<_, i64>(1)? as u64,
                    active_machine_id: r.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(w)
}

fn get_incarnation_tx(
    tx: &rusqlite::Transaction<'_>,
    machine_id: &str,
) -> Result<Option<Incarnation>> {
    let row = tx
        .query_row(
            "SELECT machine_id, workload_id, name, from_point, epoch, state, created_at, attested_at, revoked_at, hygiene_json
             FROM incarnations WHERE machine_id = ?1",
            params![machine_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)? as u64,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some((
            machine_id,
            workload_id,
            name,
            from_point,
            epoch,
            state_str,
            created_at,
            attested_at,
            revoked_at,
            hygiene_json,
        )) => Ok(Some(Incarnation {
            machine_id,
            workload_id,
            name,
            from_point,
            epoch,
            state: IncarnationState::parse(&state_str)?,
            created_at,
            attested_at,
            revoked_at,
            hygiene_json,
        })),
        None => Ok(None),
    }
}

fn is_point_or_ancestor_revoked_tx(tx: &rusqlite::Transaction<'_>, point_id: &str) -> Result<bool> {
    let mut visited = HashSet::new();
    let mut current = Some(point_id.to_owned());
    while let Some(pt) = current {
        if !visited.insert(pt.clone()) {
            break;
        }
        let revoked: Option<i64> = tx
            .query_row(
                "SELECT revoked_at FROM revoked_points WHERE point_id = ?1",
                params![pt],
                |r| r.get(0),
            )
            .optional()?;
        if revoked.is_some() {
            return Ok(true);
        }
        // Walk up to the machine this point was captured from, then to its `from_point`.
        let src_machine: Option<String> = tx
            .query_row(
                "SELECT source_machine_id FROM point_lineage WHERE point_id = ?1",
                params![pt],
                |r| r.get(0),
            )
            .optional()?;
        current = match src_machine {
            Some(m) => {
                if let Some(inc) = get_incarnation_tx(tx, &m)? {
                    if inc.state == IncarnationState::Revoked {
                        return Ok(true);
                    }
                    inc.from_point
                } else {
                    None
                }
            }
            None => None,
        };
    }
    Ok(false)
}

fn load_snapshot(conn: &Connection) -> Result<AuthSnapshot> {
    let mut workloads = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT workload_id, active_epoch, active_machine_id FROM workloads")?;
        let rows = stmt.query_map([], |r| {
            Ok(Workload {
                workload_id: r.get(0)?,
                active_epoch: r.get::<_, i64>(1)? as u64,
                active_machine_id: r.get(2)?,
            })
        })?;
        for w in rows {
            let w = w?;
            workloads.insert(w.workload_id.clone(), w);
        }
    }

    let mut incarnations = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT machine_id, workload_id, name, from_point, epoch, state, created_at, attested_at, revoked_at, hygiene_json FROM incarnations",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)? as u64,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, Option<String>>(9)?,
            ))
        })?;
        for r in rows {
            let (
                machine_id,
                workload_id,
                name,
                from_point,
                epoch,
                state_str,
                created_at,
                attested_at,
                revoked_at,
                hygiene_json,
            ) = r?;
            incarnations.insert(
                machine_id.clone(),
                Incarnation {
                    machine_id,
                    workload_id,
                    name,
                    from_point,
                    epoch,
                    state: IncarnationState::parse(&state_str)?,
                    created_at,
                    attested_at,
                    revoked_at,
                    hygiene_json,
                },
            );
        }
    }

    let mut revoked_points = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT point_id FROM revoked_points")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for pt in rows {
            revoked_points.insert(pt?);
        }
    }

    let mut pending_downstream_fences = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT workload_id, required_epoch, required_targets_json FROM pending_downstream_fences",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            let (wl, ep, json) = r?;
            let required_targets: Vec<FenceTarget> =
                serde_json::from_str(&json).unwrap_or_default();
            pending_downstream_fences.insert(
                wl.clone(),
                PendingFence {
                    workload_id: wl,
                    required_epoch: ep,
                    required_targets,
                },
            );
        }
    }

    Ok(AuthSnapshot {
        workloads,
        incarnations,
        revoked_points,
        pending_downstream_fences,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placed(id: &str, workload: &str, from: Option<&str>) -> Placed {
        let mut labels = HashMap::new();
        labels.insert("cordon.workload".to_owned(), workload.to_owned());
        Placed {
            id: id.to_owned(),
            name: id.to_owned(),
            labels,
            from: from.map(ToOwned::to_owned),
            ..Default::default()
        }
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cordon-test-{}-{}", name, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("cordon.db")
    }

    #[test]
    fn store_single_active_writer_standby_and_monotonic_promotion() {
        let db = temp_db("fencing");
        let store = Store::open(&db).unwrap();

        let p = placed("mch_parent", "ledger", None);
        let inc_p = store.register_or_get(&p, false).unwrap();
        assert_eq!(inc_p.state, IncarnationState::Active);
        assert_eq!(inc_p.epoch, 1);
        assert_eq!(
            store.authorize_request("mch_parent", true),
            AuthDecision::Allowed {
                workload_id: "ledger".to_owned(),
                epoch: 1
            }
        );

        // Forked child starts QUARANTINED.
        let c = placed("mch_child", "ledger", Some("pnt_1"));
        let inc_c = store.register_or_get(&c, false).unwrap();
        assert_eq!(inc_c.state, IncarnationState::Quarantined);
        assert_eq!(
            store.authorize_request("mch_child", true),
            AuthDecision::Quarantined
        );
        assert!(matches!(
            store.promote("mch_child"),
            Err(StoreError::StillQuarantined(_))
        ));

        // Attest child under Standby policy -> STANDBY (cannot write on fenced route, read route OK).
        let inc_c = store
            .attest(&c, r#"{"hygiene_ms":4}"#, OnForkPolicy::Standby)
            .unwrap();
        assert_eq!(inc_c.state, IncarnationState::Standby);
        assert_eq!(
            store.authorize_request("mch_child", true),
            AuthDecision::StandbyNotPromoted {
                workload_id: "ledger".to_owned(),
                active_epoch: 1
            }
        );
        assert_eq!(
            store.authorize_request("mch_child", false),
            AuthDecision::Allowed {
                workload_id: "ledger".to_owned(),
                epoch: 0
            }
        );

        // Promote child -> Epoch 2, parent permanently FENCED.
        let res = store.promote("mch_child").unwrap();
        assert_eq!(res.new_epoch, 2);
        assert_eq!(res.fenced_machine_id.as_deref(), Some("mch_parent"));
        assert_eq!(
            store.authorize_request("mch_parent", true),
            AuthDecision::StaleEpoch {
                workload_id: "ledger".to_owned(),
                held_epoch: 1,
                active_epoch: 2
            }
        );
        assert_eq!(
            store.authorize_request("mch_child", true),
            AuthDecision::Allowed {
                workload_id: "ledger".to_owned(),
                epoch: 2
            }
        );

        // Reopen DB (simulating SIGKILL + restart): parent MUST stay fenced!
        drop(store);
        let reopened = Store::open(&db).unwrap();
        assert_eq!(
            reopened.authorize_request("mch_parent", true),
            AuthDecision::StaleEpoch {
                workload_id: "ledger".to_owned(),
                held_epoch: 1,
                active_epoch: 2
            }
        );
        assert!(matches!(
            reopened.promote("mch_parent"),
            Err(StoreError::TerminalState(_, _))
        ));
    }

    #[test]
    fn store_multi_generation_and_late_fork_point_revocation() {
        let db = temp_db("revoke");
        let store = Store::open(&db).unwrap();

        let p = placed("mch_p", "w1", None);
        let c1 = placed("mch_c1", "w1", Some("pnt_1"));
        let gc = placed("mch_gc", "w1", Some("pnt_2"));
        let late = placed("mch_late", "w1", Some("pnt_1"));

        store.register_or_get(&p, false).unwrap();
        store.record_point_lineage("pnt_1", "mch_p").unwrap();
        store.attest(&c1, "{}", OnForkPolicy::Standby).unwrap();
        store.record_point_lineage("pnt_2", "mch_c1").unwrap();
        store.attest(&gc, "{}", OnForkPolicy::Standby).unwrap();

        // Revoke pnt_1 -> must revoke c1 AND grandchild gc (via pnt_2)!
        let rev = store.revoke_point("pnt_1").unwrap();
        assert_eq!(rev.revoked_machines, vec!["mch_c1", "mch_gc"]);
        assert_eq!(rev.revoked_points, vec!["pnt_1", "pnt_2"]);
        assert_eq!(
            store.authorize_request("mch_c1", true),
            AuthDecision::Revoked
        );
        assert_eq!(
            store.authorize_request("mch_gc", true),
            AuthDecision::Revoked
        );

        // Late fork created AFTER revocation from pnt_1 -> immediately REVOKED!
        let inc_late = store.register_or_get(&late, false).unwrap();
        assert_eq!(inc_late.state, IncarnationState::Revoked);
        assert_eq!(
            store.authorize_request("mch_late", true),
            AuthDecision::Revoked
        );
        assert!(matches!(
            store.attest(&late, "{}", OnForkPolicy::Standby),
            Err(StoreError::TerminalState(_, _))
        ));
    }

    #[test]
    fn store_late_point_lineage_registration_preserves_true_parent() {
        let db = temp_db("late-lineage");
        let store = Store::open(&db).unwrap();

        let a = placed("mch_a", "w-lineage", None);
        let b = placed("mch_b", "w-lineage", Some("pnt_from_a_for_b"));
        let late_from_a = placed("mch_late_from_a", "w-lineage", Some("pnt_a_early"));

        // Machine A is active and captures pnt_a_early + pnt_from_a_for_b (recorded at capture time).
        store.register_or_get(&a, false).unwrap();
        store.record_point_lineage("pnt_a_early", "mch_a").unwrap();
        store
            .record_point_lineage("pnt_from_a_for_b", "mch_a")
            .unwrap();

        // Machine B forks from pnt_from_a_for_b and is promoted to ACTIVE (Epoch 2).
        store.attest(&b, "{}", OnForkPolicy::Standby).unwrap();
        store.promote("mch_b").unwrap();

        // Later, while Machine B is ACTIVE, a descendant of pnt_a_early registers.
        // register_or_get MUST NOT overwrite or misattribute pnt_a_early to Machine B!
        store
            .attest(&late_from_a, "{}", OnForkPolicy::Standby)
            .unwrap();

        // Revoking pnt_from_a_for_b (Machine B's branch) MUST NOT revoke mch_late_from_a!
        let rev_b = store.revoke_point("pnt_from_a_for_b").unwrap();
        assert_eq!(rev_b.revoked_machines, vec!["mch_b"]);
        assert_ne!(
            store.authorize_request("mch_late_from_a", false),
            AuthDecision::Revoked,
            "mch_late_from_a was misattributed to Machine B!"
        );

        // Revoking pnt_a_early directly revokes mch_late_from_a.
        let rev_a = store.revoke_point("pnt_a_early").unwrap();
        assert_eq!(rev_a.revoked_machines, vec!["mch_late_from_a"]);
        assert_eq!(
            store.authorize_request("mch_late_from_a", false),
            AuthDecision::Revoked
        );
    }
}
