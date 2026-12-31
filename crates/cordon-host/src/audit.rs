use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::warn;

/// Default bounded capacity of the async event queue (events waiting to be drained into the write buffer).
pub const DEFAULT_QUEUE_CAPACITY: usize = 1024;
/// Maximum serialized byte size of a single audit event (prevents single oversized events from exhausting memory).
pub const MAX_EVENT_BYTES: usize = 64 * 1024;
/// Default maximum retained write buffer size in bytes (separate from queue capacity).
pub const DEFAULT_MAX_RETAINED_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Bounded capacity of the dedicated control channel (`Flush` / `Shutdown`), isolated from event saturation.
const CONTROL_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuditError {
    #[error("audit event queue is full (capacity reached); event rejected")]
    QueueFull,
    #[error("serialized audit event ({size} bytes) exceeds maximum ({max} bytes)")]
    EventTooLarge { size: usize, max: usize },
    #[error("audit logger channel is closed")]
    ChannelClosed,
    #[error("audit serialization failed: {0}")]
    Serialize(String),
    #[error("audit persistence error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_ms: i64,
    pub req_id: String,
    pub machine_id: String,
    pub from_point: Option<String>,
    pub workload_id: String,
    pub epoch: u64,
    pub route: String,
    pub decision: String,
    pub status: u16,
    pub latency_us: u64,
}

impl AuditEvent {
    pub fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStatsSnapshot {
    pub persisted_events: u64,
    pub failed_flushes: u64,
    pub queue_rejected_events: u64,
    pub buffered_bytes: u64,
    pub queued_events: u64,
}

enum CtrlMsg {
    Flush {
        target_seq: u64,
        done: oneshot::Sender<Result<(), AuditError>>,
    },
    Shutdown {
        target_seq: u64,
        done: oneshot::Sender<Result<(), AuditError>>,
    },
}

#[derive(Default)]
struct AuditStats {
    persisted_events: AtomicU64,
    failed_flushes: AtomicU64,
    queue_rejected_events: AtomicU64,
    buffered_bytes: AtomicU64,
    queued_events: AtomicU64,
}

/// Bounded, non-blocking async JSONL audit logger with zero-loss accepted-event semantics
/// and strict sequence-ordered `flush(target_seq)` guarantees.
///
/// # Core Invariants
/// 1. **Zero loss after `record() == Ok(())`:** `record()` caps every accepted event at
///    `min(MAX_EVENT_BYTES, max_retained_buffer_bytes)` so every accepted event fits in an empty
///    retained buffer. When `buf` is full, the writer flushes `buf` before consuming the next event.
///    If disk flush fails, the single dequeued event is held in an O(1) `stashed` slot and reads
///    from `event_rx` pause, applying backpressure to the bounded queue (`Err(AuditError::QueueFull)`)
///    without ever discarding an accepted event or growing memory unboundedly.
/// 2. **Strict flush watermark:** `flush()` captures `target_seq` and returns `Ok(())` ONLY after
///    every accepted event with `seq <= target_seq` has been written, flushed, and `sync_data()`'d.
/// 3. **Starvation-free control plane:** `Flush` and `Shutdown` use a dedicated `ctrl_tx` channel.
/// 4. **`recent()`** is a diagnostic in-memory ring buffer only — NOT durable audit storage.
#[derive(Default)]
struct EnqueueState {
    seq: u64,
    closed: bool,
    shutdown_started: bool,
}

#[derive(Clone)]
pub struct AuditLogger {
    event_tx: mpsc::Sender<(u64, String)>,
    ctrl_tx: mpsc::Sender<CtrlMsg>,
    enqueue_state: Arc<Mutex<EnqueueState>>,
    shutdown_done_tx: Arc<watch::Sender<Option<Result<(), AuditError>>>>,
    max_event_bytes: usize,
    recent: Arc<Mutex<VecDeque<AuditEvent>>>,
    stats: Arc<AuditStats>,
}

struct WriterState {
    path: PathBuf,
    file: Option<std::fs::File>,
    max_retained_buffer_bytes: usize,
    buf: String,
    pending_events: u64,
    last_buffered_seq: u64,
    /// O(1) single-event stash used ONLY when `buf` is full and disk flush fails, so the
    /// dequeued event is never discarded and `event_rx` backpressures until disk recovers.
    stashed: Option<(u64, String)>,
    stats: Arc<AuditStats>,
}

impl WriterState {
    fn update_buffered_bytes(&self) {
        let stashed_len = self.stashed.as_ref().map(|(_, s)| s.len() + 1).unwrap_or(0);
        self.stats
            .buffered_bytes
            .store((self.buf.len() + stashed_len) as u64, Ordering::Relaxed);
    }

    /// Flush `self.buf` to disk (`write_all` + `flush` + optional `sync_data`).
    /// Never clears `self.buf` on error.
    fn flush_buffer(&mut self, sync: bool) -> std::io::Result<()> {
        if self.file.is_none() {
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                Ok(f) => self.file = Some(f),
                Err(e) => {
                    self.stats.failed_flushes.fetch_add(1, Ordering::Relaxed);
                    self.update_buffered_bytes();
                    return Err(e);
                }
            }
        }

        let f = self.file.as_mut().unwrap();
        let res = (|| -> std::io::Result<()> {
            if !self.buf.is_empty() {
                f.write_all(self.buf.as_bytes())?;
            }
            f.flush()?;
            if sync {
                f.sync_data()?;
            }
            Ok(())
        })();

        match res {
            Ok(()) => {
                self.buf.clear();
                self.stats
                    .persisted_events
                    .fetch_add(self.pending_events, Ordering::Relaxed);
                self.pending_events = 0;
                self.update_buffered_bytes();
                Ok(())
            }
            Err(e) => {
                self.file = None;
                self.stats.failed_flushes.fetch_add(1, Ordering::Relaxed);
                self.update_buffered_bytes();
                Err(e)
            }
        }
    }

    /// Safely retain `(seq, line)` into `self.buf`, rolling over via `flush_buffer(false)` if full.
    /// If rollover flush fails, stashes `(seq, line)` in O(1) memory WITHOUT advancing
    /// `last_buffered_seq` and returns `Err(e)`.
    fn retain_event(&mut self, seq: u64, line: String) -> std::io::Result<()> {
        let needed = line.len() + 1;
        if self.buf.len() + needed > self.max_retained_buffer_bytes {
            if let Err(e) = self.flush_buffer(false) {
                self.stashed = Some((seq, line));
                self.update_buffered_bytes();
                return Err(e);
            }
        }
        self.buf.push_str(&line);
        self.buf.push('\n');
        self.pending_events += 1;
        self.last_buffered_seq = self.last_buffered_seq.max(seq);
        self.update_buffered_bytes();
        Ok(())
    }

    /// Retry retaining any previously stashed event by flushing `self.buf` first.
    fn try_clear_stashed(&mut self) -> std::io::Result<()> {
        if let Some((seq, line)) = self.stashed.take() {
            self.retain_event(seq, line)?;
        }
        Ok(())
    }

    /// Drain events from `event_rx` until `last_buffered_seq >= target_seq` and persist with `sync_data`.
    async fn flush_until_seq(
        &mut self,
        event_rx: &mut mpsc::Receiver<(u64, String)>,
        target_seq: u64,
    ) -> Result<(), AuditError> {
        self.try_clear_stashed()
            .map_err(|e| AuditError::Io(e.to_string()))?;

        while self.last_buffered_seq < target_seq {
            match event_rx.try_recv() {
                Ok((seq, line)) => {
                    self.stats.queued_events.fetch_sub(1, Ordering::Relaxed);
                    self.retain_event(seq, line)
                        .map_err(|e| AuditError::Io(e.to_string()))?;
                }
                Err(mpsc::error::TryRecvError::Empty) => match event_rx.recv().await {
                    Some((seq, line)) => {
                        self.stats.queued_events.fetch_sub(1, Ordering::Relaxed);
                        self.retain_event(seq, line)
                            .map_err(|e| AuditError::Io(e.to_string()))?;
                    }
                    None => break,
                },
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }

        self.flush_buffer(true)
            .map_err(|e| AuditError::Io(e.to_string()))
    }

    fn drain_remaining_nonblocking(
        &mut self,
        event_rx: &mut mpsc::Receiver<(u64, String)>,
    ) -> Result<(), AuditError> {
        self.try_clear_stashed()
            .map_err(|e| AuditError::Io(e.to_string()))?;
        while let Ok((seq, line)) = event_rx.try_recv() {
            self.stats.queued_events.fetch_sub(1, Ordering::Relaxed);
            self.retain_event(seq, line)
                .map_err(|e| AuditError::Io(e.to_string()))?;
        }
        Ok(())
    }
}

impl AuditLogger {
    pub fn start(path: PathBuf) -> Self {
        Self::start_with_limits(
            path,
            DEFAULT_QUEUE_CAPACITY,
            DEFAULT_MAX_RETAINED_BUFFER_BYTES,
        )
    }

    pub fn start_with_limits(
        path: PathBuf,
        queue_capacity: usize,
        max_retained_buffer_bytes: usize,
    ) -> Self {
        Self::start_internal(path, queue_capacity, max_retained_buffer_bytes, None)
    }

    fn start_internal(
        path: PathBuf,
        queue_capacity: usize,
        max_retained_buffer_bytes: usize,
        writer_gate: Option<Arc<tokio::sync::Notify>>,
    ) -> Self {
        let cap = queue_capacity.max(1);
        let buf_limit = max_retained_buffer_bytes.max(1);
        let max_event_bytes = MAX_EVENT_BYTES.min(buf_limit);

        let (event_tx, mut event_rx) = mpsc::channel::<(u64, String)>(cap);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlMsg>(CONTROL_CHANNEL_CAPACITY);
        let enqueue_state = Arc::new(Mutex::new(EnqueueState::default()));
        let (shutdown_done_tx, _shutdown_done_rx) = watch::channel(None);
        let shutdown_done_tx = Arc::new(shutdown_done_tx);
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(512)));
        let stats = Arc::new(AuditStats::default());
        let stats_bg = Arc::clone(&stats);

        tokio::spawn(async move {
            if let Some(gate) = writer_gate {
                gate.notified().await;
            }
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok();
            let mut writer = WriterState {
                path,
                file,
                max_retained_buffer_bytes: buf_limit,
                buf: String::with_capacity(8192.min(buf_limit)),
                pending_events: 0,
                last_buffered_seq: 0,
                stashed: None,
                stats: stats_bg,
            };

            let mut interval = tokio::time::interval(Duration::from_millis(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let can_accept_more = writer.stashed.is_none();
                tokio::select! {
                    biased;
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some(CtrlMsg::Flush { target_seq, done }) => {
                                let res = writer.flush_until_seq(&mut event_rx, target_seq).await;
                                let _ = done.send(res);
                            }
                            Some(CtrlMsg::Shutdown { target_seq, done }) => {
                                let res = match writer.flush_until_seq(&mut event_rx, target_seq).await {
                                    Ok(()) => match writer.drain_remaining_nonblocking(&mut event_rx) {
                                        Ok(()) => writer.flush_buffer(true).map_err(|e| AuditError::Io(e.to_string())),
                                        Err(e) => Err(e),
                                    },
                                    Err(e) => Err(e),
                                };
                                let _ = done.send(res);
                                break;
                            }
                            None => {
                                let _ = writer.drain_remaining_nonblocking(&mut event_rx);
                                let _ = writer.flush_buffer(true);
                                break;
                            }
                        }
                    }
                    ev = event_rx.recv(), if can_accept_more => {
                        match ev {
                            Some((seq, line)) => {
                                writer.stats.queued_events.fetch_sub(1, Ordering::Relaxed);
                                if let Err(e) = writer.retain_event(seq, line) {
                                    warn!(error = %e, seq, "audit buffer rollover flush failed; stashing event and pausing queue drain");
                                }
                            }
                            None => {
                                let _ = writer.try_clear_stashed();
                                let _ = writer.flush_buffer(true);
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if writer.stashed.is_some() {
                            if let Err(e) = writer.try_clear_stashed() {
                                warn!(error = %e, "periodic audit stashed-event retry failed");
                            }
                        }
                        if !writer.buf.is_empty() && writer.stashed.is_none() {
                            if let Err(e) = writer.flush_buffer(false) {
                                warn!(error = %e, "periodic audit log flush failed; retaining buffered events");
                            }
                        }
                    }
                }
            }
        });

        Self {
            event_tx,
            ctrl_tx,
            enqueue_state,
            shutdown_done_tx,
            max_event_bytes,
            recent,
            stats,
        }
    }

    /// Non-blocking enqueue onto the bounded audit queue.
    /// Rejects oversized events (`> min(MAX_EVENT_BYTES, max_retained_buffer_bytes)`), closed loggers
    /// (`ChannelClosed`), or full queues (`QueueFull`) explicitly with `Err(AuditError)`.
    /// Every accepted event (`Ok(())`) is guaranteed never to be silently discarded.
    pub fn record(&self, event: AuditEvent) -> Result<(), AuditError> {
        let line =
            serde_json::to_string(&event).map_err(|e| AuditError::Serialize(e.to_string()))?;
        if line.len() + 1 > self.max_event_bytes {
            self.stats
                .queue_rejected_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::EventTooLarge {
                size: line.len() + 1,
                max: self.max_event_bytes,
            });
        }

        let mut st = self.enqueue_state.lock().unwrap();
        if st.closed {
            drop(st);
            self.stats
                .queue_rejected_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::ChannelClosed);
        }

        let next_seq = st.seq + 1;
        match self.event_tx.try_send((next_seq, line)) {
            Ok(()) => {
                st.seq = next_seq;
                drop(st);
                self.stats.queued_events.fetch_add(1, Ordering::Relaxed);
                let mut q = self.recent.lock().unwrap();
                if q.len() >= 500 {
                    q.pop_front();
                }
                q.push_back(event);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                drop(st);
                self.stats
                    .queue_rejected_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(AuditError::QueueFull)
            }
            Err(TrySendError::Closed(_)) => {
                st.closed = true;
                drop(st);
                self.stats
                    .queue_rejected_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(AuditError::ChannelClosed)
            }
        }
    }

    /// Flush all events accepted prior to this call (`seq <= target_seq`) to disk
    /// (`write_all` + `flush` + `sync_data`). Returns `Err(AuditError::Io)` if any event
    /// within `target_seq` cannot be persisted.
    pub async fn flush(&self) -> Result<(), AuditError> {
        let target_seq = self.enqueue_state.lock().unwrap().seq;
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::Flush {
                target_seq,
                done: tx,
            })
            .await
            .map_err(|_| AuditError::ChannelClosed)?;
        rx.await.map_err(|_| AuditError::ChannelClosed)?
    }

    /// Atomically close event acceptance, capture the final sequence watermark, drain and persist
    /// every accepted event, and broadcast the result to any concurrent `shutdown()` callers.
    pub async fn shutdown(&self) -> Result<(), AuditError> {
        let (is_initiator, target_seq) = {
            let mut st = self.enqueue_state.lock().unwrap();
            st.closed = true;
            if st.shutdown_started {
                (false, st.seq)
            } else {
                st.shutdown_started = true;
                (true, st.seq)
            }
        };

        if !is_initiator {
            let mut rx = self.shutdown_done_tx.subscribe();
            loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Err(AuditError::ChannelClosed);
                }
            }
        }

        let (tx, rx) = oneshot::channel();
        let res = match self
            .ctrl_tx
            .send(CtrlMsg::Shutdown {
                target_seq,
                done: tx,
            })
            .await
        {
            Ok(()) => match rx.await {
                Ok(r) => r,
                Err(_) => Err(AuditError::ChannelClosed),
            },
            Err(_) => Err(AuditError::ChannelClosed),
        };
        // Use `send_replace` (not `send`) so the final shutdown result is ALWAYS stored
        // even when zero other `shutdown()` callers are currently subscribed!
        let _ = self.shutdown_done_tx.send_replace(Some(res.clone()));
        res
    }

    pub fn stats_snapshot(&self) -> AuditStatsSnapshot {
        AuditStatsSnapshot {
            persisted_events: self.persisted_events(),
            failed_flushes: self.failed_flushes(),
            queue_rejected_events: self.queue_rejected_events(),
            buffered_bytes: self.buffered_bytes(),
            queued_events: self.queued_events(),
        }
    }

    pub fn persisted_events(&self) -> u64 {
        self.stats.persisted_events.load(Ordering::Relaxed)
    }

    pub fn failed_flushes(&self) -> u64 {
        self.stats.failed_flushes.load(Ordering::Relaxed)
    }

    pub fn queue_rejected_events(&self) -> u64 {
        self.stats.queue_rejected_events.load(Ordering::Relaxed)
    }

    pub fn buffered_bytes(&self) -> u64 {
        self.stats.buffered_bytes.load(Ordering::Relaxed)
    }

    pub fn queued_events(&self) -> u64 {
        self.stats.queued_events.load(Ordering::Relaxed)
    }

    /// Diagnostic in-memory ring buffer of recent accepted events (NOT durable storage).
    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let q = self.recent.lock().unwrap();
        q.iter().rev().take(limit).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(req_id: &str) -> AuditEvent {
        AuditEvent {
            ts_ms: AuditEvent::now_ms(),
            req_id: req_id.to_owned(),
            machine_id: "mch_1".to_owned(),
            from_point: None,
            workload_id: "wl".to_owned(),
            epoch: 1,
            route: "/proxy/ledger/write".to_owned(),
            decision: "ALLOWED".to_owned(),
            status: 200,
            latency_us: 42,
        }
    }

    #[tokio::test]
    async fn audit_enforces_bounded_queue_and_allows_flush_under_saturation() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-q-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let gate = Arc::new(tokio::sync::Notify::new());
        let logger =
            AuditLogger::start_internal(path.clone(), 3, 64 * 1024, Some(Arc::clone(&gate)));

        assert!(logger.record(sample_event("e1")).is_ok());
        assert!(logger.record(sample_event("e2")).is_ok());
        assert!(logger.record(sample_event("e3")).is_ok());
        assert_eq!(logger.queued_events(), 3);

        assert_eq!(
            logger.record(sample_event("e4")),
            Err(AuditError::QueueFull)
        );
        assert_eq!(logger.queue_rejected_events(), 1);
        assert_eq!(logger.persisted_events(), 0);

        let flush_fut = logger.flush();
        gate.notify_one();
        flush_fut
            .await
            .expect("flush must not starve under full queue");

        assert_eq!(logger.persisted_events(), 3);
        assert_eq!(logger.queue_rejected_events(), 1);

        let content = std::fs::read_to_string(&path).unwrap();
        let ids: Vec<String> = content
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap().req_id)
            .collect();
        assert_eq!(ids, vec!["e1", "e2", "e3"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_flush_ordering_under_concurrent_producers_and_saturation() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-ord-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let logger = AuditLogger::start_with_limits(path.clone(), 8, 2 * 1024 * 1024);
        let accepted_ids = Arc::new(Mutex::new(Vec::<String>::new()));

        let mut handles = Vec::new();
        for p in 0..4usize {
            let l = logger.clone();
            let acc = Arc::clone(&accepted_ids);
            let path_c = path.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..50usize {
                    let id = format!("p{p}-{i}");
                    if l.record(sample_event(&id)).is_ok() {
                        acc.lock().unwrap().push(id);
                    }
                    if i % 10 == 0 {
                        let snapshot: Vec<String> = acc.lock().unwrap().clone();
                        l.flush()
                            .await
                            .expect("flush must succeed under concurrent load");
                        let on_disk = std::fs::read_to_string(&path_c).unwrap_or_default();
                        let persisted_set: std::collections::HashSet<String> = on_disk
                            .lines()
                            .filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
                            .map(|ev| ev.req_id)
                            .collect();
                        for expected in &snapshot {
                            assert!(
                                persisted_set.contains(expected),
                                "flush() acknowledged before accepted event {expected} was persisted!"
                            );
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }
        logger.flush().await.unwrap();
        let final_accepted = accepted_ids.lock().unwrap().len() as u64;
        assert_eq!(logger.persisted_events(), final_accepted);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_write_failure_retains_buffer_and_reports_error() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-fail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let logger = AuditLogger::start_with_limits(dir.clone(), 16, 64 * 1024);
        assert!(logger.record(sample_event("f1")).is_ok());
        let res = logger.flush().await;
        assert!(matches!(res, Err(AuditError::Io(_))));
        assert_eq!(logger.persisted_events(), 0);
        assert!(logger.failed_flushes() >= 1);
        assert!(
            logger.buffered_bytes() > 0,
            "unflushed events must be retained in buffer after failed write"
        );

        let shut = logger.shutdown().await;
        assert!(matches!(shut, Err(AuditError::Io(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_rollover_disk_failure_preserves_all_accepted_events_and_recovers() {
        let base = std::env::temp_dir().join(format!("cordon-audit-roll-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let target_path = base.join("audit.jsonl");

        // Block target_path by creating a directory at that exact path (simulates disk/open failure).
        std::fs::create_dir_all(&target_path).unwrap();

        // Buffer limit = 300 bytes (~1 event fits; 2nd event triggers buffer rollover while disk fails!).
        // Queue capacity = 2 so we also verify bounded backpressure during disk outage.
        let logger = AuditLogger::start_with_limits(target_path.clone(), 2, 300);

        // Event bigger than buffer limit is rejected upfront at record() time.
        let mut huge = sample_event("huge");
        huge.route = "x".repeat(400);
        assert!(matches!(
            logger.record(huge),
            Err(AuditError::EventTooLarge { .. })
        ));

        // Accept r1 (fills buf) and r2 (triggers rollover -> disk fails -> stashed in O(1) slot).
        assert!(logger.record(sample_event("r1")).is_ok());
        assert!(logger.record(sample_event("r2")).is_ok());

        // flush() MUST fail while disk is broken and MUST NOT claim success with missing events!
        assert!(matches!(logger.flush().await, Err(AuditError::Io(_))));
        assert_eq!(logger.persisted_events(), 0);

        // While writer is paused on stashed event, queue capacity (2) bounds further intake.
        assert!(logger.record(sample_event("r3")).is_ok());
        assert!(logger.record(sample_event("r4")).is_ok());
        assert_eq!(
            logger.record(sample_event("r5")),
            Err(AuditError::QueueFull)
        );
        // Memory stays strictly bounded: buf + 1 stashed event <= 2 * 300 bytes.
        assert!(logger.buffered_bytes() <= 600);

        // Now recover disk by removing the blocking directory so audit.jsonl can be created!
        std::fs::remove_dir(&target_path).unwrap();
        logger
            .flush()
            .await
            .expect("flush must succeed after disk recovery");

        // ALL 4 accepted events (r1, r2, r3, r4) MUST be persisted on disk in exact order — 0 lost!
        assert_eq!(logger.persisted_events(), 4);
        let content = std::fs::read_to_string(&target_path).unwrap();
        let ids: Vec<String> = content
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap().req_id)
            .collect();
        assert_eq!(ids, vec!["r1", "r2", "r3", "r4"]);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn audit_shutdown_drains_pending_events_to_disk() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-shut-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let logger = AuditLogger::start_with_limits(path.clone(), 16, 64 * 1024);
        assert!(logger.record(sample_event("s1")).is_ok());
        assert!(logger.record(sample_event("s2")).is_ok());

        logger
            .shutdown()
            .await
            .expect("shutdown drain must succeed");
        assert_eq!(logger.persisted_events(), 2);

        assert_eq!(
            logger.record(sample_event("s3")),
            Err(AuditError::ChannelClosed)
        );
        assert_eq!(logger.queue_rejected_events(), 1);

        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_repeated_sequential_shutdown_returns_same_ok_without_hanging() {
        let dir =
            std::env::temp_dir().join(format!("cordon-audit-rshut-ok-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let logger = AuditLogger::start_with_limits(path.clone(), 16, 64 * 1024);
        assert!(logger.record(sample_event("rs1")).is_ok());

        // First shutdown completes with no other subscribers active.
        assert_eq!(logger.shutdown().await, Ok(()));
        // Second sequential shutdown MUST return the stored Ok(()) immediately without hanging!
        let second = tokio::time::timeout(Duration::from_secs(1), logger.shutdown())
            .await
            .expect("second sequential shutdown hung!");
        assert_eq!(second, Ok(()));
        assert_eq!(logger.persisted_events(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_repeated_sequential_shutdown_returns_same_error_without_hanging() {
        let dir =
            std::env::temp_dir().join(format!("cordon-audit-rshut-err-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Point at directory so persistence fails deterministically.
        let logger = AuditLogger::start_with_limits(dir.clone(), 16, 64 * 1024);
        assert!(logger.record(sample_event("re1")).is_ok());

        let first = logger.shutdown().await;
        assert!(matches!(first, Err(AuditError::Io(_))));

        // Second sequential shutdown MUST return the exact same Io error without hanging!
        let second = tokio::time::timeout(Duration::from_secs(1), logger.shutdown())
            .await
            .expect("second sequential shutdown hung on error path!");
        assert_eq!(second, first);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_concurrent_producers_and_shutdown_persists_all_accepted_events() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-cshut-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let logger = AuditLogger::start_with_limits(path.clone(), 16, 2 * 1024 * 1024);
        let accepted = Arc::new(Mutex::new(Vec::<String>::new()));

        let mut producers = Vec::new();
        for p in 0..4usize {
            let l = logger.clone();
            let acc = Arc::clone(&accepted);
            producers.push(tokio::spawn(async move {
                let mut saw_closed = false;
                for i in 0..200usize {
                    let id = format!("cp{p}-{i}");
                    match l.record(sample_event(&id)) {
                        Ok(()) => {
                            assert!(
                                !saw_closed,
                                "event {id} was accepted AFTER ChannelClosed was observed!"
                            );
                            acc.lock().unwrap().push(id);
                        }
                        Err(AuditError::ChannelClosed) => {
                            saw_closed = true;
                        }
                        Err(AuditError::QueueFull) => {}
                        Err(other) => panic!("unexpected record error: {other}"),
                    }
                    if i % 8 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        // Fire two concurrent shutdown() calls mid-flight while producers are active!
        tokio::task::yield_now().await;
        let s1 = tokio::spawn({
            let l = logger.clone();
            async move { l.shutdown().await }
        });
        let s2 = tokio::spawn({
            let l = logger.clone();
            async move { l.shutdown().await }
        });

        assert!(s1.await.unwrap().is_ok());
        assert!(s2.await.unwrap().is_ok());
        for h in producers {
            h.await.unwrap();
        }

        // No event may be accepted after shutdown completes.
        assert_eq!(
            logger.record(sample_event("after-shutdown")),
            Err(AuditError::ChannelClosed)
        );

        // Every accepted event MUST be persisted on disk — zero loss across the shutdown boundary!
        let expected = accepted.lock().unwrap().clone();
        let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
        let persisted: std::collections::HashSet<String> = on_disk
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap().req_id)
            .collect();
        assert_eq!(persisted.len(), expected.len());
        for id in &expected {
            assert!(
                persisted.contains(id),
                "accepted event {id} missing from disk after concurrent shutdown!"
            );
        }
        assert_eq!(logger.persisted_events(), expected.len() as u64);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn audit_concurrent_shutdown_with_stalled_writer_and_full_queue() {
        let dir =
            std::env::temp_dir().join(format!("cordon-audit-ssfull-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        // Stall writer so bounded queue (cap = 4) saturates 100% before shutdown starts.
        let gate = Arc::new(tokio::sync::Notify::new());
        let logger =
            AuditLogger::start_internal(path.clone(), 4, 64 * 1024, Some(Arc::clone(&gate)));

        let accepted = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut saw_full = false;
        for i in 0..8usize {
            let id = format!("pre-{i}");
            match logger.record(sample_event(&id)) {
                Ok(()) => accepted.lock().unwrap().push(id),
                Err(AuditError::QueueFull) => saw_full = true,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(saw_full, "expected QueueFull on stalled 4-slot queue");
        assert_eq!(accepted.lock().unwrap().len(), 4);

        // Start shutdown while writer is stalled and queue is full; also race a concurrent producer!
        let shut_task = tokio::spawn({
            let l = logger.clone();
            async move { l.shutdown().await }
        });
        let racer = tokio::spawn({
            let l = logger.clone();
            let acc = Arc::clone(&accepted);
            async move {
                let mut closed_seen = false;
                for i in 0..20usize {
                    let id = format!("race-{i}");
                    match l.record(sample_event(&id)) {
                        Ok(()) => {
                            assert!(!closed_seen, "accepted event after ChannelClosed!");
                            acc.lock().unwrap().push(id);
                        }
                        Err(AuditError::ChannelClosed) => closed_seen = true,
                        Err(AuditError::QueueFull) => {}
                        Err(e) => panic!("unexpected error: {e}"),
                    }
                    tokio::task::yield_now().await;
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        gate.notify_one();

        assert!(shut_task.await.unwrap().is_ok());
        racer.await.unwrap();

        let expected = accepted.lock().unwrap().clone();
        let on_disk = std::fs::read_to_string(&path).unwrap();
        let persisted: Vec<String> = on_disk
            .lines()
            .map(|l| serde_json::from_str::<AuditEvent>(l).unwrap().req_id)
            .collect();
        assert_eq!(persisted, expected);
        assert_eq!(logger.persisted_events(), expected.len() as u64);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
