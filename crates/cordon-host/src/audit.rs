use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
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
    pub buffer_rejected_events: u64,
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
    buffer_rejected_events: AtomicU64,
    buffered_bytes: AtomicU64,
    queued_events: AtomicU64,
}

/// Bounded, non-blocking async JSONL audit logger with explicit overflow rejection
/// and strict sequence-ordered `flush(target_seq)` guarantees.
///
/// # Overflow & Memory-Bound Policy
/// - **Queue limit (`queue_capacity`)** and **retained write-buffer limit (`max_retained_buffer_bytes`)**
///   are enforced independently, and each serialized event is capped at `MAX_EVENT_BYTES` (64 KiB).
/// - `record()` uses non-blocking `try_send()` under a tiny sequence lock so every accepted event
///   enters `event_tx` in strict monotonic sequence order `1, 2, 3, ...`.
/// - `flush()` captures `target_seq` and sends `CtrlMsg::Flush { target_seq }` on a **separate control
///   channel**; the writer drains every event with `seq <= target_seq` and completes `write_all` +
///   `flush` + `sync_data` before acknowledging `flush()`.
/// - `recent()` is an in-memory diagnostic ring buffer only — it is NOT durable audit storage.
#[derive(Clone)]
pub struct AuditLogger {
    event_tx: mpsc::Sender<(u64, String)>,
    ctrl_tx: mpsc::Sender<CtrlMsg>,
    enqueue_seq: Arc<Mutex<u64>>,
    recent: Arc<Mutex<VecDeque<AuditEvent>>>,
    stats: Arc<AuditStats>,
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
        let (event_tx, mut event_rx) = mpsc::channel::<(u64, String)>(cap);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlMsg>(CONTROL_CHANNEL_CAPACITY);
        let enqueue_seq = Arc::new(Mutex::new(0u64));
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
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok();
            let mut buf = String::with_capacity(8192.min(max_retained_buffer_bytes));
            let mut pending_events: u64 = 0;
            let mut last_drained_seq: u64 = 0;
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some(CtrlMsg::Flush { target_seq, done }) => {
                                drain_until_seq(
                                    &mut event_rx,
                                    target_seq,
                                    &mut last_drained_seq,
                                    max_retained_buffer_bytes,
                                    &mut buf,
                                    &mut pending_events,
                                    &stats_bg,
                                )
                                .await;
                                let res = flush_buf(
                                    &path,
                                    &mut file,
                                    &mut buf,
                                    &mut pending_events,
                                    true,
                                    &stats_bg,
                                )
                                .map_err(|e| AuditError::Io(e.to_string()));
                                let _ = done.send(res);
                            }
                            Some(CtrlMsg::Shutdown { target_seq, done }) => {
                                drain_until_seq(
                                    &mut event_rx,
                                    target_seq,
                                    &mut last_drained_seq,
                                    max_retained_buffer_bytes,
                                    &mut buf,
                                    &mut pending_events,
                                    &stats_bg,
                                )
                                .await;
                                drain_remaining_nonblocking(
                                    &mut event_rx,
                                    &mut last_drained_seq,
                                    max_retained_buffer_bytes,
                                    &mut buf,
                                    &mut pending_events,
                                    &stats_bg,
                                );
                                let res = flush_buf(
                                    &path,
                                    &mut file,
                                    &mut buf,
                                    &mut pending_events,
                                    true,
                                    &stats_bg,
                                )
                                .map_err(|e| AuditError::Io(e.to_string()));
                                let _ = done.send(res);
                                break;
                            }
                            None => {
                                drain_remaining_nonblocking(
                                    &mut event_rx,
                                    &mut last_drained_seq,
                                    max_retained_buffer_bytes,
                                    &mut buf,
                                    &mut pending_events,
                                    &stats_bg,
                                );
                                let _ = flush_buf(
                                    &path,
                                    &mut file,
                                    &mut buf,
                                    &mut pending_events,
                                    true,
                                    &stats_bg,
                                );
                                break;
                            }
                        }
                    }
                    ev = event_rx.recv() => {
                        match ev {
                            Some((seq, line)) => {
                                last_drained_seq = last_drained_seq.max(seq);
                                stats_bg.queued_events.fetch_sub(1, Ordering::Relaxed);
                                push_into_buffer(
                                    &line,
                                    max_retained_buffer_bytes,
                                    &mut buf,
                                    &mut pending_events,
                                    &stats_bg,
                                );
                            }
                            None => {
                                let _ = flush_buf(
                                    &path,
                                    &mut file,
                                    &mut buf,
                                    &mut pending_events,
                                    true,
                                    &stats_bg,
                                );
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !buf.is_empty() {
                            if let Err(e) = flush_buf(
                                &path,
                                &mut file,
                                &mut buf,
                                &mut pending_events,
                                false,
                                &stats_bg,
                            ) {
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
            enqueue_seq,
            recent,
            stats,
        }
    }

    /// Non-blocking enqueue onto the bounded audit queue.
    /// Returns `Err(AuditError::QueueFull)` if the queue is saturated or `Err(AuditError::EventTooLarge)`
    /// if the serialized event exceeds `MAX_EVENT_BYTES`. Never silently drops events.
    pub fn record(&self, event: AuditEvent) -> Result<(), AuditError> {
        let line =
            serde_json::to_string(&event).map_err(|e| AuditError::Serialize(e.to_string()))?;
        if line.len() + 1 > MAX_EVENT_BYTES {
            self.stats
                .queue_rejected_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::EventTooLarge {
                size: line.len() + 1,
                max: MAX_EVENT_BYTES,
            });
        }

        let mut seq_guard = self.enqueue_seq.lock().unwrap();
        let next_seq = *seq_guard + 1;
        match self.event_tx.try_send((next_seq, line)) {
            Ok(()) => {
                *seq_guard = next_seq;
                drop(seq_guard);
                self.stats.queued_events.fetch_add(1, Ordering::Relaxed);
                let mut q = self.recent.lock().unwrap();
                if q.len() >= 500 {
                    q.pop_front();
                }
                q.push_back(event);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                drop(seq_guard);
                self.stats
                    .queue_rejected_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(AuditError::QueueFull)
            }
            Err(TrySendError::Closed(_)) => {
                drop(seq_guard);
                self.stats
                    .queue_rejected_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(AuditError::ChannelClosed)
            }
        }
    }

    /// Flush all events accepted prior to this call (`seq <= target_seq`) to disk
    /// (`write_all` + `flush` + `sync_data`). Uses a dedicated control channel so it cannot
    /// starve when the event queue is full, and strictly orders persistence against `target_seq`.
    pub async fn flush(&self) -> Result<(), AuditError> {
        let target_seq = *self.enqueue_seq.lock().unwrap();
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

    /// Gracefully shut down the logger, draining accepted events and surfacing any persistence failure.
    pub async fn shutdown(&self) -> Result<(), AuditError> {
        let target_seq = *self.enqueue_seq.lock().unwrap();
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::Shutdown {
                target_seq,
                done: tx,
            })
            .await
            .map_err(|_| AuditError::ChannelClosed)?;
        rx.await.map_err(|_| AuditError::ChannelClosed)?
    }

    pub fn stats_snapshot(&self) -> AuditStatsSnapshot {
        AuditStatsSnapshot {
            persisted_events: self.persisted_events(),
            failed_flushes: self.failed_flushes(),
            queue_rejected_events: self.queue_rejected_events(),
            buffer_rejected_events: self.buffer_rejected_events(),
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

    pub fn buffer_rejected_events(&self) -> u64 {
        self.stats.buffer_rejected_events.load(Ordering::Relaxed)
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

async fn drain_until_seq(
    event_rx: &mut mpsc::Receiver<(u64, String)>,
    target_seq: u64,
    last_drained_seq: &mut u64,
    max_retained_buffer_bytes: usize,
    buf: &mut String,
    pending_events: &mut u64,
    stats: &AuditStats,
) {
    while *last_drained_seq < target_seq {
        match event_rx.try_recv() {
            Ok((seq, line)) => {
                *last_drained_seq = (*last_drained_seq).max(seq);
                stats.queued_events.fetch_sub(1, Ordering::Relaxed);
                push_into_buffer(&line, max_retained_buffer_bytes, buf, pending_events, stats);
            }
            Err(mpsc::error::TryRecvError::Empty) => match event_rx.recv().await {
                Some((seq, line)) => {
                    *last_drained_seq = (*last_drained_seq).max(seq);
                    stats.queued_events.fetch_sub(1, Ordering::Relaxed);
                    push_into_buffer(&line, max_retained_buffer_bytes, buf, pending_events, stats);
                }
                None => break,
            },
            Err(mpsc::error::TryRecvError::Disconnected) => break,
        }
    }
}

fn drain_remaining_nonblocking(
    event_rx: &mut mpsc::Receiver<(u64, String)>,
    last_drained_seq: &mut u64,
    max_retained_buffer_bytes: usize,
    buf: &mut String,
    pending_events: &mut u64,
    stats: &AuditStats,
) {
    while let Ok((seq, line)) = event_rx.try_recv() {
        *last_drained_seq = (*last_drained_seq).max(seq);
        stats.queued_events.fetch_sub(1, Ordering::Relaxed);
        push_into_buffer(&line, max_retained_buffer_bytes, buf, pending_events, stats);
    }
}

fn push_into_buffer(
    line: &str,
    max_retained_buffer_bytes: usize,
    buf: &mut String,
    pending_events: &mut u64,
    stats: &AuditStats,
) {
    if buf.len() + line.len() < max_retained_buffer_bytes {
        buf.push_str(line);
        buf.push('\n');
        *pending_events += 1;
        stats
            .buffered_bytes
            .store(buf.len() as u64, Ordering::Relaxed);
    } else {
        let rejected = stats.buffer_rejected_events.fetch_add(1, Ordering::Relaxed) + 1;
        warn!(
            rejected,
            max_bytes = max_retained_buffer_bytes,
            "audit retained buffer full; rejecting incoming event"
        );
    }
}

fn flush_buf(
    path: &Path,
    file: &mut Option<std::fs::File>,
    buf: &mut String,
    pending_events: &mut u64,
    sync: bool,
    stats: &AuditStats,
) -> std::io::Result<()> {
    if file.is_none() {
        match OpenOptions::new().create(true).append(true).open(path) {
            Ok(f) => *file = Some(f),
            Err(e) => {
                stats.failed_flushes.fetch_add(1, Ordering::Relaxed);
                stats
                    .buffered_bytes
                    .store(buf.len() as u64, Ordering::Relaxed);
                return Err(e);
            }
        }
    }

    let f = file.as_mut().unwrap();
    let res = (|| -> std::io::Result<()> {
        if !buf.is_empty() {
            f.write_all(buf.as_bytes())?;
        }
        f.flush()?;
        if sync {
            f.sync_data()?;
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            buf.clear();
            stats
                .persisted_events
                .fetch_add(*pending_events, Ordering::Relaxed);
            *pending_events = 0;
            stats.buffered_bytes.store(0, Ordering::Relaxed);
            Ok(())
        }
        Err(e) => {
            // Do NOT clear `buf` on error — retain unflushed events and force reopen on next retry.
            *file = None;
            stats.failed_flushes.fetch_add(1, Ordering::Relaxed);
            stats
                .buffered_bytes
                .store(buf.len() as u64, Ordering::Relaxed);
            Err(e)
        }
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

        // Gate the background writer so the bounded queue (cap=3) deterministically saturates.
        let gate = Arc::new(tokio::sync::Notify::new());
        let logger =
            AuditLogger::start_internal(path.clone(), 3, 64 * 1024, Some(Arc::clone(&gate)));

        assert!(logger.record(sample_event("e1")).is_ok());
        assert!(logger.record(sample_event("e2")).is_ok());
        assert!(logger.record(sample_event("e3")).is_ok());
        assert_eq!(logger.queued_events(), 3);

        // 4th event MUST be rejected explicitly with QueueFull and counted exactly once!
        assert_eq!(
            logger.record(sample_event("e4")),
            Err(AuditError::QueueFull)
        );
        assert_eq!(logger.queue_rejected_events(), 1);
        assert_eq!(logger.persisted_events(), 0);

        // Trigger flush while queue is 100% full, then release writer gate -> flush MUST succeed!
        let flush_fut = logger.flush();
        gate.notify_one();
        flush_fut
            .await
            .expect("flush must not starve under full queue");

        assert_eq!(logger.persisted_events(), 3);
        assert_eq!(logger.queue_rejected_events(), 1);
        assert_eq!(logger.buffer_rejected_events(), 0);

        // Verify strict ordering of persisted events on disk.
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

        // Tight queue capacity (8) hammered by 4 concurrent producers while flush() fires repeatedly.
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
                        // Snapshot every ID accepted before flush(), then verify ALL of them are on disk!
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
    async fn audit_retained_buffer_overflow_tracks_buffer_rejection_separately() {
        let dir = std::env::temp_dir().join(format!("cordon-audit-buf-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let logger = AuditLogger::start_with_limits(dir.clone(), 16, 300);
        assert!(logger.record(sample_event("b1")).is_ok());
        assert!(logger.record(sample_event("b2")).is_ok());
        let _ = logger.flush().await;

        assert_eq!(logger.persisted_events(), 0);
        assert_eq!(logger.queue_rejected_events(), 0);
        assert_eq!(logger.buffer_rejected_events(), 1);
        assert!(logger.buffered_bytes() > 0 && logger.buffered_bytes() < 300);

        let _ = std::fs::remove_dir_all(&dir);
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
}
