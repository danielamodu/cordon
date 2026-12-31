use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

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

enum AuditMsg {
    Event(AuditEvent),
    Flush(oneshot::Sender<Result<(), String>>),
}

#[derive(Default)]
struct AuditStats {
    persisted_events: AtomicU64,
    failed_flushes: AtomicU64,
    dropped_events: AtomicU64,
    buffered_bytes: AtomicU64,
}

/// Buffered async JSONL audit logger (0 sync fsyncs on hot path; flushes every 10 ms and on control transitions).
/// Propagates write/flush/sync failures and retains unflushed events in memory rather than silently dropping them.
#[derive(Clone)]
pub struct AuditLogger {
    tx: mpsc::UnboundedSender<AuditMsg>,
    recent: Arc<Mutex<VecDeque<AuditEvent>>>,
    stats: Arc<AuditStats>,
}

const MAX_RETAINED_BUFFER_BYTES: usize = 4 * 1024 * 1024;

impl AuditLogger {
    pub fn start(path: PathBuf) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<AuditMsg>();
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(512)));
        let stats = Arc::new(AuditStats::default());
        let stats_bg = Arc::clone(&stats);

        tokio::spawn(async move {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut file = OpenOptions::new().create(true).append(true).open(&path).ok();
            let mut buf = String::with_capacity(8192);
            let mut pending_events: u64 = 0;
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        match msg {
                            Some(AuditMsg::Event(ev)) => {
                                if let Ok(line) = serde_json::to_string(&ev) {
                                    if buf.len() + line.len() < MAX_RETAINED_BUFFER_BYTES {
                                        buf.push_str(&line);
                                        buf.push('\n');
                                        pending_events += 1;
                                        stats_bg.buffered_bytes.store(buf.len() as u64, Ordering::Relaxed);
                                    } else {
                                        let dropped = stats_bg.dropped_events.fetch_add(1, Ordering::Relaxed) + 1;
                                        warn!(dropped, max_bytes = MAX_RETAINED_BUFFER_BYTES, "audit buffer full; dropping oldest overflow event");
                                    }
                                }
                            }
                            Some(AuditMsg::Flush(done)) => {
                                let res = flush_buf(&path, &mut file, &mut buf, &mut pending_events, true, &stats_bg);
                                let _ = done.send(res.map_err(|e| e.to_string()));
                            }
                            None => {
                                let _ = flush_buf(&path, &mut file, &mut buf, &mut pending_events, true, &stats_bg);
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !buf.is_empty() {
                            if let Err(e) = flush_buf(&path, &mut file, &mut buf, &mut pending_events, false, &stats_bg) {
                                warn!(error = %e, "periodic audit log flush failed; retaining buffered events");
                            }
                        }
                    }
                }
            }
        });

        Self { tx, recent, stats }
    }

    pub fn record(&self, event: AuditEvent) {
        {
            let mut q = self.recent.lock().unwrap();
            if q.len() >= 500 {
                q.pop_front();
            }
            q.push_back(event.clone());
        }
        let _ = self.tx.send(AuditMsg::Event(event));
    }

    pub async fn flush(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(AuditMsg::Flush(tx))
            .map_err(|_| "audit logger task closed".to_owned())?;
        rx.await.map_err(|_| "audit flush channel dropped".to_owned())?
    }

    pub fn persisted_events(&self) -> u64 {
        self.stats.persisted_events.load(Ordering::Relaxed)
    }

    pub fn failed_flushes(&self) -> u64 {
        self.stats.failed_flushes.load(Ordering::Relaxed)
    }

    pub fn dropped_events(&self) -> u64 {
        self.stats.dropped_events.load(Ordering::Relaxed)
    }

    pub fn buffered_bytes(&self) -> u64 {
        self.stats.buffered_bytes.load(Ordering::Relaxed)
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let q = self.recent.lock().unwrap();
        q.iter().rev().take(limit).cloned().collect()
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
                stats.buffered_bytes.store(buf.len() as u64, Ordering::Relaxed);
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
            stats.buffered_bytes.store(buf.len() as u64, Ordering::Relaxed);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> AuditEvent {
        AuditEvent {
            ts_ms: AuditEvent::now_ms(),
            req_id: "req-1".to_owned(),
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
    async fn audit_write_failure_retains_buffer_and_reports_error() {
        // Point AuditLogger at an existing directory (cannot be opened as a file on any OS).
        let dir = std::env::temp_dir().join(format!("cordon-audit-fail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let logger = AuditLogger::start(dir.clone());
        logger.record(sample_event());
        let res = logger.flush().await;
        assert!(res.is_err(), "flush to unwritable path must propagate error");
        assert_eq!(logger.persisted_events(), 0);
        assert!(logger.failed_flushes() >= 1);
        assert!(
            logger.buffered_bytes() > 0,
            "unflushed events must be retained in buffer after failed write"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
