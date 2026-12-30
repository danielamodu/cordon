use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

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
    Flush(oneshot::Sender<()>),
}

/// Buffered async JSONL audit logger (0 sync fsyncs on hot path; flushes every 10 ms and on control transitions).
#[derive(Clone)]
pub struct AuditLogger {
    tx: mpsc::UnboundedSender<AuditMsg>,
    recent: Arc<Mutex<VecDeque<AuditEvent>>>,
}

impl AuditLogger {
    pub fn start(path: PathBuf) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<AuditMsg>();
        let recent = Arc::new(Mutex::new(VecDeque::with_capacity(512)));

        tokio::spawn(async move {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut file = OpenOptions::new().create(true).append(true).open(&path).ok();
            let mut buf = String::with_capacity(8192);
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        match msg {
                            Some(AuditMsg::Event(ev)) => {
                                if let Ok(line) = serde_json::to_string(&ev) {
                                    buf.push_str(&line);
                                    buf.push('\n');
                                }
                            }
                            Some(AuditMsg::Flush(done)) => {
                                flush_buf(&mut file, &mut buf, true);
                                let _ = done.send(());
                            }
                            None => {
                                flush_buf(&mut file, &mut buf, true);
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !buf.is_empty() {
                            flush_buf(&mut file, &mut buf, false);
                        }
                    }
                }
            }
        });

        Self { tx, recent }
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

    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(AuditMsg::Flush(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let q = self.recent.lock().unwrap();
        q.iter().rev().take(limit).cloned().collect()
    }
}

fn flush_buf(file: &mut Option<std::fs::File>, buf: &mut String, sync: bool) {
    if let Some(f) = file.as_mut() {
        if !buf.is_empty() {
            let _ = f.write_all(buf.as_bytes());
            buf.clear();
        }
        let _ = f.flush();
        if sync {
            let _ = f.sync_data();
        }
    } else {
        buf.clear();
    }
}
