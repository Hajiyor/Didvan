use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use didvan_shared::{StreamLogEntry, SupervisorState};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, broadcast};
use tracing::{info, warn};

use crate::cli::ZurvanCli;

#[derive(Debug)]
struct InnerState {
    state: SupervisorState,
    child: Option<Child>,
    pid: Option<u32>,
    restart_count: u64,
    last_error: Option<String>,
    last_stderr: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SupervisorSnapshot {
    pub state: SupervisorState,
    pub pid: Option<u32>,
    pub restart_count: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ZurvanSupervisor {
    binary_path: String,
    config_path: String,
    inner: Arc<Mutex<InnerState>>,
    log_tx: broadcast::Sender<StreamLogEntry>,
}

fn looks_like_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("failed")
        || lower.contains("address already in use")
        || lower.contains("permission denied")
        || lower.contains("cannot bind")
        || lower.contains("panic")
}

fn format_exit_detail(status: std::process::ExitStatus, last_stderr: Option<&str>) -> String {
    last_stderr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("zurvan exited with {status}"),
            |msg| format!("zurvan exited with {status}: {msg}"),
        )
}

impl ZurvanSupervisor {
    pub fn new(
        binary_path: impl Into<String>,
        config_path: impl Into<String>,
        log_tx: broadcast::Sender<StreamLogEntry>,
    ) -> Self {
        let binary_path = binary_path.into();
        let initial_state = if ZurvanCli::new(&binary_path).is_available() {
            SupervisorState::Stopped
        } else {
            SupervisorState::NotInstalled
        };

        Self {
            binary_path,
            config_path: config_path.into(),
            inner: Arc::new(Mutex::new(InnerState {
                state: initial_state,
                child: None,
                pid: None,
                restart_count: 0,
                last_error: None,
                last_stderr: None,
            })),
            log_tx,
        }
    }

    pub fn binary_path(&self) -> &str {
        &self.binary_path
    }

    pub fn config_path(&self) -> &str {
        &self.config_path
    }

    pub async fn set_last_error(&self, err: Option<String>) {
        let mut guard = self.inner.lock().await;
        guard.last_error = err;
    }

    pub async fn snapshot(&self) -> SupervisorSnapshot {
        let mut guard = self.inner.lock().await;
        if let Some(child) = guard.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            guard.pid = None;
            guard.child = None;
            if status.success() {
                guard.state = SupervisorState::Stopped;
            } else {
                guard.state = SupervisorState::Crashed;
                let detail = format_exit_detail(status, guard.last_stderr.as_deref());
                warn!(status = %status, detail = %detail, "zurvan core exited unexpectedly");
                guard.last_error = Some(detail);
            }
        }

        SupervisorSnapshot {
            state: guard.state,
            pid: guard.pid,
            restart_count: guard.restart_count,
            last_error: guard.last_error.clone(),
        }
    }

    pub async fn start(&self) -> Result<SupervisorSnapshot, String> {
        let spawned_pid = {
            let mut guard = self.inner.lock().await;
            if let Some(child) = guard.child.as_mut()
                && matches!(child.try_wait(), Ok(None))
            {
                return Ok(SupervisorSnapshot {
                    state: guard.state,
                    pid: guard.pid,
                    restart_count: guard.restart_count,
                    last_error: guard.last_error.clone(),
                });
            }

            if !ZurvanCli::new(&self.binary_path).is_available() {
                guard.state = SupervisorState::NotInstalled;
                guard.last_error = Some(format!("binary '{}' not found", self.binary_path));
                return Err(format!("zurvan binary '{}' not found", self.binary_path));
            }

            guard.state = SupervisorState::Starting;
            guard.last_stderr = None;

            let mut cmd = Command::new(&self.binary_path);
            cmd.args(["run", "-c", &self.config_path])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            match cmd.spawn() {
                Ok(mut child) => {
                    let pid = child.id();
                    if let Some(stdout) = child.stdout.take() {
                        let tx = self.log_tx.clone();
                        let inner_ref = Arc::clone(&self.inner);
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stdout).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if looks_like_error_line(&line) {
                                    let mut st = inner_ref.lock().await;
                                    if st.last_stderr.is_none() {
                                        st.last_stderr = Some(line.clone());
                                    }
                                }
                                let _ = tx.send(StreamLogEntry {
                                    timestamp: Utc::now(),
                                    level: "info".to_owned(),
                                    source: "zurvan".to_owned(),
                                    message: line,
                                });
                            }
                        });
                    }
                    if let Some(stderr) = child.stderr.take() {
                        let tx = self.log_tx.clone();
                        let inner_ref = Arc::clone(&self.inner);
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stderr).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if !line.trim().is_empty() {
                                    let mut st = inner_ref.lock().await;
                                    st.last_stderr = Some(line.clone());
                                }
                                let _ = tx.send(StreamLogEntry {
                                    timestamp: Utc::now(),
                                    level: "warn".to_owned(),
                                    source: "zurvan".to_owned(),
                                    message: line,
                                });
                            }
                        });
                    }

                    guard.pid = pid;
                    guard.child = Some(child);
                    info!(pid = ?pid, config = %self.config_path, "started zurvan core process");
                    pid
                }
                Err(err) => {
                    let msg = format!("failed to spawn zurvan: {err}");
                    warn!("{msg}");
                    guard.state = SupervisorState::Crashed;
                    guard.last_error = Some(msg.clone());
                    return Err(msg);
                }
            }
        };

        // Brief startup verification so immediate bind/config failures are caught
        // synchronously instead of falsely reporting Running and clearing last_error.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let exited_status = {
                let mut guard = self.inner.lock().await;
                if guard.pid != spawned_pid {
                    return Ok(SupervisorSnapshot {
                        state: guard.state,
                        pid: guard.pid,
                        restart_count: guard.restart_count,
                        last_error: guard.last_error.clone(),
                    });
                }
                match guard.child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    Some(status) => {
                        guard.pid = None;
                        guard.child = None;
                        Some(status)
                    }
                    None => None,
                }
            };

            if let Some(status) = exited_status {
                // Allow stderr/stdout reader tasks to finish draining the error line.
                tokio::time::sleep(Duration::from_millis(80)).await;
                let mut guard = self.inner.lock().await;
                if status.success() {
                    guard.state = SupervisorState::Stopped;
                    return Err("zurvan exited immediately with status 0".to_owned());
                }
                let detail = format_exit_detail(status, guard.last_stderr.as_deref());
                warn!(status = %status, detail = %detail, "zurvan core failed during startup");
                guard.state = SupervisorState::Crashed;
                guard.last_error = Some(detail.clone());
                return Err(detail);
            }
        }

        let mut guard = self.inner.lock().await;
        if guard.pid == spawned_pid && guard.child.is_some() {
            guard.state = SupervisorState::Running;
            guard.last_error = None;
        }
        Ok(SupervisorSnapshot {
            state: guard.state,
            pid: guard.pid,
            restart_count: guard.restart_count,
            last_error: guard.last_error.clone(),
        })
    }

    pub async fn stop(&self) -> Result<SupervisorSnapshot, String> {
        let mut guard = self.inner.lock().await;
        if let Some(mut child) = guard.child.take() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        guard.pid = None;
        guard.state = if ZurvanCli::new(&self.binary_path).is_available() {
            SupervisorState::Stopped
        } else {
            SupervisorState::NotInstalled
        };
        Ok(SupervisorSnapshot {
            state: guard.state,
            pid: None,
            restart_count: guard.restart_count,
            last_error: guard.last_error.clone(),
        })
    }

    pub async fn restart(&self) -> Result<SupervisorSnapshot, String> {
        let _ = self.stop().await?;
        {
            let mut guard = self.inner.lock().await;
            guard.restart_count = guard.restart_count.saturating_add(1);
        }
        self.start().await
    }
}
