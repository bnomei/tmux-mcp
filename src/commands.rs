//! Tracked commands run in FIFO order per tmux pane. Ordinary tool reads and
//! Native Tasks share one in-memory record. Only the shell side channel proves
//! exit; pane text supplies optional output. Dropping a waiter never cancels work.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use uuid::Uuid;

use crate::errors::{Error, Result};
use crate::security::SecurityPolicy;
use crate::tmux;
use crate::types::{CommandExecution, CommandStatus, ShellType};

mod shell;
mod target;
#[cfg(test)]
mod tests;
mod worker;

pub(crate) use target::PaneKey;
use target::SessionIdentity;

/// Capture, total admission and history budgets (`[tracking]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrackingConfig {
    /// First scrollback window to search for the command's boundaries.
    pub capture_initial_lines: u32,
    /// Largest scrollback window to inspect, capped at 16,000 lines.
    pub capture_max_lines: u32,
    /// Keep terminal records for 5–240 minutes. Smaller values prevent admission;
    /// capacity pressure can evict the oldest result after five minutes.
    pub completed_retention_minutes: u64,
    /// Maximum number of active and retained records combined, capped at 1,000.
    pub max_entries: u32,
    /// Mark a dispatched job overdue; never stop waiting or release its lane.
    pub tracking_deadline_seconds: u64,
}

impl Default for TrackingConfig {
    fn default() -> Self {
        Self {
            capture_initial_lines: 1000,
            capture_max_lines: 16_000,
            completed_retention_minutes: 240,
            max_entries: 1000,
            tracking_deadline_seconds: 600,
        }
    }
}

/// Identifies one submission within its tracker and clones. Parsing a UUID
/// neither checks retention nor grants permission to read the result.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct CommandId(Uuid);

impl std::fmt::Display for CommandId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for CommandId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|_| invalid("invalid command id"))
    }
}

/// A single line to run in the pane's existing shell, where changes such as
/// `cd` can persist. Use interactive input separately for keystrokes.
/// Supply trusted shell code: validation rejects control characters and common
/// background or comment syntax, but the wrapper executes the line verbatim.
pub struct CommandSpec {
    pane: String,
    command: String,
    socket: Option<String>,
    delay_ms: Option<u64>,
}

impl CommandSpec {
    /// Target an existing tmux pane ID such as `%4`. Validation runs at submission.
    pub fn new(pane: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            pane: pane.into(),
            command: command.into(),
            socket: None,
            delay_ms: None,
        }
    }
    /// Override the tracker's default socket for this command and its follow-ups.
    pub fn socket(mut self, socket: impl Into<String>) -> Self {
        self.socket = Some(socket.into());
        self
    }
    /// Pause after each character of the wrapped line. Zero or unset allows
    /// the tmux adapter to send text in chunks.
    pub fn delay_ms(mut self, delay_ms: u64) -> Self {
        self.delay_ms = Some(delay_ms);
        self
    }
}

/// A point-in-time observation. Only confirmed shell completion yields an exit code.
/// Final output is immutable: `None` means unavailable, not an empty capture.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CommandSnapshot {
    /// Reuse this handle for subsequent reads, waits and cancellation requests.
    pub command_id: CommandId,
    /// Pane number at submission, not a stable identity across server restarts.
    pub pane_id: String,
    /// `Running` includes launch and output collection as well as execution.
    pub status: CommandStatus,
    /// Time since admission, including the queue and capture, frozen at completion.
    pub elapsed_ms: u64,
    /// Current dispatch or collection step, when applicable.
    pub phase: Option<&'static str>,
    /// The execution deadline passed without exit proof. Do not resubmit.
    pub overdue: bool,
    /// Shell status, including nonzero exits. A queued withdrawal has no exit code.
    pub exit_code: Option<i32>,
    /// Interrupt or cancellation detail. For tracking errors, `not_sent` rules
    /// out dispatch; `outcome_unknown` means replay could duplicate work.
    pub reason: Option<String>,
    /// Best-effort pane text, not separate stdout and stderr streams.
    pub output: Option<String>,
    /// True when only a suffix was retained or no capture is available.
    pub output_truncated: bool,
}

/// The snapshot and the outcome of this caller's wait, independent of other waiters.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WaitOutcome {
    /// Last observation for this wait. It can still be nonterminal after a timeout.
    pub snapshot: CommandSnapshot,
    /// A positive budget expired while the command was still unfinished.
    pub wait_timed_out: bool,
}

/// Shared tool and task view. `native` remembers issuance through completion;
/// it does not indicate whether the current request opted in.
#[derive(Clone)]
pub(crate) struct CommandRecord {
    pub execution: CommandExecution,
    pub phase: Option<&'static str>,
    pub overdue: bool,
    pub native: bool,
    pub created_at: SystemTime,
    pub updated_at: SystemTime,
}

impl CommandRecord {
    fn snapshot(self, command_id: CommandId) -> CommandSnapshot {
        let e = self.execution;
        CommandSnapshot {
            command_id,
            pane_id: e.pane_id,
            status: e.status,
            elapsed_ms: e
                .completed_at
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(e.started_at)
                .as_millis() as u64,
            phase: self.phase,
            overdue: self.overdue,
            exit_code: e.exit_code,
            reason: e.reason,
            output: e.output,
            output_truncated: e.output_truncated,
        }
    }
}

type Reply = oneshot::Sender<Result<CommandExecution>>;

/// Worker state carries what the next transition needs. Only `Executing`
/// accepts interrupt requests. `Collecting` holds the proven exit privately
/// until output and status can be published together.
enum State {
    Queued(Option<u64>),
    Launching { attempted: bool },
    Executing(mpsc::Sender<Reply>),
    InterruptPending,
    Collecting { code: i32, interrupted: bool },
    Terminal,
}

struct Record {
    key: PaneKey,
    sessions: Vec<SessionIdentity>,
    pane_destroyed: bool,
    view: CommandRecord,
    state: State,
    changes: watch::Sender<()>,
    worker: Option<AbortHandle>,
}

impl Record {
    fn tracking_error(&mut self) -> bool {
        let uncertain = !matches!(
            self.state,
            State::Queued(_) | State::Launching { attempted: false }
        );
        self.finish(
            CommandStatus::TrackingError,
            Some(if uncertain {
                "outcome_unknown"
            } else {
                "not_sent"
            }),
        );
        uncertain
    }

    fn changed(&mut self) {
        self.view.updated_at = SystemTime::now();
        self.changes.send_replace(());
    }

    fn running(&mut self, state: State) {
        self.view.execution.status = CommandStatus::Running;
        self.view.phase = Some(match state {
            State::Launching { .. } => "launching",
            State::Executing(_) => "executing",
            State::InterruptPending => "interrupt_pending",
            State::Collecting { .. } => "collecting_output",
            _ => unreachable!(),
        });
        self.state = state;
        self.changed();
    }

    fn finish(&mut self, status: CommandStatus, reason: Option<&str>) {
        debug_assert!(!self.view.execution.status.is_terminal());
        self.state = State::Terminal;
        self.view.phase = None;
        self.view.overdue = false;
        let exec = &mut self.view.execution;
        // Withdrawn work and failed queue entries never reached a worker.
        exec.command = String::new();
        exec.completed_at = Some(Instant::now());
        exec.status = status;
        exec.reason = reason.map(str::to_owned);
        self.changed();
    }

    fn publish(&mut self, capture: Option<(String, bool)>) {
        let State::Collecting { code, interrupted } = self.state else {
            return;
        };
        let e = &mut self.view.execution;
        e.exit_code = Some(code);
        if let Some((text, truncated)) = capture {
            e.output = Some(text);
            e.output_truncated = truncated;
        }
        match code {
            0 => self.finish(CommandStatus::Completed, None),
            130 if interrupted => self.finish(
                CommandStatus::Cancelled,
                Some("command exited with 130 after interrupt"),
            ),
            _ => self.finish(CommandStatus::Failed, None),
        }
    }
}

/// Dispatch ownership is independent of result status: a running collector
/// has given up the pane, while a terminal `outcome_unknown` still blocks it.
#[derive(Default, PartialEq)]
enum Owner {
    #[default]
    Idle,
    Active(CommandId),
    Unconfirmed(CommandId),
}

/// Only waiting IDs count toward the FIFO limit. An input lease can coexist
/// with the current owner but prevents the next claim even on an idle pane.
#[derive(Default)]
struct Lane {
    owner: Owner,
    leased: bool,
    queue: VecDeque<CommandId>,
    // Like the reservation, late-proof recovery outlives terminal history.
    recovery: Option<AbortHandle>,
}

#[derive(Default)]
struct Registry {
    records: HashMap<CommandId, Record>,
    lanes: HashMap<PaneKey, Lane>,
    next_expiry: Option<Instant>,
    stopped: bool,
}

impl Registry {
    // r[impl tmux.command.retention]
    fn expire(&mut self, minutes: u64) {
        let now = Instant::now();
        if self.next_expiry.is_some_and(|deadline| now < deadline) {
            return;
        }
        let ttl = Duration::from_secs(minutes.clamp(5, 240) * 60);
        // All clones share one TTL. Anything completing after this sweep
        // expires no earlier than now + ttl, even if the registry is empty.
        let mut next = now + ttl;
        self.records.retain(|_, r| {
            let Some(completed) = r.view.execution.completed_at else {
                return true;
            };
            let expiry = completed + ttl;
            if expiry <= now {
                return false;
            }
            next = next.min(expiry);
            true
        });
        self.next_expiry = Some(next);
    }

    fn reserve(&mut self, cap: usize) -> Result<()> {
        if self.stopped {
            return Err(invalid("command tracker shut down"));
        }
        if self.records.len() >= cap {
            let oldest = self
                .records
                .iter()
                .filter_map(|(id, r)| Some((*id, r.view.execution.completed_at?)))
                .filter(|(_, t)| t.elapsed() >= Duration::from_secs(300))
                .min_by_key(|(_, t)| *t);
            let Some((id, _)) = oldest else {
                return Err(invalid("command capacity exhausted"));
            };
            self.records.remove(&id);
        }
        Ok(())
    }
}

fn invalid(message: &str) -> Error {
    Error::InvalidArgument {
        message: message.into(),
    }
}

fn missing() -> Error {
    invalid("unknown or expired command id")
}

/// Coordinate tracked commands across panes on one tmux transport.
/// Clones share queues and history; independently constructed trackers do not
/// serialize their sends to the same pane. Call [`Self::shutdown`] when finished.
///
/// Direct Rust calls are trusted. For MCP clients, pass a dedicated tracker to
/// [`crate::serve_stdio`] so the server can enforce its policy on every request.
///
/// ```no_run
/// use std::time::Duration;
/// use tmux_mcp_rs::{commands::{CommandSpec, CommandTracker}, types::ShellType};
///
/// # async fn example() -> tmux_mcp_rs::errors::Result<()> {
/// let tracker = CommandTracker::new(ShellType::Unknown);
/// let id = tracker.submit(CommandSpec::new("%4", "pwd")).await?;
/// let result = tracker.wait(id, Duration::from_secs(5)).await?;
/// if result.wait_timed_out {
///     // Keep the ID and read it again instead of submitting `pwd` twice.
///     let latest = tracker.snapshot(id).await?;
///     println!("{:?}", latest.status);
/// }
/// tracker.shutdown().await;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct CommandTracker {
    registry: Arc<Mutex<Registry>>,
    tracking: TrackingConfig,
    policy: Option<Arc<SecurityPolicy>>,
    socket: Option<String>,
    shell: ShellType,
}

impl std::fmt::Debug for CommandTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandTracker")
            .field("shell", &self.shell)
            .finish_non_exhaustive()
    }
}

impl CommandTracker {
    /// Use default tracking limits and [`ShellType::Unknown`] for automatic
    /// dialect detection, or require a specific dialect at dispatch.
    pub fn new(shell: ShellType) -> Self {
        Self::with_tracking(shell, TrackingConfig::default())
    }

    /// Start an independent registry with explicit capture and retention limits.
    /// Keep the tmux transport fixed for its lifetime. An unidentified or
    /// mismatched shell produces `not_sent` at dispatch, not a submission error.
    pub fn with_tracking(shell: ShellType, tracking: TrackingConfig) -> Self {
        Self {
            registry: Arc::default(),
            tracking,
            policy: None,
            socket: tmux::resolve_socket(None),
            shell,
        }
    }

    pub(crate) fn with_policy(mut self, policy: SecurityPolicy) -> Self {
        self.policy = Some(Arc::new(policy));
        self
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().expect("tracker lock poisoned")
    }

    fn socket(&self, socket: Option<&str>) -> Option<String> {
        socket
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.socket.clone())
    }

    /// Admit a new command to the pane's queue on the current Tokio runtime.
    /// The ID confirms admission, not delivery. Use it for follow-ups: a second
    /// submission always requests new work.
    ///
    /// Returns an error before admission if validation or target lookup fails,
    /// the pane has an unconfirmed owner, capacity is exhausted, or the tracker
    /// has shut down. Later failures appear in the command's snapshot.
    pub async fn submit(&self, spec: CommandSpec) -> Result<CommandId> {
        if self.lock().stopped {
            return Err(invalid("command tracker shut down"));
        }
        shell::validate(&spec.command)?;
        let socket = self.socket(spec.socket.as_deref());
        self.check_target("execute-command", &spec.pane, socket.as_deref())?;
        if let Some(policy) = &self.policy {
            policy.check_command(&spec.command)?;
        }
        if self.tracking.completed_retention_minutes < 5 {
            return Err(invalid("minimum terminal retention is five minutes"));
        }
        let target = self
            .lookup(&spec.pane, socket.as_deref())
            .await?
            .ok_or_else(|| invalid("pane not found"))?;
        self.check_sessions(&target.sessions)?;
        let key = target.key;
        let mut reg = self.lock();
        if reg.stopped {
            return Err(invalid("command tracker shut down"));
        }
        if let Some(lane) = reg.lanes.get(&key) {
            if matches!(lane.owner, Owner::Unconfirmed(_)) {
                return Err(invalid("unconfirmed command; use a new pane"));
            }
            if lane.queue.len() >= 32 {
                return Err(invalid("pane queue capacity exhausted"));
            }
        }
        reg.expire(self.tracking.completed_retention_minutes);
        reg.reserve(self.tracking.max_entries.min(1000) as usize)?;
        let id = CommandId(Uuid::new_v4());
        let now = SystemTime::now();
        let execution = CommandExecution {
            id: id.to_string(),
            pane_id: spec.pane,
            command: spec.command,
            status: CommandStatus::Queued,
            exit_code: None,
            output: None,
            output_truncated: true,
            reason: None,
            started_at: Instant::now(),
            completed_at: None,
        };
        reg.records.insert(
            id,
            Record {
                key: key.clone(),
                sessions: target.sessions,
                pane_destroyed: false,
                view: CommandRecord {
                    execution,
                    phase: None,
                    overdue: false,
                    native: false,
                    created_at: now,
                    updated_at: now,
                },
                state: State::Queued(spec.delay_ms),
                changes: watch::channel(()).0,
                worker: None,
            },
        );
        reg.lanes
            .entry(key.clone())
            .or_default()
            .queue
            .push_back(id);
        self.advance(&mut reg, &key);
        Ok(id)
    }

    /// Read the retained record without contacting tmux. Unknown and expired
    /// handles return an error, even if the pane still exists.
    pub async fn snapshot(&self, id: CommandId) -> Result<CommandSnapshot> {
        Ok(self
            .record(&id.to_string(), false)
            .await
            .ok_or_else(missing)?
            .snapshot(id))
    }

    /// Wait for a terminal snapshot, including any output collection. Zero polls
    /// once. A positive budget expiring returns the current snapshot, not an
    /// error or an interrupt. Unknown and expired handles return an error.
    pub async fn wait(&self, id: CommandId, budget: Duration) -> Result<WaitOutcome> {
        let (record, wait_timed_out) = self.observe(id, budget).await.ok_or_else(missing)?;
        Ok(WaitOutcome {
            snapshot: record.snapshot(id),
            wait_timed_out,
        })
    }

    /// Withdraw queued work or request at most one Ctrl-C for a distinct
    /// foreground job. Unknown or expired IDs, launch in progress and failed
    /// safety checks return errors. Repeated requests never resend Ctrl-C.
    ///
    /// `interrupt_pending` does not confirm cancellation. Use [`Self::wait`]:
    /// only exit 130 after an acknowledged interrupt counts as cancellation
    /// once the command has launched.
    pub async fn cancel(&self, id: CommandId) -> Result<CommandSnapshot> {
        self.cancel_command(&id.to_string())
            .await?
            .ok_or_else(missing)?;
        self.snapshot(id).await
    }

    /// Decide Native Task issuance and copy the result under one lock so a
    /// completion cannot slip between them. MCP callers authorize separately.
    pub(crate) async fn record(&self, id: &str, issue_native: bool) -> Option<CommandRecord> {
        let mut reg = self.lock();
        reg.expire(self.tracking.completed_retention_minutes);
        let r = reg.records.get_mut(&id.parse::<CommandId>().ok()?)?;
        // r[impl tmux.tasks.negotiation]
        if issue_native && !r.view.execution.status.is_terminal() {
            r.view.native = true;
        }
        Some(r.view.clone())
    }

    async fn observe(&self, id: CommandId, budget: Duration) -> Option<(CommandRecord, bool)> {
        let start = Instant::now();
        // Subscribe first so a completion between reading state and awaiting
        // the next change cannot go unnoticed.
        let mut changes = {
            let mut reg = self.lock();
            reg.expire(self.tracking.completed_retention_minutes);
            reg.records.get(&id)?.changes.subscribe()
        };
        loop {
            let remaining = budget.saturating_sub(start.elapsed());
            {
                let reg = self.lock();
                let view = &reg.records.get(&id)?.view;
                if view.execution.status.is_terminal() {
                    return Some((view.clone(), false));
                }
                if remaining.is_zero() {
                    return Some((view.clone(), !budget.is_zero()));
                }
            }
            let _ = timeout(remaining, changes.changed()).await;
        }
    }

    pub(crate) async fn wait_for(
        &self,
        id: &str,
        wait_ms: u64,
    ) -> Result<Option<(CommandExecution, bool)>> {
        let Ok(id) = id.parse() else { return Ok(None) };
        Ok(self
            .observe(id, Duration::from_millis(wait_ms))
            .await
            .map(|(r, b)| (r.execution, b)))
    }

    pub(crate) async fn cancel_command(
        &self,
        command_id: &str,
    ) -> Result<Option<CommandExecution>> {
        let Ok(id) = command_id.parse::<CommandId>() else {
            return Ok(None);
        };
        let sender = {
            let mut reg = self.lock();
            reg.expire(self.tracking.completed_retention_minutes);
            let Some(r) = reg.records.get_mut(&id) else {
                return Ok(None);
            };
            match &r.state {
                State::Queued(_) => {
                    let key = r.key.clone();
                    r.finish(
                        CommandStatus::Cancelled,
                        Some("cancelled by client before launch"),
                    );
                    let e = r.view.execution.clone();
                    reg.lanes
                        .get_mut(&key)
                        .unwrap()
                        .queue
                        .retain(|other| *other != id);
                    return Ok(Some(e));
                }
                State::Launching { .. } => {
                    return Err(invalid("command is launching; check status and retry"))
                }
                State::Executing(sender) => sender.clone(),
                _ => return Ok(Some(r.view.execution.clone())),
            }
        };
        let (reply, rx) = oneshot::channel();
        if sender.send(reply).await.is_ok() {
            if let Ok(result) = rx.await {
                return result.map(Some);
            }
        }
        // Exit proof can close the request channel before the worker replies.
        // Read the winning transition rather than attempting another interrupt.
        Ok(self.record(command_id, false).await.map(|r| r.execution))
    }

    /// Permanently stop admission across all clones before dropping the runtime.
    /// Abort local workers without interrupting user shells. Known exits still
    /// collecting output are published without capture; other unfinished records
    /// become tracking errors. Retained snapshots remain readable.
    pub async fn shutdown(&self) {
        let handles = {
            let mut reg = self.lock();
            reg.stopped = true;
            let mut handles = Vec::new();
            for (_, lane) in reg.lanes.drain() {
                if let Some(h) = lane.recovery {
                    h.abort();
                    handles.push(h);
                }
            }
            for r in reg.records.values_mut() {
                if let Some(h) = r.worker.take() {
                    h.abort();
                    handles.push(h)
                }
                match r.state {
                    State::Terminal => (),
                    State::Collecting { .. } => r.publish(None),
                    _ => {
                        r.tracking_error();
                    }
                }
            }
            handles
        };
        let _ = timeout(Duration::from_millis(500), async {
            while handles.iter().any(|h| !h.is_finished()) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
    }
}
