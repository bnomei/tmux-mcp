#![allow(dead_code)]

//! Interpret tmux topology, paste buffer searches and tracked command status.
//!
//! IDs describe a particular tmux server at observation time. A window can be
//! linked into several sessions, so `session_id` identifies the lookup context,
//! not an exclusive owner. Titles, names and snippets can contain user input.
//! Treat them as display text, not shell commands.
//!
//! [`CommandStatus`] describes the shell submission. A Native Task can finish
//! with a [`CommandStatus::Failed`] result: the result is ready, but the shell
//! reported a nonzero exit. See [`crate::commands::CommandSnapshot`] for the
//! exit code and the separately collected pane excerpt.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

/// tmux session summary returned by list/find tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Session {
    /// Session target id from tmux (typically `$N`).
    pub id: String,
    /// Display name; `find-session` matches this exactly.
    pub name: String,
    /// True when at least one client is attached.
    pub attached: bool,
    /// Window count currently owned by the session.
    pub windows: u32,
}

/// tmux window summary returned by list tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Window {
    /// Window target id from tmux (typically `@N`).
    pub id: String,
    /// Display name shown in the status line / `list-windows`.
    pub name: String,
    /// True when this is the session's current window.
    pub active: bool,
    /// Owning session id (`$N`).
    pub session_id: String,
}

/// tmux pane summary returned by list tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Pane {
    /// Pane target id from tmux (typically `%N`); unique only within one server/socket.
    pub id: String,
    /// Owning window id (`@N`).
    pub window_id: String,
    /// True when this is the window's current pane.
    pub active: bool,
    /// Pane title (`#{pane_title}`), not the shell prompt.
    pub title: String,
}

/// Detailed pane metadata (cwd, command, size, pid) for targeting and layout tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PaneInfo {
    /// Pane target id (`%N`).
    pub id: String,
    /// Owning window id (`@N`).
    pub window_id: String,
    /// Owning session id (`$N`).
    pub session_id: String,
    /// Pane title (`#{pane_title}`).
    pub title: String,
    /// True when this is the window's current pane.
    pub active: bool,
    /// Process cwd for the pane's foreground job (`#{pane_current_path}`).
    pub current_path: String,
    /// Foreground program reported by tmux at the time of inspection.
    pub current_command: String,
    /// Terminal columns available to the pane.
    pub width: u32,
    /// Visible terminal rows, excluding scrollback.
    pub height: u32,
    /// PID of the first process in the pane, which may differ from the foreground job.
    pub pid: Option<u32>,
    /// True while the pane is in copy-mode or another tmux mode.
    pub in_mode: bool,
}

/// Detailed window metadata (layout, zoom, active pane) for focus and layout tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WindowInfo {
    /// Window target id (`@N`).
    pub id: String,
    /// Display name, which may change without changing the window ID.
    pub name: String,
    /// Owning session id (`$N`).
    pub session_id: String,
    /// True when this is the session's current window.
    pub active: bool,
    /// Serialized pane geometry from tmux (`#{window_layout}`).
    pub layout: String,
    /// Pane count in the window.
    pub panes: u32,
    /// Window width in terminal columns before subdivision into panes.
    pub width: u32,
    /// Window height in terminal rows before subdivision into panes.
    pub height: u32,
    /// True when a pane is zoomed to fill the window.
    pub zoomed: bool,
    /// Currently selected pane id (`%N`).
    pub active_pane_id: String,
}

/// Attached tmux client (TTY/session/pid) used for observer-aware operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientInfo {
    /// Client TTY path used as the detach target.
    pub tty: String,
    /// Client name from tmux.
    pub name: String,
    /// Session the client is attached to (name, not id).
    pub session_name: String,
    /// Client process pid when reported.
    pub pid: Option<u32>,
    /// True when the client is currently attached.
    pub attached: bool,
}

/// Paste-buffer listing entry with size and creation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BufferInfo {
    /// Buffer name (`bufferN` or a custom name).
    pub name: String,
    /// Byte length capped at `u32::MAX` for compact JSON clients.
    pub size: u32,
    /// Full byte length without the `u32` cap; prefer for search/page budgets.
    #[serde(rename = "sizeBytes")]
    pub size_bytes: u64,
    /// Index in the `list-buffers` response (lower is earlier in that listing).
    #[serde(rename = "orderIndex")]
    pub order_index: u32,
    /// Unix epoch seconds from `#{buffer_created}` when present.
    pub created: Option<i64>,
}

/// Match strategy for `search-buffer` / `subsearch-buffer` tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    /// Substring match of the query as plain text.
    Literal,
    /// Rust regex engine match (invalid patterns become `InvalidArgument`).
    Regex,
}

/// One buffer search hit with byte offsets, context window, and optional similarity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BufferSearchMatch {
    /// Stable id for this hit within the result set (not a tmux identifier).
    #[serde(rename = "matchId")]
    pub match_id: String,
    /// Paste-buffer name that produced the hit.
    pub buffer: String,
    /// Absolute UTF-8 byte offset of the match start inside the buffer.
    #[serde(rename = "offsetBytes")]
    pub offset_bytes: u64,
    /// Match span length in UTF-8 bytes.
    #[serde(rename = "matchLen")]
    pub match_len: u32,
    /// Inclusive start of the context window in absolute buffer bytes.
    #[serde(rename = "contextStart")]
    pub context_start: u64,
    /// Exclusive end of the context window in absolute buffer bytes.
    #[serde(rename = "contextEnd")]
    pub context_end: u64,
    /// Context text covering `[context_start, context_end)`.
    pub snippet: String,
    /// Optional fuzzy similarity in `[0.0, 1.0]` when scoring is enabled.
    pub similarity: Option<f32>,
}

/// Structured result of a multi-buffer or anchor-scoped buffer search.
///
/// Resume a bounded search with the returned byte cursors and the same query.
/// Cursors describe positions within buffers, not immutable copies of their contents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BufferSearchOutput {
    /// Echo of the search query.
    pub query: String,
    /// Match strategy used for this scan.
    pub mode: SearchMode,
    /// Context radius in bytes applied to each snippet.
    #[serde(rename = "contextBytes")]
    pub context_bytes: u32,
    /// Match cap that bound this result set.
    #[serde(rename = "maxMatches")]
    pub max_matches: u32,
    /// Whether similarity scores were requested.
    #[serde(rename = "includeSimilarity")]
    pub include_similarity: bool,
    /// Whether fuzzy scoring was preferred over exact mode.
    #[serde(rename = "fuzzyMatch")]
    pub fuzzy_match: bool,
    /// Fuzzy score floor when filtering was requested.
    #[serde(rename = "similarityThreshold")]
    pub similarity_threshold: Option<f32>,
    /// Buffer names included in this scan (after alias expansion).
    pub buffers: Vec<String>,
    /// Number of hits returned in `matches` (not a global total beyond the cap).
    #[serde(rename = "totalMatches")]
    pub total_matches: u32,
    /// How many buffers were opened for this request.
    #[serde(rename = "buffersScanned")]
    pub buffers_scanned: u32,
    /// Aggregate bytes examined across all buffers.
    #[serde(rename = "bytesScannedTotal")]
    pub bytes_scanned_total: u64,
    /// Buffers that stopped early due to scan or match budgets.
    #[serde(rename = "truncatedBuffers")]
    pub truncated_buffers: Vec<String>,
    /// Per-buffer absolute byte cursors for the next page.
    #[serde(rename = "resumeFromOffset")]
    pub resume_from_offset: BTreeMap<String, u64>,
    /// Hits on this page, each with its own buffer name and absolute byte range.
    pub matches: Vec<BufferSearchMatch>,
    /// Highest similarity among scored hits when similarity was enabled.
    #[serde(rename = "maxSimilarity")]
    pub max_similarity: Option<f32>,
    /// Mean similarity among scored hits when similarity was enabled.
    #[serde(rename = "avgSimilarity")]
    pub avg_similarity: Option<f32>,
    /// Lines skipped by fuzzy scoring because they exceeded the line-byte cap.
    #[serde(rename = "fuzzySkippedLines")]
    pub fuzzy_skipped_lines: u32,
    /// Total bytes in lines skipped by the fuzzy line-byte cap.
    #[serde(rename = "fuzzySkippedBytes")]
    pub fuzzy_skipped_bytes: u64,
}

/// Window node in a session tree snapshot (window plus its panes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WindowTree {
    /// Window summary for this node.
    pub window: Window,
    /// Panes currently in the window (order from `list-panes`).
    pub panes: Vec<Pane>,
}

/// Session tree snapshot used by session resources and multi-pane planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionTree {
    /// Session root identity and attached/window counts.
    pub session: Session,
    /// Nested windows and panes for the whole session.
    pub windows: Vec<WindowTree>,
}

/// Shell dialect used when wrapping tracked commands with START/DONE markers.
///
/// Affects exit-status expansion (`$?` vs `$status`) inside the tracker epilogue.
/// Explicit dialects require a matching foreground shell at launch time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShellType {
    /// Bash-style `$?` exit-status expansion in the tracker epilogue.
    Bash,
    /// Zsh-style `$?` exit-status expansion (same token as bash).
    Zsh,
    /// Fish-style `$status` exit-status expansion.
    Fish,
    /// Detect the live dialect. Never dispatch into an unidentified program.
    #[default]
    Unknown,
}

/// Lifecycle status of a tracked command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    /// Accepted but waiting for the pane's tracked-command queue head.
    Queued,
    /// The worker is launching, executing or collecting output. The next command
    /// can start once exit is confirmed, before output collection finishes.
    /// Passing the tracking deadline marks the snapshot overdue but keeps it running.
    Running,
    /// Side channel reported exit code 0.
    Completed,
    /// The shell reported a nonzero exit without a confirmed cancellation.
    Failed,
    /// Dequeued before launch or interrupted with a shell-reported exit 130.
    Cancelled,
    /// Tracking ended without exit proof. The snapshot reason distinguishes
    /// `not_sent` from `outcome_unknown`; the latter may still occupy the pane.
    TrackingError,
}

impl CommandStatus {
    /// Whether the tracker has finished updating this result.
    ///
    /// A terminal [`Self::TrackingError`] can still block dispatch when the
    /// shell outcome is unknown. Conversely, the next command can start while
    /// this one is still collecting output. Do not use status as a pane lock.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::TrackingError
        )
    }

    /// Return the serialized status name used in command results, distinct
    /// from the state of an MCP task carrying that result.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TrackingError => "tracking_error",
        }
    }
}

/// Execution data shared by ordinary tool results and Native Tasks.
/// The dispatcher takes the command text when it starts a worker. Project
/// selected fields for clients rather than exposing the queued input.
#[derive(Debug, Clone)]
pub(crate) struct CommandExecution {
    /// Opaque command id returned by `execute-command`.
    pub id: String,
    /// Target pane id (`%N`) for this send.
    pub pane_id: String,
    /// Unwrapped text held for dispatch and cleared when no longer needed.
    pub command: String,
    pub status: CommandStatus,
    /// Published with a confirmed shell outcome, never inferred from a capture.
    pub exit_code: Option<i32>,
    /// Final pane excerpt, possibly just a suffix if the start marker scrolled out.
    /// `Some("")` is an empty capture; `None` means no excerpt is available.
    pub output: Option<String>,
    /// Starts true and stays true if capture fails. Only a complete excerpt
    /// clears it, independently of the exit reported by the shell.
    pub output_truncated: bool,
    /// Human-readable explanation for a pending interrupt, cancellation, or tracking error.
    pub reason: Option<String>,
    /// Start of elapsed time, including the wait for the pane.
    pub started_at: Instant,
    /// Set when status becomes terminal.
    pub completed_at: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_error_has_the_documented_wire_name() {
        assert_eq!(
            serde_json::to_value(CommandStatus::TrackingError).unwrap(),
            "tracking_error"
        );
    }
}
