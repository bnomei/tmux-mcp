//! Inventory, capture and layout tools for a selected tmux socket. Session
//! restrictions also apply to indirect targets such as panes and client TTYs.
//! Kill requests go through the command tracker so it can account for work
//! on the affected panes. `protocol` handles resource change notifications.
use super::*;
/// `socket-for-path`: derive a deterministic isolated socket from a project path.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SocketForPathInput {
    /// Project/worktree path hashed into `/tmp/{fnv}.sock` (or platform temp).
    pub path: String,
}

/// `find-session`: exact session-name lookup.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindSessionInput {
    /// Session display name (exact match, not id).
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// Session-targeted tools (`list-windows`, `kill-session`, …).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionIdInput {
    /// Session target id (typically `$N`).
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// Window-targeted tools (`list-panes`, `kill-window`, `select-window`, …).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WindowIdInput {
    /// Window target id (typically `@N`).
    #[serde(rename = "windowId")]
    pub window_id: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `capture-pane`: read scrollback/screen text (not a substitute for tracked command output).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CapturePaneInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// When both offsets are omitted, capture the visible screen plus up to
    /// this many history lines (default 200). Ignored if either offset is set.
    pub lines: Option<u32>,
    /// Keep SGR/escape sequences when true.
    pub colors: Option<bool>,
    /// Inclusive start row. Row 0 is the first visible row; negative rows
    /// count back into history. Defaults to 0 when only `end` is set.
    pub start: Option<i32>,
    /// Inclusive end row. Omit to capture through the screen bottom.
    /// `-1` selects the last history row, or the first visible row if history
    /// is empty. tmux clamps offsets to available rows and swaps reversed
    /// bounds, so a negative `end` can still include visible rows.
    pub end: Option<i32>,
    /// Join soft-wrapped lines when true.
    pub join: Option<bool>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `create-session`: detached session bootstrap.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateSessionInput {
    /// Display name for the new session.
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `create-window`: named window inside an existing session.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateWindowInput {
    /// Session target id (`$N`).
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// Display name for the new window.
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `split-pane`: horizontal/vertical split with optional percent size.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SplitPaneInput {
    /// Pane to split (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// `"horizontal"` or `"vertical"` (default vertical).
    pub direction: Option<String>,
    /// New-pane size percent for tmux 3.x `-l N%`.
    pub size: Option<u32>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `rename-window` args.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameWindowInput {
    /// Window target id (`@N`).
    #[serde(rename = "windowId")]
    pub window_id: String,
    /// New window display name.
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `rename-pane` args (sets `#{pane_title}`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenamePaneInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// New pane title string.
    pub title: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `move-window`: relocate a window into another session.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MoveWindowInput {
    /// Window to move (`@N`).
    #[serde(rename = "windowId")]
    pub window_id: String,
    /// Destination session id (`$N`).
    #[serde(rename = "targetSessionId")]
    pub target_session_id: String,
    /// Optional index in the destination session.
    #[serde(rename = "targetIndex")]
    pub target_index: Option<u32>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `rename-session` args.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameSessionInput {
    /// Session target id (`$N`).
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// New session display name.
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `resize-pane`: relative direction/amount or absolute width/height.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResizePaneInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// Relative resize direction: `left`, `right`, `up`, or `down`.
    pub direction: Option<String>,
    /// Cells to grow/shrink when `direction` is set.
    pub amount: Option<u32>,
    /// Absolute width in cells (overrides relative resize when set with height).
    pub width: Option<u32>,
    /// Absolute height in cells.
    pub height: Option<u32>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `select-layout`: apply a named tmux layout algorithm to a window.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SelectLayoutInput {
    /// Window target id (`@N`).
    #[serde(rename = "windowId")]
    pub window_id: String,
    /// Layout name (for example `even-horizontal`, `tiled`, `main-vertical`).
    pub layout: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `join-pane`: move source pane into the window that owns the target pane.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JoinPaneInput {
    /// Pane to relocate (`%N`).
    #[serde(rename = "sourcePaneId")]
    pub source_pane_id: String,
    /// Destination pane whose window receives the join (`%N`).
    #[serde(rename = "targetPaneId")]
    pub target_pane_id: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `swap-pane`: exchange two pane positions.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SwapPaneInput {
    /// First pane (`%N`).
    #[serde(rename = "sourcePaneId")]
    pub source_pane_id: String,
    /// Second pane (`%N`).
    #[serde(rename = "targetPaneId")]
    pub target_pane_id: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `break-pane`: promote a pane into its own window.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BreakPaneInput {
    /// Pane to break out (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// Optional name for the new window.
    pub name: Option<String>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `set-synchronize-panes`: fan-out typing to every pane in a window.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetSynchronizePanesInput {
    /// Window target id (`@N`).
    #[serde(rename = "windowId")]
    pub window_id: String,
    /// Enable (`true`) or disable (`false`) synchronize-panes.
    pub enabled: bool,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `detach-client`: disconnect an observer by TTY (not session kill).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DetachClientInput {
    /// Client TTY path from `list-clients`.
    #[serde(rename = "clientTty")]
    pub client_tty: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// Collapse trailing slashes so project paths hash to a stable socket id.
fn normalize_path_for_socket(path: &str) -> String {
    let mut normalized = path.trim().to_string();
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

/// FNV-1a hex digest used by `socket-for-path` to derive isolated agent sockets.
fn hash_path_for_socket(path: &str) -> String {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut hash = FNV_OFFSET;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:016x}")
}

#[tool_router(router = topology_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    #[tool(
        name = "socket-for-path",
        description = "Derive a deterministic tmux socket path for a project directory. Use to pick a per-worktree socket without env vars; returns /tmp/{hash}.sock.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<String>()
    )]
    pub(super) async fn socket_for_path(
        &self,
        input: Parameters<SocketForPathInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("socket-for-path") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let trimmed = input.0.path.trim();
        if trimmed.is_empty() {
            return Ok(CallToolResult::error(vec![Content::text(
                "path is required".to_string(),
            )]));
        }
        let normalized = normalize_path_for_socket(trimmed);
        let hash = hash_path_for_socket(&normalized);
        let socket_path = format!("/tmp/{hash}.sock");
        Ok(results::with_text(&socket_path, &socket_path))
    }

    #[tool(
        name = "list-sessions",
        description = "List permitted tmux sessions as an array with id, name, attached status, and window count. Use to select a target before list-windows, kill-session or rename-session.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<Session>>()
    )]
    pub(super) async fn list_sessions(
        &self,
        input: Parameters<SocketInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("list-sessions") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::list_sessions(socket.as_deref()).await {
            Ok(sessions) => {
                let sessions = sessions
                    .into_iter()
                    .filter(|session| {
                        self.policy
                            .check_session_identity(&session.id, Some(&session.name))
                            .is_ok()
                    })
                    .collect::<Vec<_>>();
                Ok(structured_output(&sessions))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error listing sessions: {e}"
            ))])),
        }
    }

    #[tool(
        name = "find-session",
        description = "Find a tmux session by exact name. Returns the session or null if absent. A denied session is an error.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Option<Session>>()
    )]
    pub(super) async fn find_session(
        &self,
        input: Parameters<FindSessionInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("find-session") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::find_session_by_name(&input.0.name, socket.as_deref()).await {
            Ok(Some(session)) => {
                if let Err(e) = self
                    .policy
                    .check_session_identity(&session.id, Some(&session.name))
                {
                    return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
                }
                Ok(structured_output(&session))
            }
            Ok(None) => Ok(results::with_text(
                &None::<Session>,
                &format!("Session not found: {}", input.0.name),
            )),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error finding session: {e}"
            ))])),
        }
    }

    #[tool(
        name = "list-windows",
        description = "List windows in a tmux session as an array. Use to plan layouts, select a window, or locate a window ID for list-panes.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<Window>>()
    )]
    pub(super) async fn list_windows(
        &self,
        input: Parameters<SessionIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("list-windows") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.session_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::list_windows(&input.0.session_id, socket.as_deref()).await {
            Ok(windows) => Ok(structured_output(&windows)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error listing windows: {e}"
            ))])),
        }
    }

    #[tool(
        name = "list-panes",
        description = "List permitted panes in a tmux window as an array. Use to target the correct pane before execute-command, send-keys or capture-pane.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<Pane>>()
    )]
    pub(super) async fn list_panes(
        &self,
        input: Parameters<WindowIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("list-panes") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::list_panes(&input.0.window_id, socket.as_deref()).await {
            Ok(panes) => {
                let panes = panes
                    .into_iter()
                    .filter(|pane| self.policy.check_pane(&pane.id).is_ok())
                    .collect::<Vec<_>>();
                Ok(structured_output(&panes))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error listing panes: {e}"
            ))])),
        }
    }

    #[tool(
        name = "list-clients",
        description = "List tmux clients as an array. Use to detect observers for handoff and avoid detaching active users before disruptive actions.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<ClientInfo>>()
    )]
    pub(super) async fn list_clients(
        &self,
        input: Parameters<SocketInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("list-clients") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::list_clients(socket.as_deref()).await {
            Ok(clients) => {
                let clients = self
                    .filter_allowed_clients(clients, socket.as_deref())
                    .await;
                Ok(structured_output(&clients))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error listing clients: {e}"
            ))])),
        }
    }

    #[tool(
        name = "capture-pane",
        description = "Read pane text and requested row bounds. tmux may clamp or swap bounds; truncated refers only to server-side clipping. Use for logs and interactive state, not command exit status.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<results::Capture>()
    )]
    pub(super) async fn capture_pane(
        &self,
        input: Parameters<CapturePaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("capture-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::capture_pane(
            &input.0.pane_id,
            input.0.lines,
            input.0.colors.unwrap_or(false),
            input.0.start,
            input.0.end,
            input.0.join.unwrap_or(false),
            socket.as_deref(),
        )
        .await
        {
            Ok(content) => Ok(results::capture(&input.0, &content)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error capturing pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "create-session",
        description = "Create a new tmux session with the given name. Use to start an isolated workspace for an agent task, then create-window or use the default window.",
        annotations(read_only_hint = false, destructive_hint = false),
        output_schema = rmcp::handler::server::common::schema_for_output::<Session>()
    )]
    pub(super) async fn create_session(
        &self,
        input: Parameters<CreateSessionInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("create-session") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.name, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::create_session(&input.0.name, socket.as_deref()).await {
            Ok(session) => Ok(structured_output(&session)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error creating session: {e}"
            ))])),
        }
    }

    #[tool(
        name = "create-window",
        description = "Create a new window in a tmux session. Use to separate build/test/log/REPL workspaces; returns the created window.",
        annotations(read_only_hint = false, destructive_hint = false),
        output_schema = rmcp::handler::server::common::schema_for_output::<Window>()
    )]
    pub(super) async fn create_window(
        &self,
        input: Parameters<CreateWindowInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("create-window") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.session_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::create_window(&input.0.session_id, &input.0.name, socket.as_deref()).await {
            Ok(window) => Ok(structured_output(&window)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error creating window: {e}"
            ))])),
        }
    }

    #[tool(
        name = "split-pane",
        description = "Split a pane horizontally or vertically, optionally with a size percentage. Use to create parallel views (logs + REPL, editor + tests); returns the new pane.",
        annotations(read_only_hint = false, destructive_hint = false),
        output_schema = rmcp::handler::server::common::schema_for_output::<Pane>()
    )]
    pub(super) async fn split_pane(
        &self,
        input: Parameters<SplitPaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("split-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if self.policy.has_pane_allowlist() {
            return Ok(CallToolResult::error(vec![Content::text(
                "split-pane cannot create a pane when allowed_panes is configured".to_string(),
            )]));
        }
        match tmux::split_pane(
            &input.0.pane_id,
            input.0.direction.as_deref(),
            input.0.size,
            socket.as_deref(),
        )
        .await
        {
            Ok(pane) => Ok(structured_output(&pane)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error splitting pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "kill-session",
        description = "Terminate a tmux session and all its windows/panes. Use for cleanup in isolated agent sessions; avoid in shared sessions.",
        annotations(destructive_hint = true)
    )]
    pub(super) async fn kill_session(
        &self,
        input: Parameters<SessionIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("kill-session") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.session_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match self
            .tracker
            .kill_target("kill-session", &input.0.session_id, socket.as_deref())
            .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Session {} has been killed",
                input.0.session_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error killing session: {e}"
            ))])),
        }
    }

    #[tool(
        name = "kill-window",
        description = "Close a tmux window and all its panes. Use for cleanup after a task window is done; avoid in shared windows.",
        annotations(destructive_hint = true)
    )]
    pub(super) async fn kill_window(
        &self,
        input: Parameters<WindowIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("kill-window") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_allowed_panes_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match self
            .tracker
            .kill_target("kill-window", &input.0.window_id, socket.as_deref())
            .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Window {} has been killed",
                input.0.window_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error killing window: {e}"
            ))])),
        }
    }

    #[tool(
        name = "kill-pane",
        description = "Close a tmux pane. Use to stop a pane that is no longer needed or to clean up after finishing a task. Note: if this is the last pane in a window, tmux will close that window too.",
        annotations(destructive_hint = true)
    )]
    pub(super) async fn kill_pane(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("kill-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match self
            .tracker
            .kill_target("kill-pane", &input.0.pane_id, socket.as_deref())
            .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Pane {} has been killed",
                input.0.pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error killing pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "get-current-session",
        description = "Get the tmux session this server is running in. Use to anchor actions when the agent is attached to a session and you want to avoid targeting the wrong session.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Session>()
    )]
    pub(super) async fn get_current_session(
        &self,
        input: Parameters<SocketInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("get-current-session") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::get_current_session(socket.as_deref()).await {
            Ok(session) => {
                if let Err(e) = self
                    .policy
                    .check_session_identity(&session.id, Some(&session.name))
                {
                    return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
                }
                Ok(structured_output(&session))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error getting current session: {e}"
            ))])),
        }
    }

    #[tool(
        name = "rename-session",
        description = "Rename a tmux session. Use to keep session names meaningful for handoff and status tracking during long-running tasks.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn rename_session(
        &self,
        input: Parameters<RenameSessionInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("rename-session") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.session_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::rename_session(&input.0.session_id, &input.0.name, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Session {} renamed to {}",
                input.0.session_id, input.0.name
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error renaming session: {e}"
            ))])),
        }
    }

    #[tool(
        name = "rename-window",
        description = "Rename a tmux window. Use to give windows meaningful names for log/test/build separation and human handoff.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn rename_window(
        &self,
        input: Parameters<RenameWindowInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("rename-window") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::rename_window(&input.0.window_id, &input.0.name, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Window {} renamed to {}",
                input.0.window_id, input.0.name
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error renaming window: {e}"
            ))])),
        }
    }

    #[tool(
        name = "rename-pane",
        description = "Set the title of a tmux pane. Use to label panes for easier identification (log, REPL, server) and faster targeting later.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn rename_pane(
        &self,
        input: Parameters<RenamePaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("rename-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::rename_pane(&input.0.pane_id, &input.0.title, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Pane {} title set to {}",
                input.0.pane_id, input.0.title
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error renaming pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "move-window",
        description = "Move a window to another session, optionally at a specific index. Use to reorganize workspaces after tasks complete or to group related windows.",
        annotations(read_only_hint = false)
    )]
    pub(super) async fn move_window(
        &self,
        input: Parameters<MoveWindowInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("move-window") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_target(&input.0.target_session_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::move_window(
            &input.0.window_id,
            &input.0.target_session_id,
            input.0.target_index,
            socket.as_deref(),
        )
        .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Window {} moved to session {}",
                input.0.window_id, input.0.target_session_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error moving window: {e}"
            ))])),
        }
    }

    #[tool(
        name = "select-window",
        description = "Select (focus) a tmux window. Use before pane actions when window context matters (layout changes, selection, or synchronized panes).",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn select_window(
        &self,
        input: Parameters<WindowIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("select-window") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::select_window(&input.0.window_id, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Window {} selected",
                input.0.window_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error selecting window: {e}"
            ))])),
        }
    }

    #[tool(
        name = "select-pane",
        description = "Select (focus) a tmux pane. Use before send-keys or capture-pane to ensure actions target the intended pane.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn select_pane(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("select-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::select_pane(&input.0.pane_id, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!("Pane {} selected", input.0.pane_id))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error selecting pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "resize-pane",
        description = "Resize a tmux pane by direction/amount or absolute width/height. Use before capture-pane or interactive work to make logs and prompts readable."
    )]
    pub(super) async fn resize_pane(
        &self,
        input: Parameters<ResizePaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("resize-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::resize_pane(
            &input.0.pane_id,
            input.0.direction.as_deref(),
            input.0.amount,
            input.0.width,
            input.0.height,
            socket.as_deref(),
        )
        .await
        {
            Ok(()) => Ok(results::ack(format!("Pane {} resized", input.0.pane_id))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error resizing pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "zoom-pane",
        description = "Toggle zoom for a tmux pane. Use to focus on a single pane for reading logs or driving a TUI, then toggle back."
    )]
    pub(super) async fn zoom_pane(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("zoom-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::zoom_pane(&input.0.pane_id, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Pane {} zoom toggled",
                input.0.pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error zooming pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "select-layout",
        description = "Select a window layout (tiled, even-horizontal, main-vertical, etc.). Use to normalize pane geometry for monitoring or broadcasting.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn select_layout(
        &self,
        input: Parameters<SelectLayoutInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("select-layout") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_allowed_panes_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::select_layout(&input.0.window_id, &input.0.layout, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Window {} layout set to {}",
                input.0.window_id, input.0.layout
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error selecting layout: {e}"
            ))])),
        }
    }

    #[tool(
        name = "join-pane",
        description = "Join a source pane into the target pane's window. Use to consolidate related work (logs + worker) into one window for easier monitoring."
    )]
    pub(super) async fn join_pane(
        &self,
        input: Parameters<JoinPaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("join-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.source_pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.target_pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.source_pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.target_pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::join_pane(
            &input.0.source_pane_id,
            &input.0.target_pane_id,
            socket.as_deref(),
        )
        .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Pane {} joined into {}",
                input.0.source_pane_id, input.0.target_pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error joining pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "break-pane",
        description = "Break a pane out into its own window. Use to isolate a noisy pane or to hand off a focused view; returns the new window.",
        output_schema = rmcp::handler::server::common::schema_for_output::<Window>()
    )]
    pub(super) async fn break_pane(
        &self,
        input: Parameters<BreakPaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("break-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::break_pane(&input.0.pane_id, input.0.name.as_deref(), socket.as_deref()).await {
            Ok(window) => Ok(structured_output(&window)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error breaking pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "swap-pane",
        description = "Swap two panes. Use to reorder panes within or across windows without closing or recreating them."
    )]
    pub(super) async fn swap_pane(
        &self,
        input: Parameters<SwapPaneInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("swap-pane") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.source_pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(&input.0.target_pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.source_pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(&input.0.target_pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::swap_pane(
            &input.0.source_pane_id,
            &input.0.target_pane_id,
            socket.as_deref(),
        )
        .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Pane {} swapped with {}",
                input.0.source_pane_id, input.0.target_pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error swapping pane: {e}"
            ))])),
        }
    }

    #[tool(
        name = "set-synchronize-panes",
        description = "Enable or disable synchronize-panes for a window. Use to fan out commands to all panes, then disable to avoid accidental broadcasts.",
        annotations(idempotent_hint = true)
    )]
    pub(super) async fn set_synchronize_panes(
        &self,
        input: Parameters<SetSynchronizePanesInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("set-synchronize-panes") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_window(&input.0.window_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        // Enabling broadcast adds recipients. Turning it off must remain
        // possible even when a pane in the window is outside the allowlist.
        if input.0.enabled {
            if let Err(e) = self
                .enforce_allowed_panes_for_window(&input.0.window_id, socket.as_deref())
                .await
            {
                return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
            }
        }
        match tmux::set_synchronize_panes(&input.0.window_id, input.0.enabled, socket.as_deref())
            .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Window {} synchronize-panes set to {}",
                input.0.window_id, input.0.enabled
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error setting synchronize-panes: {e}"
            ))])),
        }
    }

    #[tool(
        name = "detach-client",
        description = "Detach a tmux client by tty. Use to clean up observers or free a session for layout changes; avoid detaching active users unexpectedly.",
        annotations(destructive_hint = true)
    )]
    pub(super) async fn detach_client(
        &self,
        input: Parameters<DetachClientInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("detach-client") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if self.policy.has_session_allowlist() {
            let clients = match tmux::list_clients(socket.as_deref()).await {
                Ok(clients) => clients,
                Err(e) => {
                    return Ok(CallToolResult::error(vec![Content::text(format!(
                        "Error resolving client session: {e}"
                    ))]));
                }
            };
            let Some(client) = clients
                .iter()
                .find(|client| client.tty == input.0.client_tty)
            else {
                return Ok(CallToolResult::error(vec![Content::text(format!(
                    "Client not found: {}",
                    input.0.client_tty
                ))]));
            };
            if let Err(e) = self
                .enforce_session_target(&client.session_name, socket.as_deref())
                .await
            {
                return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
            }
        }
        match tmux::detach_client(&input.0.client_tty, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Client {} detached",
                input.0.client_tty
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error detaching client: {e}"
            ))])),
        }
    }
}
