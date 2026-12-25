//! stdio MCP server: tool router, input/output schemas, and dynamic resources.
//!
//! `TmuxMcpServer` wires `CommandTracker`, `SecurityPolicy`, and the tmux adapter
//! into rmcp tools. Policy removes disallowed routes at construction and is
//! re-checked per call for sockets, sessions, panes, commands, and buffer paths.

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(feature = "interactive")]
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock as Content, Resource, ResourceContents, ResourceTemplate,
    ServerCapabilities,
};
use rmcp::schemars::JsonSchema;
use rmcp::serde::{Deserialize, Serialize};
use rmcp::serde_json;
use rmcp::service::{RequestContext, RoleServer};
use rmcp::tool;
use rmcp::tool_router;
use rmcp::ErrorData as McpError;
mod guides;
mod inspector;
mod protocol;
mod results;
mod tasks;

struct Annotated;

struct RawResource {
    uri: String,
    name: String,
    title: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    size: Option<u64>,
    icons: Option<Vec<rmcp::model::Icon>>,
    meta: Option<rmcp::model::MetaObject>,
}

struct RawResourceTemplate {
    uri_template: String,
    name: String,
    title: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    icons: Option<Vec<rmcp::model::Icon>>,
}

trait IntoAnnotated {
    type Output;

    fn into_annotated(self) -> Self::Output;
}

impl IntoAnnotated for RawResource {
    type Output = Resource;

    fn into_annotated(self) -> Self::Output {
        let mut resource = Resource::new(self.uri, self.name);
        if let Some(title) = self.title {
            resource = resource.with_title(title);
        }
        if let Some(description) = self.description {
            resource = resource.with_description(description);
        }
        if let Some(mime_type) = self.mime_type {
            resource = resource.with_mime_type(mime_type);
        }
        if let Some(size) = self.size {
            resource = resource.with_size(size);
        }
        if let Some(icons) = self.icons {
            resource = resource.with_icons(icons);
        }
        if let Some(meta) = self.meta {
            resource = resource.with_meta(meta);
        }
        resource
    }
}

impl IntoAnnotated for RawResourceTemplate {
    type Output = ResourceTemplate;

    fn into_annotated(self) -> Self::Output {
        let mut template = ResourceTemplate::new(self.uri_template, self.name);
        if let Some(title) = self.title {
            template = template.with_title(title);
        }
        if let Some(description) = self.description {
            template = template.with_description(description);
        }
        if let Some(mime_type) = self.mime_type {
            template = template.with_mime_type(mime_type);
        }
        if let Some(icons) = self.icons {
            template = template.with_icons(icons);
        }
        template
    }
}

impl Annotated {
    // This mirrors rmcp's compatibility constructor and intentionally returns
    // the concrete annotated resource/template type instead of `Annotated`.
    #[allow(clippy::new_ret_no_self)]
    fn new<T: IntoAnnotated>(value: T, _annotations: Option<()>) -> T::Output {
        value.into_annotated()
    }
}

use crate::commands::CommandTracker;
use crate::security::{SearchConfig, SecurityPolicy};
use crate::tmux;
use crate::types::{
    BufferInfo, BufferSearchOutput, ClientInfo, CommandStatus, Pane, SearchMode, Session, Window,
};

/// stdio MCP server: policy-gated tool router, command tracker, and dynamic resources.
///
/// Constructed once at process start. Policy removes denied tool routes at build
/// time and re-checks sockets/sessions/panes/commands/paths on each call.
#[derive(Clone)]
pub struct TmuxMcpServer {
    pub(super) tracker: Arc<CommandTracker>,
    policy: Arc<SecurityPolicy>,
    search: SearchConfig,
    router: ToolRouter<Self>,
    topology: Arc<protocol::TopologyEvents>,
}

/// Tool capabilities required to expose each MCP resource family.
///
/// Keep this matrix as the single authorization source for resource templates,
/// concrete resource listings, and direct resource reads. Concrete catalog
/// discovery may require additional list capabilities to enumerate target IDs,
/// but it must never weaken these per-resource requirements.
#[derive(Clone, Copy, Debug)]
enum ResourceCapability {
    Pane,
    Window,
    SessionTree,
    Clients,
}

impl ResourceCapability {
    const fn required_tools(self) -> &'static [&'static str] {
        match self {
            Self::Pane => &["capture-pane"],
            Self::Window => &["list-windows"],
            Self::SessionTree => &["list-sessions", "list-windows", "list-panes"],
            Self::Clients => &["list-clients"],
        }
    }

    fn check(self, policy: &SecurityPolicy) -> Result<(), crate::errors::Error> {
        for tool_name in self.required_tools() {
            policy.check_tool(tool_name)?;
        }
        Ok(())
    }
}

/// Serialize a successful tool payload as MCP structured content.
fn structured_output<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => CallToolResult::structured(json),
        Err(e) => CallToolResult::error(vec![Content::text(format!(
            "Error serializing output: {e}"
        ))]),
    }
}

/// Serialize a structured error payload (for example failed command snapshots).
fn structured_error_output<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => CallToolResult::structured_error(json),
        Err(e) => CallToolResult::error(vec![Content::text(format!(
            "Error serializing output: {e}"
        ))]),
    }
}

macro_rules! read_resource_result {
    (contents: $contents:expr $(,)?) => {
        rmcp::model::ReadResourceResult::new($contents)
    };
}

#[cfg(test)]
macro_rules! read_resource_request {
    (uri: $uri:expr, meta: $meta:expr $(,)?) => {{
        let uri: String = $uri;
        let mut request = ReadResourceRequestParams::new(uri);
        request.meta = $meta;
        request
    }};
}

// ============================================================================
// Tool Input Schemas
// ============================================================================

/// Shared optional socket override for inventory tools that need no other target.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SocketInput {
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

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

/// Pane-targeted tools (`kill-pane`, `select-pane`, `zoom-pane`, …).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PaneIdInput {
    /// Pane target id (typically `%N`); unique only within one tmux server/socket.
    #[serde(rename = "paneId")]
    pub pane_id: String,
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

/// `show-buffer`: read a paste buffer with optional byte window.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShowBufferInput {
    /// Buffer name; omit to show the most recent buffer.
    pub name: Option<String>,
    /// Absolute UTF-8 byte offset into the buffer.
    #[serde(rename = "offsetBytes")]
    pub offset_bytes: Option<u64>,
    /// Maximum UTF-8 bytes to return from the offset.
    #[serde(rename = "maxBytes")]
    pub max_bytes: Option<u64>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `save-buffer`: write a paste buffer to a policy-resolved filesystem path.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveBufferInput {
    /// Paste-buffer name to export.
    pub name: String,
    /// Destination path (sandbox-relative when no buffer path allowlist is set).
    pub path: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `load-buffer`: replace a paste buffer from a policy-resolved filesystem path.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct LoadBufferInput {
    /// Paste-buffer name to create or replace.
    pub name: String,
    /// Source path (must pass buffer path policy).
    pub path: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `delete-buffer` args.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteBufferInput {
    /// Paste-buffer name to remove.
    pub name: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `set-buffer`: create or replace a paste buffer from UTF-8 text.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetBufferInput {
    /// Paste-buffer name to create or replace.
    pub name: String,
    /// Full buffer body (UTF-8).
    pub content: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `append-buffer`: append UTF-8 text (creates the buffer when missing).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AppendBufferInput {
    /// Paste-buffer name to append to.
    pub name: String,
    /// Text to append (UTF-8).
    pub content: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `rename-buffer`: move a paste buffer to a new name.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameBufferInput {
    /// Existing paste-buffer name.
    pub from: String,
    /// New paste-buffer name.
    pub to: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// Prior match position used as the `subsearch-buffer` scan anchor.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchAnchorInput {
    /// Absolute UTF-8 byte offset of the prior match start.
    #[serde(rename = "offsetBytes", alias = "offset_bytes")]
    pub offset_bytes: u64,
    /// Prior match length in UTF-8 bytes.
    #[serde(rename = "matchLen", alias = "match_len")]
    pub match_len: u32,
    /// Buffer name when the top-level `buffer` field is omitted.
    pub buffer: Option<String>,
}

/// `search-buffer`: multi-buffer literal/regex search with optional fuzzy scoring.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchBufferInput {
    /// Single buffer name (alias for a one-element `buffers` list).
    #[serde(rename = "buffer")]
    pub buffer: Option<String>,
    /// Buffer names to scan; omit to search every paste buffer.
    pub buffers: Option<Vec<String>>,
    /// Search query (literal text or regex depending on `mode`).
    pub query: String,
    /// Match strategy: `literal` or `regex`.
    pub mode: SearchMode,
    /// Snippet context radius in bytes around each hit.
    #[serde(rename = "contextBytes")]
    pub context_bytes: Option<u32>,
    /// Hard cap on matches returned for the whole request.
    #[serde(rename = "maxMatches")]
    pub max_matches: Option<u32>,
    /// Per-buffer scan budget for literal starts; regex/fuzzy need full-buffer coverage.
    #[serde(rename = "maxScanBytes")]
    pub max_scan_bytes: Option<u64>,
    /// Attach similarity scores when the fuzzy feature stack is enabled.
    #[serde(rename = "includeSimilarity")]
    pub include_similarity: Option<bool>,
    /// Prefer fuzzy line scoring over exact mode when supported.
    #[serde(rename = "fuzzyMatch")]
    pub fuzzy_match: Option<bool>,
    /// Drop fuzzy hits below this score in `[0.0, 1.0]`.
    #[serde(rename = "similarityThreshold")]
    pub similarity_threshold: Option<f32>,
    /// Per-buffer absolute byte cursors from a prior truncated result.
    #[serde(rename = "resumeFromOffset")]
    pub resume_from_offset: Option<BTreeMap<String, u64>>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `subsearch-buffer`: follow-up search inside a window around a prior match.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubsearchBufferInput {
    /// Paste-buffer name (may also come from `anchor.buffer`).
    pub buffer: Option<String>,
    /// Prior match offset/length defining the subsearch window center.
    pub anchor: SearchAnchorInput,
    /// Half-window of context around the anchor used as the scan range.
    #[serde(rename = "contextBytes", alias = "context_bytes")]
    pub context_bytes: u32,
    /// Absolute byte offset within the buffer, inside the same anchor window.
    #[serde(rename = "resumeFromOffset")]
    pub resume_from_offset: Option<u64>,
    /// Search query (literal text or regex depending on `mode`).
    pub query: String,
    /// Match strategy: `literal` or `regex`.
    pub mode: SearchMode,
    /// Hard cap on matches returned.
    #[serde(rename = "maxMatches")]
    pub max_matches: Option<u32>,
    /// Attach similarity scores when the fuzzy feature stack is enabled.
    #[serde(rename = "includeSimilarity")]
    pub include_similarity: Option<bool>,
    /// Prefer fuzzy line scoring over exact mode when supported.
    #[serde(rename = "fuzzyMatch")]
    pub fuzzy_match: Option<bool>,
    /// Drop fuzzy hits below this score in `[0.0, 1.0]`.
    #[serde(rename = "similarityThreshold")]
    pub similarity_threshold: Option<f32>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `send-keys` (feature `interactive`): raw key injection without command tracking.
#[cfg(feature = "interactive")]
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendKeysInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// Key sequence or literal text to inject.
    pub keys: String,
    /// When true, send each character with `-l` so shell metacharacters stay raw.
    pub literal: Option<bool>,
    /// Press Enter after each repeat.
    pub enter: Option<bool>,
    /// How many times to emit `keys` (default 1).
    pub repeat: Option<u32>,
    /// Delay between key transmissions in milliseconds.
    #[serde(rename = "delayMs")]
    pub delay_ms: Option<u64>,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `send-hex` (feature `interactive`): inject raw bytes via `send-keys -H`.
#[cfg(feature = "interactive")]
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendHexInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// Whitespace-separated hex byte tokens (`00`-`ff`), e.g. CSI-u sequences.
    pub hex: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// `paste-text` (feature `interactive`): paste UTF-8 via a disposable paste buffer.
#[cfg(feature = "interactive")]
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PasteTextInput {
    /// Pane target id (`%N`).
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// UTF-8 text staged through a temporary paste buffer then pasted.
    pub content: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

// ============================================================================
// Tool Router Implementation
// ============================================================================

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

#[tool_router]
impl TmuxMcpServer {
    /// Build a server with default search streaming thresholds.
    #[allow(dead_code)]
    pub fn new(tracker: CommandTracker, policy: SecurityPolicy) -> Self {
        Self::new_with_search(tracker, policy, SearchConfig::default())
    }

    /// Build a server, merge feature-gated tool routers, and drop routes denied by policy.
    pub fn new_with_search(
        tracker: CommandTracker,
        policy: SecurityPolicy,
        search: SearchConfig,
    ) -> Self {
        let mut router = Self::tool_router();
        router.merge(Self::command_tool_router());
        if Self::inspector_visible(&policy) {
            router.merge(Self::inspector_tool_router());
        }
        #[cfg(feature = "interactive")]
        router.merge(Self::interactive_tool_router());
        #[cfg(feature = "special-keys")]
        router.merge(Self::special_keys_tool_router());
        Self::apply_tool_policy(&mut router, &policy);
        if !router.has_route("get-command-result") {
            router.remove_route("execute-command");
            router.remove_route("cancel-command");
        }
        results::decorate(&mut router);
        Self {
            tracker: Arc::new(tracker.with_policy(policy.clone())),
            policy: Arc::new(policy),
            search,
            router,
            topology: Arc::new(protocol::TopologyEvents::new()),
        }
    }

    /// Drop routes that fail capability flags or the tool filter so clients never
    /// discover denied tools in `tools/list`.
    fn apply_tool_policy(router: &mut ToolRouter<Self>, policy: &SecurityPolicy) {
        for tool_name in router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.into_owned())
            .collect::<Vec<_>>()
        {
            if policy.check_tool(&tool_name).is_err() {
                router.remove_route(&tool_name);
            }
        }
    }

    fn resource_template(
        uri_template: &str,
        name: &str,
        description: &str,
        mime_type: &str,
    ) -> ResourceTemplate {
        Annotated::new(
            RawResourceTemplate {
                uri_template: uri_template.into(),
                name: name.into(),
                title: None,
                description: Some(description.into()),
                mime_type: Some(mime_type.into()),
                icons: None,
            },
            None,
        )
    }

    fn check_resource_capability(
        &self,
        capability: ResourceCapability,
    ) -> Result<(), crate::errors::Error> {
        capability.check(&self.policy)
    }

    fn policy_filtered_resource_templates(&self) -> Vec<ResourceTemplate> {
        let socket = tmux::resolve_socket(None);
        if self.policy.check_socket(socket.as_deref()).is_err() {
            return Vec::new();
        }

        let mut templates = Vec::new();
        templates.push(Self::resource_template(
            "tmux://server/info",
            "Tmux Server Info",
            "Default socket and SSH context for selecting the right tmux target.",
            "application/json",
        ));

        if self
            .check_resource_capability(ResourceCapability::Pane)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}",
                "Tmux Pane Content",
                "Capture pane content for state checks or log monitoring; use when polling output without sending input.",
                "text/plain",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/info",
                "Tmux Pane Info",
                "Detailed metadata for a pane (cwd, command, size). Use to decide where to run commands or how to resize/layout.",
                "application/json",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/tail/{lines}",
                "Tmux Pane Tail",
                "Tail N lines from a pane for lightweight log polling without full scrollback.",
                "text/plain",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/tail/{lines}/ansi",
                "Tmux Pane Tail (ANSI)",
                "Tail N lines with ANSI colors when formatting or highlighting matters.",
                "text/plain",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::Window)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://window/{windowId}/info",
                "Tmux Window Info",
                "Window metadata (layout, active pane, size). Use to normalize layouts or decide where to focus.",
                "application/json",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::SessionTree)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://session/{sessionId}/tree",
                "Tmux Session Tree",
                "Snapshot of session, windows, and panes for planning multi-pane workflows.",
                "application/json",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::Clients)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://clients",
                "Tmux Clients",
                "List of tmux clients to detect observers before detaching or resizing.",
                "application/json",
            ));
        }

        templates
    }

    async fn enforce_session_for_pane(
        &self,
        pane_id: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_session_allowlist() {
            return Ok(());
        }
        let info = tmux::pane_info(pane_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve session for pane '{pane_id}'"),
            }
        })?;
        self.enforce_session_target(&info.session_id, socket).await
    }

    async fn enforce_session_for_window(
        &self,
        window_id: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_session_allowlist() {
            return Ok(());
        }
        let info = tmux::window_info(window_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve session for window '{window_id}'"),
            }
        })?;
        self.enforce_session_target(&info.session_id, socket).await
    }

    async fn enforce_session_target(
        &self,
        target: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_session_allowlist() || self.policy.check_session(target).is_ok() {
            return Ok(());
        }

        let sessions =
            tmux::list_sessions(socket)
                .await
                .map_err(|_| crate::errors::Error::PolicyDenied {
                    message: format!("unable to resolve session '{target}'"),
                })?;
        if let Some(session) = sessions
            .iter()
            .find(|session| session.id == target || session.name == target)
        {
            return self
                .policy
                .check_session_identity(&session.id, Some(&session.name));
        }

        self.policy.check_session(target)
    }

    async fn enforce_allowed_panes_for_window(
        &self,
        window_id: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_pane_allowlist() {
            return Ok(());
        }

        let panes = tmux::list_panes(window_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve panes for window '{window_id}'"),
            }
        })?;

        for pane in panes {
            if self.policy.check_pane(&pane.id).is_err() {
                return Err(crate::errors::Error::PolicyDenied {
                    message: format!(
                        "window '{window_id}' contains panes outside allowed panes list"
                    ),
                });
            }
        }
        Ok(())
    }

    async fn filter_allowed_clients(
        &self,
        clients: Vec<ClientInfo>,
        socket: Option<&str>,
    ) -> Vec<ClientInfo> {
        if !self.policy.has_session_allowlist() {
            return clients;
        }

        let mut allowed = Vec::new();
        for client in clients {
            if self
                .enforce_session_target(&client.session_name, socket)
                .await
                .is_ok()
            {
                allowed.push(client);
            }
        }
        allowed
    }

    // Core tools
    #[tool(
        name = "socket-for-path",
        description = "Derive a deterministic tmux socket path for a project directory. Use to pick a per-worktree socket without env vars; returns /tmp/{hash}.sock.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<String>()
    )]
    async fn socket_for_path(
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
    async fn list_sessions(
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
    async fn find_session(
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
    async fn list_windows(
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
    async fn list_panes(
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
    async fn list_clients(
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
        name = "list-buffers",
        description = "List tmux paste buffers as an array. Use before show-buffer, save-buffer or delete-buffer to pick the right buffer and avoid losing data.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<BufferInfo>>()
    )]
    async fn list_buffers(
        &self,
        input: Parameters<SocketInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("list-buffers") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::list_buffers(socket.as_deref()).await {
            Ok(buffers) => Ok(structured_output(&buffers)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error listing buffers: {e}"
            ))])),
        }
    }

    #[tool(
        name = "capture-pane",
        description = "Read pane text and requested row bounds. tmux may clamp or swap bounds; truncated refers only to server-side clipping. Use for logs and interactive state, not command exit status.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<results::Capture>()
    )]
    async fn capture_pane(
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
        name = "show-buffer",
        description = "Show a tmux paste buffer (most recent if unnamed). Returns text (lossy if needed), byte bounds and whether more bytes follow.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<results::BufferSlice>()
    )]
    async fn show_buffer(
        &self,
        input: Parameters<ShowBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("show-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::show_buffer_bytes(input.0.name.as_deref(), socket.as_deref()).await {
            Ok(bytes) => Ok(results::buffer(&input.0, &bytes)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error showing buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "save-buffer",
        description = "Save a tmux paste buffer to a file. Use to persist logs or copy-mode selections for audit/review; writes to the filesystem.",
        annotations(open_world_hint = true)
    )]
    async fn save_buffer(
        &self,
        input: Parameters<SaveBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("save-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let save_path = match tmux::ssh_enabled() {
            Ok(true) => {
                let remote_candidate = match self.policy.remote_buffer_path_candidate(&input.0.path)
                {
                    Ok(path) => path,
                    Err(e) => {
                        return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]))
                    }
                };
                if self.policy.uses_default_buffer_dir() {
                    let dir = crate::security::default_remote_buffer_dir();
                    if let Err(e) = tmux::create_remote_dir(&dir).await {
                        return Ok(CallToolResult::error(vec![Content::text(format!(
                            "remote default buffer path '{dir}' is not accessible: {e}"
                        ))]));
                    }
                }
                let mut canonical_allowed_dirs = Vec::new();
                for dir in self.policy.remote_buffer_allowlist_candidates() {
                    match tmux::canonicalize_remote_path(&dir).await {
                        Ok(path) => canonical_allowed_dirs.push(path),
                        Err(e) => {
                            return Ok(CallToolResult::error(vec![Content::text(format!(
                                "remote allowed buffer path '{dir}' is not accessible: {e}"
                            ))]));
                        }
                    }
                }
                match tmux::canonicalize_remote_path(&remote_candidate).await {
                    Ok(canonical_path) => {
                        match self.policy.resolve_remote_buffer_path(
                            &input.0.path,
                            &canonical_path,
                            &canonical_allowed_dirs,
                        ) {
                            Ok(path) => path,
                            Err(e) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "{e}"
                                ))]));
                            }
                        }
                    }
                    Err(_) => {
                        match tmux::remote_path_is_symlink(&remote_candidate).await {
                            Ok(true) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "remote buffer path '{remote_candidate}' is not accessible"
                                ))]));
                            }
                            Ok(false) => {}
                            Err(e) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "remote buffer path '{remote_candidate}' could not be validated: {e}"
                                ))]));
                            }
                        }
                        let (parent, filename) = match self
                            .policy
                            .remote_buffer_destination_path_candidate(&input.0.path)
                        {
                            Ok(parts) => parts,
                            Err(e) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "{e}"
                                ))]));
                            }
                        };
                        let canonical_parent = match tmux::canonicalize_remote_path(&parent).await {
                            Ok(path) => path,
                            Err(e) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "remote buffer path parent '{parent}' is not accessible: {e}"
                                ))]));
                            }
                        };
                        match self.policy.resolve_remote_buffer_destination_path(
                            &input.0.path,
                            &canonical_parent,
                            &filename,
                            &canonical_allowed_dirs,
                        ) {
                            Ok(path) => path,
                            Err(e) => {
                                return Ok(CallToolResult::error(vec![Content::text(format!(
                                    "{e}"
                                ))]));
                            }
                        }
                    }
                }
            }
            Ok(false) => match self
                .policy
                .resolve_local_buffer_destination_path(&input.0.path)
            {
                Ok(path) => path,
                Err(e) => return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))])),
            },
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))])),
        };
        match tmux::save_buffer(&input.0.name, &save_path, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Buffer {} saved to {}",
                input.0.name, input.0.path
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error saving buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "load-buffer",
        description = "Load a nonempty file into a tmux paste buffer for search or inspection. An empty file leaves the buffer unchanged and returns an error.",
        annotations(open_world_hint = true)
    )]
    async fn load_buffer(
        &self,
        input: Parameters<LoadBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("load-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let load_path = match tmux::ssh_enabled() {
            Ok(true) => {
                let remote_candidate = match self.policy.remote_buffer_path_candidate(&input.0.path)
                {
                    Ok(path) => path,
                    Err(e) => {
                        return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]))
                    }
                };
                let canonical_path = match tmux::canonicalize_remote_path(&remote_candidate).await {
                    Ok(path) => path,
                    Err(e) => {
                        return Ok(CallToolResult::error(vec![Content::text(format!(
                            "remote buffer path '{remote_candidate}' is not accessible: {e}"
                        ))]));
                    }
                };
                let mut canonical_allowed_dirs = Vec::new();
                for dir in self.policy.remote_buffer_allowlist_candidates() {
                    match tmux::canonicalize_remote_path(&dir).await {
                        Ok(path) => canonical_allowed_dirs.push(path),
                        Err(e) => {
                            return Ok(CallToolResult::error(vec![Content::text(format!(
                                "remote allowed buffer path '{dir}' is not accessible: {e}"
                            ))]));
                        }
                    }
                }
                match self.policy.resolve_remote_buffer_path(
                    &input.0.path,
                    &canonical_path,
                    &canonical_allowed_dirs,
                ) {
                    Ok(path) => path,
                    Err(e) => {
                        return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]))
                    }
                }
            }
            Ok(false) => match self.policy.resolve_local_buffer_path(&input.0.path) {
                Ok(path) => path,
                Err(e) => return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))])),
            },
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))])),
        };
        match tmux::load_buffer(&input.0.name, &load_path, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Buffer {} loaded from {}",
                input.0.name, input.0.path
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error loading buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "delete-buffer",
        description = "Delete a tmux paste buffer by name. Use to clean up sensitive data or reduce clutter after exporting.",
        annotations(destructive_hint = true)
    )]
    async fn delete_buffer(
        &self,
        input: Parameters<DeleteBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("delete-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::delete_buffer(&input.0.name, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!("Buffer {} deleted", input.0.name))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error deleting buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "set-buffer",
        description = "Create or replace a tmux paste buffer with nonempty UTF-8 content. Use delete-buffer to remove it.",
        annotations(destructive_hint = true, idempotent_hint = true)
    )]
    async fn set_buffer(
        &self,
        input: Parameters<SetBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("set-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_command(&input.0.content) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::set_buffer(&input.0.name, &input.0.content, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!("Buffer {} set", input.0.name))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error setting buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "append-buffer",
        description = "Append UTF-8 content to an existing tmux paste buffer.",
        annotations(destructive_hint = true)
    )]
    async fn append_buffer(
        &self,
        input: Parameters<AppendBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("append-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_command(&input.0.content) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::append_buffer(&input.0.name, &input.0.content, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!("Buffer {} appended", input.0.name))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error appending buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "rename-buffer",
        description = "Rename a tmux paste buffer. Replaces any existing destination buffer. Renaming to the same name leaves the buffer unchanged.",
        annotations(destructive_hint = true)
    )]
    async fn rename_buffer(
        &self,
        input: Parameters<RenameBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("rename-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        match tmux::rename_buffer(&input.0.from, &input.0.to, socket.as_deref()).await {
            Ok(()) => Ok(results::ack(format!(
                "Buffer {} renamed to {}",
                input.0.from, input.0.to
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error renaming buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "search-buffer",
        description = "Search UTF-8 buffers for a query (literal/regex, optional fuzzy) with structured match metadata; offsets are byte-based; use resumeFromOffset when truncatedBuffers is returned; fuzzy matching skips very long lines.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<BufferSearchOutput>()
    )]
    async fn search_buffer(
        &self,
        input: Parameters<SearchBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("search-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let include_similarity = input.0.include_similarity.unwrap_or(false);
        let fuzzy_match = input.0.fuzzy_match.unwrap_or(false);
        let buffers = if let Some(buffer) = input.0.buffer.as_deref() {
            Some(vec![buffer.to_string()])
        } else {
            input.0.buffers.clone()
        };
        match tmux::search_buffers(
            buffers,
            &input.0.query,
            input.0.mode,
            input.0.context_bytes,
            input.0.max_matches,
            input.0.max_scan_bytes,
            include_similarity,
            fuzzy_match,
            input.0.similarity_threshold,
            input.0.resume_from_offset,
            self.search.streaming_threshold_bytes,
            socket.as_deref(),
        )
        .await
        {
            Ok(output) => Ok(structured_output(&output)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error searching buffers: {e}"
            ))])),
        }
    }

    #[tool(
        name = "subsearch-buffer",
        description = "Search around a prior UTF-8 buffer match (literal/regex, optional fuzzy). All offsets, including resumeFromOffset, are absolute byte offsets in the buffer. Fuzzy matching skips very long lines.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<BufferSearchOutput>()
    )]
    async fn subsearch_buffer(
        &self,
        input: Parameters<SubsearchBufferInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("subsearch-buffer") {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(input.0.socket.as_deref());
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let include_similarity = input.0.include_similarity.unwrap_or(false);
        let fuzzy_match = input.0.fuzzy_match.unwrap_or(false);
        let buffer = input
            .0
            .buffer
            .as_deref()
            .or(input.0.anchor.buffer.as_deref());
        let Some(buffer) = buffer else {
            return Ok(CallToolResult::error(vec![Content::text(
                "Missing buffer name. Provide top-level 'buffer' or anchor.buffer.".to_string(),
            )]));
        };

        match tmux::subsearch_buffer(
            buffer,
            input.0.anchor.offset_bytes,
            input.0.anchor.match_len,
            input.0.context_bytes,
            input.0.resume_from_offset,
            &input.0.query,
            input.0.mode,
            input.0.max_matches,
            include_similarity,
            fuzzy_match,
            input.0.similarity_threshold,
            self.search.streaming_threshold_bytes,
            socket.as_deref(),
        )
        .await
        {
            Ok(output) => Ok(structured_output(&output)),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error subsearching buffer: {e}"
            ))])),
        }
    }

    #[tool(
        name = "create-session",
        description = "Create a new tmux session with the given name. Use to start an isolated workspace for an agent task, then create-window or use the default window.",
        annotations(read_only_hint = false, destructive_hint = false),
        output_schema = rmcp::handler::server::common::schema_for_output::<Session>()
    )]
    async fn create_session(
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
    async fn create_window(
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
    async fn split_pane(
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
    async fn kill_session(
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
        match tmux::kill_session(&input.0.session_id, socket.as_deref()).await {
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
    async fn kill_window(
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
        match tmux::kill_window(&input.0.window_id, socket.as_deref()).await {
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
    async fn kill_pane(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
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
        match tmux::kill_pane(&input.0.pane_id, socket.as_deref()).await {
            Ok(()) => {
                self.tracker
                    .purge_pane(&input.0.pane_id, socket.as_deref())
                    .await;
                Ok(results::ack(format!(
                    "Pane {} has been killed",
                    input.0.pane_id
                )))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error killing pane: {e}"
            ))])),
        }
    }

    // Feature candidate tools
    #[tool(
        name = "get-current-session",
        description = "Get the tmux session this server is running in. Use to anchor actions when the agent is attached to a session and you want to avoid targeting the wrong session.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Session>()
    )]
    async fn get_current_session(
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
    async fn rename_session(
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
    async fn rename_window(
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
    async fn rename_pane(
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
    async fn move_window(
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
    async fn select_window(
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
    async fn select_pane(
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
    async fn resize_pane(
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
    async fn zoom_pane(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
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
    async fn select_layout(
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
    async fn join_pane(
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
    async fn break_pane(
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
    async fn swap_pane(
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
    async fn set_synchronize_panes(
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
    async fn detach_client(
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

#[cfg(feature = "interactive")]
#[tool_router(router = interactive_tool_router)]
impl TmuxMcpServer {
    // Dedicated terminal interaction tools
    #[tool(
        name = "send-keys",
        description = "Send keystrokes to a pane. Use for interactive programs; prefer execute-command for shell commands.",
        annotations(open_world_hint = true)
    )]
    async fn send_keys(
        &self,
        input: Parameters<SendKeysInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("send-keys") {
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
        let literal = input.0.literal.unwrap_or(false);
        if let Err(e) = self.policy.check_command(&input.0.keys) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let lease = match self
            .tracker
            .interactive_input(&input.0.pane_id, socket.as_deref())
            .await
        {
            Ok(lease) => lease,
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(e.to_string())])),
        };
        let send = async |keys: &str, literal| {
            tmux::send_keys_checked(&input.0.pane_id, keys, literal, socket.as_deref(), || {
                lease.recheck()
            })
            .await
        };
        let repeat_count = input.0.repeat.unwrap_or(1).max(1);
        for _ in 0..repeat_count {
            if let Some(delay) = input.0.delay_ms.filter(|ms| literal && *ms > 0) {
                for ch in input.0.keys.chars() {
                    if let Err(e) = send(&ch.to_string(), true).await {
                        return Ok(CallToolResult::error(vec![Content::text(format!(
                            "Error sending keys: {e}"
                        ))]));
                    }
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            } else {
                if let Err(e) = send(&input.0.keys, literal).await {
                    return Ok(CallToolResult::error(vec![Content::text(format!(
                        "Error sending keys: {e}"
                    ))]));
                }
                if let Some(delay) = input.0.delay_ms.filter(|ms| *ms > 0) {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            if input.0.enter.unwrap_or(false) {
                if let Err(e) = send("Enter", false).await {
                    return Ok(CallToolResult::error(vec![Content::text(format!(
                        "Error sending Enter: {e}"
                    ))]));
                }
            }
        }
        Ok(results::ack(format!(
            "Keys sent to pane {}",
            input.0.pane_id
        )))
    }

    #[tool(
        name = "send-hex",
        description = "Send raw bytes to a pane as whitespace-separated hex tokens via tmux send-keys -H. Rejects line-editing controls (BS/NAK/ETB/DEL) that can rewrite prior filtered input; use send-backspace for intentional edits.",
        annotations(open_world_hint = true)
    )]
    async fn send_hex(&self, input: Parameters<SendHexInput>) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("send-hex") {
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
        let tokens = match tmux::parse_hex_tokens(&input.0.hex) {
            Ok(t) => t,
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))])),
        };
        let decoded: Vec<u8> = tokens
            .iter()
            .map(|t| u8::from_str_radix(t, 16).expect("normalized hex"))
            .collect();
        if let Some(&b) = decoded
            .iter()
            .find(|&&b| matches!(b, 0x08 | 0x15 | 0x17 | 0x7f))
        {
            return Ok(CallToolResult::error(vec![Content::text(format!(
                "send-hex rejects line-editing control byte {b:#04x}; use send-backspace instead"
            ))]));
        }
        if let Err(e) = self
            .policy
            .check_command(&String::from_utf8_lossy(&decoded))
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let lease = match self
            .tracker
            .interactive_input(&input.0.pane_id, socket.as_deref())
            .await
        {
            Ok(lease) => lease,
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(e.to_string())])),
        };
        match tmux::send_hex_checked(&input.0.pane_id, &tokens, socket.as_deref(), || {
            lease.recheck()
        })
        .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Hex bytes sent to pane {}",
                input.0.pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error sending hex: {e}"
            ))])),
        }
    }

    #[tool(
        name = "paste-text",
        description = "Paste UTF-8 text into a pane via tmux bracketed paste.",
        annotations(open_world_hint = true)
    )]
    async fn paste_text(
        &self,
        input: Parameters<PasteTextInput>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool("paste-text") {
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
        if let Err(e) = self.policy.check_command(&input.0.content) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let lease = match self
            .tracker
            .interactive_input(&input.0.pane_id, socket.as_deref())
            .await
        {
            Ok(lease) => lease,
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(e.to_string())])),
        };
        match tmux::paste_text_checked(
            &input.0.pane_id,
            &input.0.content,
            socket.as_deref(),
            lease.recheck(),
        )
        .await
        {
            Ok(()) => Ok(results::ack(format!(
                "Pasted text into pane {}",
                input.0.pane_id
            ))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error pasting text: {e}"
            ))])),
        }
    }
}

#[cfg(feature = "special-keys")]
#[tool_router(router = special_keys_tool_router)]
impl TmuxMcpServer {
    #[tool(
        name = "send-cancel",
        description = "Send Ctrl+C to interrupt the current process in a pane. Use to stop a stuck command or to abort a prompt during interactive workflows.",
        annotations(open_world_hint = true)
    )]
    async fn send_cancel(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "C-c",
            "send-cancel",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-eof",
        description = "Send Ctrl+D (EOF) to a pane. Use to end input streams or exit a shell when a prompt is waiting for EOF.",
        annotations(open_world_hint = true)
    )]
    async fn send_eof(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "C-d",
            "send-eof",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-escape",
        description = "Send Escape key to a pane. Use to exit insert mode, cancel dialogs, or return to normal mode when driving TUIs.",
        annotations(open_world_hint = true)
    )]
    async fn send_escape(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Escape",
            "send-escape",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-enter",
        description = "Send Enter key to a pane. Use to confirm prompts after send-keys in interactive flows; for commands prefer execute-command.",
        annotations(open_world_hint = true)
    )]
    async fn send_enter(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Enter",
            "send-enter",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-tab",
        description = "Send Tab key to a pane. Use for shell completion or field navigation when automating prompts or TUIs.",
        annotations(open_world_hint = true)
    )]
    async fn send_tab(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Tab",
            "send-tab",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-backspace",
        description = "Send Backspace key to a pane. Use to correct input while driving prompts or text-based editors.",
        annotations(open_world_hint = true)
    )]
    async fn send_backspace(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "BSpace",
            "send-backspace",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-up",
        description = "Send Up arrow to a pane. Use for shell history recall or menu navigation in interactive programs.",
        annotations(open_world_hint = true)
    )]
    async fn send_up(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(&input.0.pane_id, "Up", "send-up", input.0.socket.as_deref())
            .await
    }

    #[tool(
        name = "send-down",
        description = "Send Down arrow to a pane. Use for shell history navigation or menu movement in interactive programs.",
        annotations(open_world_hint = true)
    )]
    async fn send_down(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Down",
            "send-down",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-left",
        description = "Send Left arrow to a pane. Use for cursor movement while editing input in shells or TUIs.",
        annotations(open_world_hint = true)
    )]
    async fn send_left(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Left",
            "send-left",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-right",
        description = "Send Right arrow to a pane. Use for cursor movement while editing input in shells or TUIs.",
        annotations(open_world_hint = true)
    )]
    async fn send_right(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Right",
            "send-right",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-page-up",
        description = "Send Page Up to a pane. Use to scroll in pagers or log views when inspecting earlier output.",
        annotations(open_world_hint = true)
    )]
    async fn send_page_up(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "PPage",
            "send-page-up",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-page-down",
        description = "Send Page Down to a pane. Use to scroll through pagers or long outputs during inspection.",
        annotations(open_world_hint = true)
    )]
    async fn send_page_down(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "NPage",
            "send-page-down",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-home",
        description = "Send Home key to a pane. Use to jump to start of line or top of a view while driving interactive apps.",
        annotations(open_world_hint = true)
    )]
    async fn send_home(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "Home",
            "send-home",
            input.0.socket.as_deref(),
        )
        .await
    }

    #[tool(
        name = "send-end",
        description = "Send End key to a pane. Use to jump to end of line or bottom of a view while driving interactive apps.",
        annotations(open_world_hint = true)
    )]
    async fn send_end(&self, input: Parameters<PaneIdInput>) -> Result<CallToolResult, McpError> {
        self.send_special_key(
            &input.0.pane_id,
            "End",
            "send-end",
            input.0.socket.as_deref(),
        )
        .await
    }
}

#[cfg(feature = "special-keys")]
impl TmuxMcpServer {
    async fn send_special_key(
        &self,
        pane_id: &str,
        key: &str,
        tool_name: &str,
        socket: Option<&str>,
    ) -> Result<CallToolResult, McpError> {
        if let Err(e) = self.policy.check_tool(tool_name) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let socket = tmux::resolve_socket(socket);
        if let Err(e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self.policy.check_pane(pane_id) {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        if let Err(e) = self
            .enforce_session_for_pane(pane_id, socket.as_deref())
            .await
        {
            return Ok(CallToolResult::error(vec![Content::text(format!("{e}"))]));
        }
        let lease = match self
            .tracker
            .interactive_input(pane_id, socket.as_deref())
            .await
        {
            Ok(lease) => lease,
            Err(e) => return Ok(CallToolResult::error(vec![Content::text(e.to_string())])),
        };
        match tmux::send_keys_checked(pane_id, key, false, socket.as_deref(), || lease.recheck())
            .await
        {
            Ok(()) => Ok(results::ack(format!("{key} sent to pane {pane_id}"))),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Error sending {key}: {e}"
            ))])),
        }
    }
}

mod resources;
#[cfg(test)]
mod tests;
