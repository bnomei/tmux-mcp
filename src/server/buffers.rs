//! Paste buffers belong to a tmux server, not to an individual pane or session.
//! File transfers resolve paths and allowed directories on the host running
//! tmux. Searches pass absolute byte cursors to the tmux adapter; `protocol`
//! handles request cancellation and progress notifications.
use super::*;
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

#[tool_router(router = buffer_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    #[tool(
        name = "list-buffers",
        description = "List tmux paste buffers as an array. Use before show-buffer, save-buffer or delete-buffer to pick the right buffer and avoid losing data.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<Vec<BufferInfo>>()
    )]
    pub(super) async fn list_buffers(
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
        name = "show-buffer",
        description = "Show a tmux paste buffer (most recent if unnamed). Returns text (lossy if needed), byte bounds and whether more bytes follow.",
        annotations(read_only_hint = true, idempotent_hint = true),
        output_schema = rmcp::handler::server::common::schema_for_output::<results::BufferSlice>()
    )]
    pub(super) async fn show_buffer(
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
    pub(super) async fn save_buffer(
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
                        // A new file has no canonical path. Rule out a dangling
                        // symlink before authorizing the parent and filename.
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
    pub(super) async fn load_buffer(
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
    pub(super) async fn delete_buffer(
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
    pub(super) async fn set_buffer(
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
    pub(super) async fn append_buffer(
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
    pub(super) async fn rename_buffer(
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
    pub(super) async fn search_buffer(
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
    pub(super) async fn subsearch_buffer(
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
}
