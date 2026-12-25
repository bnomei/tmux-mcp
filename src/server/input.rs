//! Interactive input and special keys share a lease on all recipients,
//! including synchronized panes. The lease blocks tracked dispatch until
//! the call returns or is dropped. It cannot freeze tmux topology, so each
//! independent send, including a trailing Enter, rechecks the recipients.
use super::*;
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

#[cfg(feature = "interactive")]
#[tool_router(router = interactive_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    #[tool(
        name = "send-keys",
        description = "Send keystrokes to a pane. Use for interactive programs; prefer execute-command for shell commands.",
        annotations(open_world_hint = true)
    )]
    pub(super) async fn send_keys(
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
    pub(super) async fn send_hex(
        &self,
        input: Parameters<SendHexInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn paste_text(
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
        // Pass the future unpolled so the adapter rechecks after staging the buffer.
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
#[tool_router(router = special_keys_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    #[tool(
        name = "send-cancel",
        description = "Send Ctrl+C to interrupt the current process in a pane. Use to stop a stuck command or to abort a prompt during interactive workflows.",
        annotations(open_world_hint = true)
    )]
    pub(super) async fn send_cancel(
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
    pub(super) async fn send_eof(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_escape(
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
    pub(super) async fn send_enter(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_tab(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_backspace(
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
    pub(super) async fn send_up(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
        self.send_special_key(&input.0.pane_id, "Up", "send-up", input.0.socket.as_deref())
            .await
    }

    #[tool(
        name = "send-down",
        description = "Send Down arrow to a pane. Use for shell history navigation or menu movement in interactive programs.",
        annotations(open_world_hint = true)
    )]
    pub(super) async fn send_down(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_left(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_right(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_page_up(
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
    pub(super) async fn send_page_down(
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
    pub(super) async fn send_home(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    pub(super) async fn send_end(
        &self,
        input: Parameters<PaneIdInput>,
    ) -> Result<CallToolResult, McpError> {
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
    // Authorize the named tool, not the underlying tmux send-keys operation.
    // In particular, send-cancel types Ctrl+C; it does not cancel by command ID.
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
