//! Pair readable tool output with structured MCP results. The router supplies
//! an acknowledgement schema for handlers that return no entity. Command
//! tools and the Pane Inspector define their own result variants and hints.
use super::buffers::ShowBufferInput;
use super::topology::CapturePaneInput;
use super::*;
use rmcp::handler::server::common::schema_for_output;

/// Keep the original terminal text (including whitespace) for text-only clients.
// r[impl tmux.tools.results]
pub(super) fn with_text(value: &impl Serialize, text: &str) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => {
            let mut result = CallToolResult::success(vec![Content::text(text.to_owned())]);
            result.structured_content = Some(json);
            result
        }
        Err(e) => CallToolResult::error(vec![Content::text(format!(
            "Error serializing output: {e}"
        ))]),
    }
}

#[derive(Serialize, JsonSchema)]
struct Acknowledgement {
    ok: bool,
}

pub(super) fn ack(message: String) -> CallToolResult {
    with_text(&Acknowledgement { ok: true }, &message)
}

#[derive(Serialize, JsonSchema)]
pub(super) struct Capture<'a> {
    text: &'a str,
    /// Requested inclusive tmux start row, before tmux clamps or swaps bounds.
    start: i64,
    /// Requested inclusive end row; null means the bottom of the screen.
    end: Option<i32>,
    /// Whether the server discarded part of tmux's response to this range.
    truncated: bool,
}

pub(super) fn capture(input: &CapturePaneInput, text: &str) -> CallToolResult {
    let start = if input.start.is_some() || input.end.is_some() {
        i64::from(input.start.unwrap_or(0))
    } else {
        -i64::from(input.lines.unwrap_or(200))
    };
    // tmux returns only the requested range; it does not report evicted history.
    let capture = Capture {
        text,
        start,
        end: input.end,
        truncated: false,
    };
    // Keep the empty-screen message out of the machine-readable pane text.
    with_text(
        &capture,
        if text.is_empty() {
            "No content captured"
        } else {
            text
        },
    )
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct BufferSlice<'a> {
    text: &'a str,
    offset_bytes: u64,
    max_bytes: u64,
    /// More raw bytes follow this slice, before lossy UTF-8 decoding.
    truncated: bool,
}

pub(super) fn buffer(input: &ShowBufferInput, bytes: &[u8]) -> CallToolResult {
    let offset_bytes = input.offset_bytes.unwrap_or(0);
    let max_bytes = input.max_bytes.unwrap_or(65_536);
    let start = offset_bytes.min(bytes.len() as u64) as usize;
    let end = offset_bytes
        .saturating_add(max_bytes)
        .min(bytes.len() as u64) as usize;
    // Slice before decoding: replacement characters can change byte offsets.
    let text = String::from_utf8_lossy(&bytes[start..end]);
    let slice = BufferSlice {
        text: &text,
        offset_bytes,
        max_bytes,
        truncated: end < bytes.len(),
    };
    with_text(&slice, &text)
}

/// Complete the per-handler hints after combining the feature-specific routers.
pub(super) fn decorate(router: &mut ToolRouter<TmuxMcpServer>) {
    for route in router.map.values_mut() {
        let tool = &mut route.attr;
        let name = tool.name.as_ref();
        if matches!(
            name,
            "execute-command" | "get-command-result" | "cancel-command" | "inspect-pane"
        ) {
            continue;
        }
        let mut title = name.replace('-', " ");
        title[..1].make_ascii_uppercase();
        tool.title = Some(title);
        let hints = tool.annotations.get_or_insert_default();
        let read_only = *hints.read_only_hint.get_or_insert(false);
        hints.idempotent_hint.get_or_insert(read_only);
        hints.destructive_hint.get_or_insert(!read_only);
        // Even read-only tmux calls can reach an SSH host. Socket derivation is pure.
        hints
            .open_world_hint
            .get_or_insert(name != "socket-for-path");
        tool.output_schema
            .get_or_insert_with(schema_for_output::<Acknowledgement>);
    }
}
