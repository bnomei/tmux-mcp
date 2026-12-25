//! Adapter contract tests compare policy-filtered discovery with direct calls
//! and resource reads, using a tmux stub for controlled target changes.
use super::buffers::*;
#[cfg(feature = "interactive")]
use super::input::*;
use super::topology::*;
use super::*;
use crate::commands::CommandSpec;
use crate::test_support::TmuxStub;

// Keep buffer policy tests self-contained; the optional copyrighted search
// corpus is intentionally not required for CI compilation or execution.
const BUFFER_FILE_TEST_CONTENT: &str = "tmux-mcp buffer policy test payload\n";
use crate::types::ShellType;
use crate::types::{Pane, Session, Window};
use rmcp::model::{NumberOrString, ReadResourceRequestParams, ResourceContents};
use rmcp::service::{self, RequestContext, RoleServer};
use rmcp::ServerHandler;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Write;
use tempfile::NamedTempFile;
use tokio::io::duplex;

fn stage_default_buffer_file(name: &str, contents: &str) {
    let dir = crate::security::default_buffer_dir();
    std::fs::create_dir_all(&dir).expect("create default buffer dir");
    std::fs::write(dir.join(name), contents).expect("write buffer file");
}

fn remove_default_buffer_file(name: &str) {
    let path = crate::security::default_buffer_dir().join(name);
    let _ = std::fs::remove_file(path);
}

fn policy_from_toml(contents: &str) -> SecurityPolicy {
    let mut file = NamedTempFile::new().expect("create temp config");
    file.write_all(contents.as_bytes()).expect("write config");
    SecurityPolicy::load(file.path()).expect("load policy")
}

fn server_with_policy(contents: &str) -> TmuxMcpServer {
    let policy = policy_from_toml(contents);
    let tracker = CommandTracker::new(ShellType::Bash);
    TmuxMcpServer::new(tracker, policy)
}

fn server_default() -> TmuxMcpServer {
    TmuxMcpServer::new(
        CommandTracker::new(ShellType::Bash),
        SecurityPolicy::default(),
    )
}

fn first_text(result: &CallToolResult) -> String {
    result
        .content
        .first()
        .and_then(Content::as_text)
        .map(|text| text.text.clone())
        .unwrap_or_default()
}

fn completed_read(
    response: &rmcp::model::ReadResourceResponse,
) -> &rmcp::model::ReadResourceResult {
    match response {
        rmcp::model::ReadResourceResponse::Complete(result) => result,
        _ => panic!("expected complete resource read"),
    }
}

fn first_text_resource(contents: &[ResourceContents]) -> &str {
    for content in contents {
        if let ResourceContents::TextResourceContents { text, .. } = content {
            return text;
        }
    }
    ""
}

fn resource_template_uris(server: &TmuxMcpServer) -> BTreeSet<String> {
    server
        .policy_filtered_resource_templates()
        .into_iter()
        .map(|template| template.uri_template)
        .collect()
}

fn resource_uris(resources: &[Resource]) -> BTreeSet<String> {
    resources
        .iter()
        .map(|resource| resource.uri.clone())
        .collect()
}

async fn read_resource_text(server: &TmuxMcpServer, uri: &str) -> String {
    let (context, _client_transport, _running) = context_for_server(server);
    let result = server
        .read_resource(
            read_resource_request!(uri: uri.to_string(), meta: None),
            context,
        )
        .await
        .expect("read resource");
    first_text_resource(&completed_read(&result).contents).to_string()
}

fn tool_names(server: &TmuxMcpServer) -> BTreeSet<String> {
    server
        .router
        .list_all()
        .into_iter()
        .map(|tool| tool.name.into_owned())
        .collect()
}

fn context_for_server(
    server: &TmuxMcpServer,
) -> (
    RequestContext<RoleServer>,
    tokio::io::DuplexStream,
    service::RunningService<RoleServer, TmuxMcpServer>,
) {
    let (server_transport, client_transport) = duplex(1024);
    let running = service::serve_directly(server.clone(), server_transport, None);
    let context = RequestContext::new(NumberOrString::Number(1), running.peer().clone());
    (context, client_transport, running)
}

#[tokio::test]
// r[verify tmux.tools.results]
async fn non_command_tool_contracts() {
    let server = server_default();
    for tool in server.router.list_all() {
        let name = tool.name.as_ref();
        if matches!(
            name,
            "execute-command" | "get-command-result" | "cancel-command" | "inspect-pane"
        ) {
            continue;
        }
        assert!(tool.title.is_some(), "{name}");
        let schema = tool.output_schema.expect("output schema");
        assert_eq!(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{name}"
        );
        let hints = tool.annotations.unwrap();
        let read_only = name.starts_with("list-")
            || matches!(
                name,
                "socket-for-path"
                    | "find-session"
                    | "capture-pane"
                    | "show-buffer"
                    | "search-buffer"
                    | "subsearch-buffer"
                    | "get-current-session"
            );
        assert_eq!(hints.read_only_hint, Some(read_only), "{name}");
        assert_eq!(
            hints.open_world_hint,
            Some(name != "socket-for-path"),
            "{name}"
        );
        assert!(
            hints.destructive_hint.is_some() && hints.idempotent_hint.is_some(),
            "{name}"
        );
        if name.starts_with("list-") {
            assert_eq!(schema["type"], "array", "{name}");
        } else if name.starts_with("send-")
            || matches!(
                name,
                "paste-text" | "zoom-pane" | "append-buffer" | "kill-pane"
            )
        {
            assert_eq!(schema["properties"]["ok"]["type"], "boolean", "{name}");
            assert_eq!(hints.idempotent_hint, Some(false), "{name}");
            assert_eq!(hints.destructive_hint, Some(true), "{name}");
        }
    }
}

#[tokio::test]
async fn list_sessions_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_list = false\n");

    let result = server
        .list_sessions(Parameters(SocketInput { socket: None }))
        .await
        .expect("list sessions");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("list-sessions"));
}

#[tokio::test]
async fn session_discovery_respects_allowed_sessions() {
    let _stub = TmuxStub::new();
    let server = server_with_policy("[security]\nallowed_sessions = [\"%1\"]\n");

    let result = server
        .list_sessions(Parameters(SocketInput { socket: None }))
        .await
        .expect("list sessions");
    assert_eq!(result.is_error, Some(false));

    assert!(!first_text(&result).contains("beta"));
    assert!(!first_text(&result).contains("%2"));
    let sessions: Vec<Session> =
        serde_json::from_value(result.structured_content.unwrap()).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, "%1");
    assert_eq!(sessions[0].name, "alpha");

    let result = server
        .find_session(Parameters(FindSessionInput {
            name: "beta".into(),
            socket: None,
        }))
        .await
        .expect("find session");
    assert_eq!(result.is_error, Some(true));
    assert!(result.structured_content.is_none());
    assert!(first_text(&result).contains("session '%2' is not in allowed sessions list"));
}

#[tokio::test]
async fn list_clients_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .list_clients(Parameters(SocketInput { socket: None }))
        .await
        .expect("list clients");

    assert_eq!(result.is_error, Some(false));
    let clients: Vec<ClientInfo> =
        serde_json::from_value(result.structured_content.unwrap()).unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].tty, "/dev/ttys000");
    assert_eq!(clients[0].name, "client0");
    assert_eq!(clients[0].session_name, "alpha");
    assert_eq!(clients[0].pid, Some(123));
    assert!(clients[0].attached);
}

#[tokio::test]
async fn list_buffers_and_show_buffer_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .list_buffers(Parameters(SocketInput { socket: None }))
        .await
        .expect("list buffers");

    assert_eq!(result.is_error, Some(false));
    let buffers: Vec<BufferInfo> =
        serde_json::from_value(result.structured_content.unwrap()).unwrap();
    assert_eq!(buffers.len(), 1);
    assert_eq!(buffers[0].name, "buffer0");
    assert_eq!(buffers[0].size, 10);
    assert_eq!(buffers[0].created, Some(1700000000));

    let result = server
        .show_buffer(Parameters(ShowBufferInput {
            name: None,
            offset_bytes: None,
            max_bytes: None,
            socket: None,
        }))
        .await
        .expect("show buffer");

    assert_eq!(result.is_error, Some(false));
    assert_eq!(first_text(&result), "stub-buffer");
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({
            "text": "stub-buffer", "offsetBytes": 0, "maxBytes": 65536, "truncated": false
        }))
    );
    let slice = server
        .show_buffer(Parameters(ShowBufferInput {
            name: None,
            offset_bytes: Some(5),
            max_bytes: Some(3),
            socket: None,
        }))
        .await
        .unwrap();
    assert_eq!(
        slice.structured_content,
        Some(serde_json::json!({
            "text": "buf", "offsetBytes": 5, "maxBytes": 3, "truncated": true
        }))
    );
}

#[tokio::test]
async fn buffer_file_operations_allowed_by_capture_policy() {
    let _stub = TmuxStub::new();
    let server = server_with_policy("[security]\nallow_capture = true\n");
    stage_default_buffer_file("buffer-input.txt", BUFFER_FILE_TEST_CONTENT);
    remove_default_buffer_file("buffer.txt");

    let result = server
        .load_buffer(Parameters(LoadBufferInput {
            name: "buffer0".into(),
            path: "buffer-input.txt".into(),
            socket: None,
        }))
        .await
        .expect("load buffer");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("loaded"));

    let result = server
        .save_buffer(Parameters(SaveBufferInput {
            name: "buffer0".into(),
            path: "buffer.txt".into(),
            socket: None,
        }))
        .await
        .expect("save buffer");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("saved"));
}

#[tokio::test]
async fn load_buffer_rejects_absolute_path_by_default_policy() {
    let server =
        server_with_policy("[security]\nallow_capture = true\nallowed_sessions = [\"%1\"]\n");

    let result = server
        .load_buffer(Parameters(LoadBufferInput {
            name: "exfil".into(),
            path: "/etc/passwd".into(),
            socket: None,
        }))
        .await
        .expect("load buffer");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("policy denied"));
    assert!(first_text(&result).contains("must be relative"));
}

#[tokio::test]
async fn buffer_file_operations_denied_by_capture_policy() {
    let server = server_with_policy("[security]\nallow_capture = false\n");

    let result = server
        .load_buffer(Parameters(LoadBufferInput {
            name: "buffer0".into(),
            path: "buffer-input.txt".into(),
            socket: None,
        }))
        .await
        .expect("load buffer");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("not allowed by security policy"));

    let result = server
        .save_buffer(Parameters(SaveBufferInput {
            name: "buffer0".into(),
            path: "buffer.txt".into(),
            socket: None,
        }))
        .await
        .expect("save buffer");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("not allowed by security policy"));
}

#[tokio::test]
async fn save_buffer_rejects_absolute_path_by_default_policy() {
    let server =
        server_with_policy("[security]\nallow_capture = true\nallowed_sessions = [\"%1\"]\n");

    let result = server
        .save_buffer(Parameters(SaveBufferInput {
            name: "exfil".into(),
            path: "/tmp/evil.sh".into(),
            socket: None,
        }))
        .await
        .expect("save buffer");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("policy denied"));
    assert!(first_text(&result).contains("must be relative"));
}

#[tokio::test]
async fn save_delete_and_detach_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    stage_default_buffer_file("buffer-input.txt", BUFFER_FILE_TEST_CONTENT);
    remove_default_buffer_file("buffer.txt");

    let result = server
        .load_buffer(Parameters(LoadBufferInput {
            name: "buffer0".into(),
            path: "buffer-input.txt".into(),
            socket: None,
        }))
        .await
        .expect("load buffer");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("loaded"));

    let result = server
        .save_buffer(Parameters(SaveBufferInput {
            name: "buffer0".into(),
            path: "buffer.txt".into(),
            socket: None,
        }))
        .await
        .expect("save buffer");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("saved"));

    let result = server
        .delete_buffer(Parameters(DeleteBufferInput {
            name: "buffer0".into(),
            socket: None,
        }))
        .await
        .expect("delete buffer");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("deleted"));

    let result = server
        .detach_client(Parameters(DetachClientInput {
            client_tty: "/dev/ttys000".into(),
            socket: None,
        }))
        .await
        .expect("detach client");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("detached"));
}

#[test]
fn subsearch_input_accepts_snake_case_and_anchor_buffer() {
    let json = r#"{
            "anchor": {"buffer": "buf0", "offset_bytes": 12, "match_len": 8},
            "context_bytes": 200,
            "query": "baseball",
            "mode": "literal"
        }"#;
    let input: SubsearchBufferInput = serde_json::from_str(json).expect("parse input");
    assert_eq!(input.buffer, None);
    assert_eq!(input.anchor.buffer.as_deref(), Some("buf0"));
    assert_eq!(input.anchor.offset_bytes, 12);
    assert_eq!(input.anchor.match_len, 8);
    assert_eq!(input.context_bytes, 200);
}

#[test]
fn search_input_accepts_single_buffer_alias() {
    let json = r#"{
            "buffer": "oldman",
            "query": "the boy",
            "mode": "literal"
        }"#;
    let input: SearchBufferInput = serde_json::from_str(json).expect("parse input");
    assert_eq!(input.buffer.as_deref(), Some("oldman"));
    assert!(input.buffers.is_none());
}

#[tokio::test]
async fn resize_pane_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .resize_pane(Parameters(ResizePaneInput {
            pane_id: "%1".into(),
            direction: None,
            amount: None,
            width: Some(120),
            height: Some(40),
            socket: None,
        }))
        .await
        .expect("resize pane");

    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("resized"));
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({"ok": true}))
    );
}

#[tokio::test]
async fn zoom_and_layout_and_pane_moves_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .zoom_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("zoom pane");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("zoom toggled"));

    let result = server
        .select_layout(Parameters(SelectLayoutInput {
            window_id: "@1".into(),
            layout: "tiled".into(),
            socket: None,
        }))
        .await
        .expect("select layout");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("layout set"));

    let result = server
        .join_pane(Parameters(JoinPaneInput {
            source_pane_id: "%1".into(),
            target_pane_id: "%2".into(),
            socket: None,
        }))
        .await
        .expect("join pane");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("joined"));

    let result = server
        .swap_pane(Parameters(SwapPaneInput {
            source_pane_id: "%1".into(),
            target_pane_id: "%2".into(),
            socket: None,
        }))
        .await
        .expect("swap pane");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("swapped"));
}

#[tokio::test]
async fn select_layout_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "select-layout");
    stub.set_var("TMUX_STUB_ERROR_MSG", "layout-fail");
    let server = server_default();

    let result = server
        .select_layout(Parameters(SelectLayoutInput {
            window_id: "@1".into(),
            layout: "tiled".into(),
            socket: None,
        }))
        .await
        .expect("select layout");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("layout-fail"));
}

#[tokio::test]
async fn resize_pane_invalid_direction() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .resize_pane(Parameters(ResizePaneInput {
            pane_id: "%1".into(),
            direction: Some("diagonal".into()),
            amount: Some(5),
            width: None,
            height: None,
            socket: None,
        }))
        .await
        .expect("resize pane");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("unknown resize direction"));
}

#[tokio::test]
async fn break_pane_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .break_pane(Parameters(BreakPaneInput {
            pane_id: "%1".into(),
            name: Some("breakout".into()),
            socket: None,
        }))
        .await
        .expect("break pane");

    assert_eq!(result.is_error, Some(false));
    let window: Window = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(window.id, "@9");
    assert_eq!(window.name, "broken");
    assert_eq!(window.session_id, "%1");
}

#[tokio::test]
async fn capture_pane_denied_by_policy() {
    let server = server_with_policy("[security]\nallowed_panes = []\n");
    let input = Parameters(CapturePaneInput {
        pane_id: "%1".into(),
        lines: None,
        colors: None,
        start: None,
        end: None,
        join: None,
        socket: None,
    });

    let result = server.capture_pane(input).await.expect("capture pane");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("allowed panes"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_send_keys = false\n");
    let input = Parameters(SendKeysInput {
        pane_id: "%1".into(),
        keys: "hello".into(),
        literal: None,
        enter: None,
        repeat: None,
        delay_ms: None,
        socket: None,
    });

    let result = server.send_keys(input).await.expect("send keys");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("send-keys"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_hex_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_send_keys = false\n");
    let input = Parameters(SendHexInput {
        pane_id: "%1".into(),
        hex: "1b 5b 31 33 3b 32 75".into(),
        socket: None,
    });

    let result = server.send_hex(input).await.expect("send hex");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("send-hex"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_hex_rejects_invalid_token() {
    let server = server_with_policy("[security]\nenabled = false\n");
    let input = Parameters(SendHexInput {
        pane_id: "%1".into(),
        hex: "1b zz".into(),
        socket: None,
    });

    let result = server.send_hex(input).await.expect("send hex");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("invalid hex"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_hex_rejects_line_editing_controls() {
    let server = server_with_policy("[security]\nenabled = false\n");
    let input = Parameters(SendHexInput {
        pane_id: "%1".into(),
        // rx\b m -rf / would become rm -rf / after backspace
        hex: "72 78 08 6d 20 2d 72 66 20 2f 0d".into(),
        socket: None,
    });

    let result = server.send_hex(input).await.expect("send hex");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("line-editing control byte"));
}

#[cfg(feature = "special-keys")]
#[tokio::test]
async fn send_cancel_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_send_keys = false\n");
    let input = Parameters(PaneIdInput {
        pane_id: "%1".into(),
        socket: None,
    });

    let result = server.send_cancel(input).await.expect("send cancel");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("send-cancel"));
}

#[tokio::test]
async fn get_info_exposes_tools_and_resources() {
    let server = server_default();
    let info = server.get_info();

    assert!(info.capabilities.tools.is_some());
    assert!(info.capabilities.resources.is_some());
}

#[tokio::test]
async fn socket_for_path_normalizes_and_hashes() {
    let server = server_default();
    let result = server
        .socket_for_path(Parameters(SocketForPathInput {
            path: "/Users/example/project/".into(),
        }))
        .await
        .expect("socket-for-path");
    assert_eq!(result.is_error, Some(false));
    let first = first_text(&result).to_string();
    assert_eq!(
        result.structured_content,
        Some(Value::String(first.clone()))
    );
    assert!(first.starts_with("/tmp/"));
    assert!(first.ends_with(".sock"));

    let result = server
        .socket_for_path(Parameters(SocketForPathInput {
            path: "/Users/example/project".into(),
        }))
        .await
        .expect("socket-for-path");
    let second = first_text(&result).to_string();
    assert_eq!(first, second);
}

#[tokio::test]
async fn socket_for_path_requires_path() {
    let server = server_default();
    let result = server
        .socket_for_path(Parameters(SocketForPathInput { path: "  ".into() }))
        .await
        .expect("socket-for-path");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("path is required"));
}

#[tokio::test]
async fn list_resource_templates_respect_policy() {
    let server = server_default();
    let (context, _client_transport, _running) = context_for_server(&server);

    let result = server
        .list_resource_templates(None, context)
        .await
        .expect("list resource templates");

    assert_eq!(result.resource_templates.len(), 8);

    let server = server_with_policy("[security]\nallow_capture = false\nallow_list = false\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resource_templates(None, context)
        .await
        .expect("list resource templates");
    let templates = result
        .resource_templates
        .iter()
        .map(|template| template.uri_template.as_str())
        .collect::<BTreeSet<_>>();

    assert!(templates.contains("tmux://server/info"));
    assert!(!templates.contains("tmux://command/{commandId}/result"));
    assert!(!templates.contains("tmux://pane/{paneId}"));
    assert!(!templates.contains("tmux://pane/{paneId}/info"));
    assert!(!templates.contains("tmux://pane/{paneId}/tail/{lines}"));
    assert!(!templates.contains("tmux://pane/{paneId}/tail/{lines}/ansi"));
    assert!(!templates.contains("tmux://window/{windowId}/info"));
    assert!(!templates.contains("tmux://session/{sessionId}/tree"));
    assert!(!templates.contains("tmux://clients"));

    let server = server_with_policy("[security]\nallowed_sockets = [\"/tmp/not-default.sock\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resource_templates(None, context)
        .await
        .expect("list resource templates");

    assert!(result.resource_templates.is_empty());
}

#[tokio::test]
async fn resource_template_capability_matrix_handles_composite_tool_filters() {
    let deny_windows =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-windows\"]\n");
    let templates = resource_template_uris(&deny_windows);
    assert!(!templates.contains("tmux://window/{windowId}/info"));
    assert!(!templates.contains("tmux://session/{sessionId}/tree"));
    assert!(templates.contains("tmux://pane/{paneId}"));
    assert!(templates.contains("tmux://clients"));
    assert!(!templates.contains("tmux://command/{commandId}/result"));

    let deny_panes =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-panes\"]\n");
    let templates = resource_template_uris(&deny_panes);
    assert!(templates.contains("tmux://window/{windowId}/info"));
    assert!(!templates.contains("tmux://session/{sessionId}/tree"));
    assert!(templates.contains("tmux://pane/{paneId}"));

    let deny_capture =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"capture-pane\"]\n");
    let templates = resource_template_uris(&deny_capture);
    assert!(!templates.iter().any(|uri| uri.starts_with("tmux://pane/")));
    assert!(templates.contains("tmux://window/{windowId}/info"));
    assert!(templates.contains("tmux://session/{sessionId}/tree"));

    let deny_clients_and_commands = server_with_policy(
        "[security.tools]\nmode = \"deny\"\nitems = [\"list-clients\", \"get-command-result\"]\n",
    );
    let templates = resource_template_uris(&deny_clients_and_commands);
    assert!(!templates.contains("tmux://clients"));
    assert!(!templates.contains("tmux://command/{commandId}/result"));

    let topology_only = server_with_policy(
            "[security.tools]\nmode = \"allow\"\nitems = [\"list-sessions\", \"list-windows\", \"list-panes\"]\n",
        );
    let templates = resource_template_uris(&topology_only);
    assert_eq!(
        templates,
        BTreeSet::from([
            "tmux://server/info".to_string(),
            "tmux://session/{sessionId}/tree".to_string(),
            "tmux://window/{windowId}/info".to_string(),
        ])
    );
}

#[tokio::test]
async fn read_window_info_respects_allowed_panes() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_LIST_PANES", "%99\tdisallowed\t1");
    stub.set_var(
        "TMUX_STUB_WINDOW_INFO_OUTPUT",
        "@2\tsecond\t%1\t0\tlayout\t1\t80\t24\t0\t%99",
    );
    let server = server_with_policy("[security]\nallowed_panes = [\"%1\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);

    let result = server
        .read_resource(
            read_resource_request!(uri: "tmux://window/@2/info".to_string(), meta: None),
            context,
        )
        .await
        .expect("read window info resource");

    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Access denied"));
    assert!(text.contains("allowed panes"));
    assert!(!text.contains("%99"));
    assert!(!text.contains("active_pane_id"));
}

#[tokio::test]
async fn resource_reads_enforce_composite_capability_matrix() {
    let _stub = TmuxStub::new();

    let deny_windows =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-windows\"]\n");
    let text = read_resource_text(&deny_windows, "tmux://window/@1/info").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("list-windows"));
    let text = read_resource_text(&deny_windows, "tmux://session/%1/tree").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("list-windows"));

    let deny_panes =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-panes\"]\n");
    let text = read_resource_text(&deny_panes, "tmux://session/%1/tree").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("list-panes"));
    let text = read_resource_text(&deny_panes, "tmux://window/@1/info").await;
    assert!(!text.contains("Access denied"));

    let deny_capture =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"capture-pane\"]\n");
    let text = read_resource_text(&deny_capture, "tmux://pane/%1/info").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("capture-pane"));
    let text = read_resource_text(&deny_capture, "tmux://pane/%1/tail/10").await;
    assert!(text.contains("Access denied"));

    let deny_clients =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-clients\"]\n");
    let text = read_resource_text(&deny_clients, "tmux://clients").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("list-clients"));

    let topology_only = server_with_policy(
            "[security.tools]\nmode = \"allow\"\nitems = [\"list-sessions\", \"list-windows\", \"list-panes\"]\n",
        );
    let text = read_resource_text(&topology_only, "tmux://session/%1/tree").await;
    assert!(!text.contains("Access denied"));
    let payload: Value = serde_json::from_str(&text).expect("session tree JSON");
    assert!(payload.get("session").is_some());
    let text = read_resource_text(&topology_only, "tmux://pane/%1").await;
    assert!(text.contains("Access denied"));
    assert!(text.contains("capture-pane"));
}

#[tokio::test]
async fn session_tree_fails_closed_for_disallowed_panes() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_LIST_PANES", "%1\tallowed\t1\n%99\tdisallowed\t0");
    let server = server_with_policy("[security]\nallowed_panes = [\"%1\"]\n");

    let text = read_resource_text(&server, "tmux://session/%1/tree").await;
    let payload: Value = serde_json::from_str(&text).expect("session tree JSON");
    assert!(payload["windows"]
        .as_array()
        .expect("windows array")
        .is_empty());
    assert!(!text.contains("%99"));
    assert!(!text.contains("disallowed"));

    let (context, _client_transport, _running) = context_for_server(&server);
    let resources = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://window/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://session/")));
    assert!(uris.contains("tmux://pane/%1"));
    assert!(!uris.contains("tmux://pane/%99"));

    let no_allowed_sessions = server_with_policy("[security]\nallowed_sessions = []\n");
    let clients = read_resource_text(&no_allowed_sessions, "tmux://clients").await;
    let payload: Value = serde_json::from_str(&clients).expect("clients JSON");
    assert_eq!(payload, Value::Array(Vec::new()));
}

#[test]
fn first_text_resource_handles_non_text() {
    let contents = vec![ResourceContents::BlobResourceContents {
        uri: "tmux://blob".into(),
        mime_type: None,
        blob: "AA==".into(),
        meta: None,
    }];

    assert_eq!(first_text_resource(&contents), "");
}

#[tokio::test]
async fn list_tools_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_list = false\n");

    let result = server
        .find_session(Parameters(FindSessionInput {
            name: "alpha".into(),
            socket: None,
        }))
        .await
        .expect("find session");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .list_windows(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("list windows");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .list_panes(Parameters(WindowIdInput {
            window_id: "@1".into(),
            socket: None,
        }))
        .await
        .expect("list panes");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .get_current_session(Parameters(SocketInput { socket: None }))
        .await
        .expect("get current session");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .socket_for_path(Parameters(SocketForPathInput {
            path: "/workspace".into(),
        }))
        .await
        .expect("socket-for-path");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn tool_filter_prunes_denied_tools_from_router() {
    let server = server_with_policy(
        "[security.tools]\nmode = \"deny\"\nitems = [\"kill-session\", \"@special-keys\"]\n",
    );
    let names = tool_names(&server);

    assert!(!names.contains("kill-session"));
    #[cfg(feature = "special-keys")]
    assert!(!names.contains("send-enter"));
    assert!(names.contains("execute-command"));
}

#[tokio::test]
async fn tool_filter_allowlist_prunes_router_to_allowed_tools() {
    let server =
        server_with_policy("[security.tools]\nmode = \"allow\"\nitems = [\"list-sessions\"]\n");
    let names = tool_names(&server);

    assert!(names.contains("list-sessions"));
    assert!(!names.contains("execute-command"));
    assert_eq!(names.len(), 1);
}

#[tokio::test]
async fn list_sessions_and_find_session_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "list-sessions");
    stub.set_var("TMUX_STUB_ERROR_MSG", "boom");
    let server = server_default();

    let result = server
        .list_sessions(Parameters(SocketInput { socket: None }))
        .await
        .expect("list sessions");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error listing sessions"));

    let result = server
        .find_session(Parameters(FindSessionInput {
            name: "alpha".into(),
            socket: None,
        }))
        .await
        .expect("find session");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error finding session"));
}

#[tokio::test]
async fn list_windows_and_panes_tmux_errors() {
    let mut stub = TmuxStub::new();
    let server = server_default();

    stub.set_var("TMUX_STUB_ERROR_CMD", "list-windows");
    stub.set_var("TMUX_STUB_ERROR_MSG", "windows-fail");
    let result = server
        .list_windows(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("list windows");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error listing windows"));

    stub.set_var("TMUX_STUB_ERROR_CMD", "list-panes");
    stub.set_var("TMUX_STUB_ERROR_MSG", "panes-fail");
    let result = server
        .list_panes(Parameters(WindowIdInput {
            window_id: "@1".into(),
            socket: None,
        }))
        .await
        .expect("list panes");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error listing panes"));
}

#[tokio::test]
async fn session_denied_across_tools() {
    let _stub = TmuxStub::new();
    let server = server_with_policy("[security]\nallowed_sessions = []\n");

    let result = server
        .list_windows(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("list windows");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .create_window(Parameters(CreateWindowInput {
            session_id: "%1".into(),
            name: "new-window".into(),
            socket: None,
        }))
        .await
        .expect("create window");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .create_session(Parameters(CreateSessionInput {
            name: "agent-sandbox".into(),
            socket: None,
        }))
        .await
        .expect("create session");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("allowed sessions"));

    let result = server
        .kill_session(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill session");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .move_window(Parameters(MoveWindowInput {
            window_id: "@1".into(),
            target_session_id: "%1".into(),
            target_index: None,
            socket: None,
        }))
        .await
        .expect("move window");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn pane_tools_respect_allowed_sessions() {
    let mut stub = TmuxStub::new();
    stub.set_var(
        "TMUX_STUB_CURRENT_SESSION_OUTPUT",
        "%1\t@1\t%1\t1\tpane-one\t/Users\tbash\t80\t24\t1234\t0",
    );
    let server = server_with_policy("[security]\nallowed_sessions = [\"%1\"]\n");

    let result = server
        .capture_pane(Parameters(CapturePaneInput {
            pane_id: "%1".into(),
            lines: None,
            colors: None,
            start: None,
            end: None,
            join: None,
            socket: None,
        }))
        .await
        .expect("capture pane");

    assert_eq!(result.is_error, Some(false));
}

#[tokio::test]
async fn pane_tools_deny_unlisted_sessions() {
    let mut stub = TmuxStub::new();
    stub.set_var(
        "TMUX_STUB_CURRENT_SESSION_OUTPUT",
        "%1\t@1\t%1\t1\tpane-one\t/Users\tbash\t80\t24\t1234\t0",
    );
    let server = server_with_policy("[security]\nallowed_sessions = [\"%2\"]\n");

    let result = server
        .capture_pane(Parameters(CapturePaneInput {
            pane_id: "%1".into(),
            lines: None,
            colors: None,
            start: None,
            end: None,
            join: None,
            socket: None,
        }))
        .await
        .expect("capture pane");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("session '%1' is not in allowed sessions list"));
}

#[tokio::test]
async fn enforce_session_for_pane_re_resolves_after_ssh_target_changes() {
    let mut stub = TmuxStub::new();
    stub.set_var(
        "TMUX_STUB_PANE_INFO_OUTPUT",
        "%1\t@1\t%1\t1\tpane-one\t/tmp\tbash\t80\t24\t1234\t0",
    );
    let server = server_with_policy("[security]\nallowed_sessions = [\"%1\"]\n");

    server
        .enforce_session_for_pane("%1", None)
        .await
        .expect("initial pane session allowed");

    stub.set_var("TMUX_MCP_SSH", "user@example.test");
    stub.set_var(
        "TMUX_STUB_PANE_INFO_OUTPUT",
        "%1\t@9\t%2\t1\tremote-pane\t/tmp\tbash\t80\t24\t1234\t0",
    );

    let err = server
        .enforce_session_for_pane("%1", None)
        .await
        .expect_err("changed ssh target re-resolves pane session");
    assert!(err
        .to_string()
        .contains("session '%2' is not in allowed sessions list"));
}

#[tokio::test]
async fn window_tools_deny_unlisted_sessions() {
    let mut stub = TmuxStub::new();
    stub.set_var(
        "TMUX_STUB_CURRENT_SESSION_OUTPUT",
        "@1\tfirst\t%1\t1\teven-horizontal\t2\t80\t24\t0\t%1",
    );
    let server = server_with_policy("[security]\nallowed_sessions = [\"%2\"]\n");

    let result = server
        .list_panes(Parameters(WindowIdInput {
            window_id: "@1".into(),
            socket: None,
        }))
        .await
        .expect("list panes");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("session '%1' is not in allowed sessions list"));
}

#[tokio::test]
async fn capture_pane_tool_denied() {
    let server = server_with_policy("[security]\nallow_capture = false\n");
    let result = server
        .capture_pane(Parameters(CapturePaneInput {
            pane_id: "%1".into(),
            lines: None,
            colors: None,
            start: None,
            end: None,
            join: None,
            socket: None,
        }))
        .await
        .expect("capture pane");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn capture_pane_empty_output() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_CAPTURE_OUTPUT", "");
    let server = server_default();

    let result = server
        .capture_pane(Parameters(CapturePaneInput {
            pane_id: "%1".into(),
            lines: None,
            colors: None,
            start: None,
            end: None,
            join: None,
            socket: None,
        }))
        .await
        .expect("capture pane");
    assert_eq!(result.is_error, Some(false));
    assert_eq!(first_text(&result), "No content captured");
    assert_eq!(
        result.structured_content,
        Some(serde_json::json!({
            "text": "", "start": -200, "end": null, "truncated": false
        }))
    );
}

#[tokio::test]
async fn capture_pane_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "capture-pane");
    stub.set_var("TMUX_STUB_ERROR_MSG", "capture-fail");
    let server = server_default();

    let result = server
        .capture_pane(Parameters(CapturePaneInput {
            pane_id: "%1".into(),
            lines: None,
            colors: None,
            start: None,
            end: None,
            join: None,
            socket: None,
        }))
        .await
        .expect("capture pane");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error capturing pane"));
}

#[tokio::test]
async fn create_tools_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_create = false\n");

    let result = server
        .create_session(Parameters(CreateSessionInput {
            name: "new-session".into(),
            socket: None,
        }))
        .await
        .expect("create session");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .create_window(Parameters(CreateWindowInput {
            session_id: "%1".into(),
            name: "new-window".into(),
            socket: None,
        }))
        .await
        .expect("create window");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn create_session_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "new-session");
    stub.set_var("TMUX_STUB_ERROR_MSG", "create-session-fail");
    let server = server_default();

    let result = server
        .create_session(Parameters(CreateSessionInput {
            name: "new-session".into(),
            socket: None,
        }))
        .await
        .expect("create session");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error creating session"));
}

#[tokio::test]
async fn create_window_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "new-window");
    stub.set_var("TMUX_STUB_ERROR_MSG", "create-window-fail");
    let server = server_default();

    let result = server
        .create_window(Parameters(CreateWindowInput {
            session_id: "%1".into(),
            name: "new-window".into(),
            socket: None,
        }))
        .await
        .expect("create window");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error creating window"));
}

#[tokio::test]
async fn split_pane_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_split = false\n");
    let result = server
        .split_pane(Parameters(SplitPaneInput {
            pane_id: "%1".into(),
            direction: None,
            size: None,
            socket: None,
        }))
        .await
        .expect("split pane");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn split_pane_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "split-window");
    stub.set_var("TMUX_STUB_ERROR_MSG", "split-fail");
    let server = server_default();

    let result = server
        .split_pane(Parameters(SplitPaneInput {
            pane_id: "%1".into(),
            direction: None,
            size: None,
            socket: None,
        }))
        .await
        .expect("split pane");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error splitting pane"));
}

#[cfg(all(feature = "interactive", feature = "special-keys"))]
#[tokio::test]
async fn pane_denied_across_tools() {
    let server = server_with_policy("[security]\nallowed_panes = []\n");

    let result = server
        .split_pane(Parameters(SplitPaneInput {
            pane_id: "%1".into(),
            direction: None,
            size: None,
            socket: None,
        }))
        .await
        .expect("split pane");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .kill_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill pane");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .rename_pane(Parameters(RenamePaneInput {
            pane_id: "%1".into(),
            title: "title".into(),
            socket: None,
        }))
        .await
        .expect("rename pane");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "echo hi".into(),
            literal: None,
            enter: None,
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .send_cancel(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("send cancel");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn kill_tools_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_kill = false\n");

    let result = server
        .kill_session(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill session");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .kill_window(Parameters(WindowIdInput {
            window_id: "@1".into(),
            socket: None,
        }))
        .await
        .expect("kill window");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .kill_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill pane");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn kill_tmux_errors() {
    let mut stub = TmuxStub::new();
    let server = server_default();

    stub.set_var("TMUX_STUB_ERROR_CMD", "kill-session");
    stub.set_var("TMUX_STUB_ERROR_MSG", "kill-session-fail");
    let result = server
        .kill_session(Parameters(SessionIdInput {
            session_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill session");
    assert_eq!(result.is_error, Some(true));

    stub.set_var("TMUX_STUB_ERROR_CMD", "kill-window");
    stub.set_var("TMUX_STUB_ERROR_MSG", "kill-window-fail");
    let result = server
        .kill_window(Parameters(WindowIdInput {
            window_id: "@1".into(),
            socket: None,
        }))
        .await
        .expect("kill window");
    assert_eq!(result.is_error, Some(true));

    stub.set_var("TMUX_STUB_ERROR_CMD", "kill-pane");
    stub.set_var("TMUX_STUB_ERROR_MSG", "kill-pane-fail");
    let result = server
        .kill_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill pane");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn kill_pane_preserves_tracked_history() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let socket_a = "/tmp/tmux-mcp-a.sock";
    let socket_b = "/tmp/tmux-mcp-b.sock";

    let killed_id = server
        .tracker
        .submit(CommandSpec::new("%1", "echo killed").socket(socket_a))
        .await
        .expect("track command for killed pane");
    let kept_id = server
        .tracker
        .submit(CommandSpec::new("%1", "echo kept").socket(socket_b))
        .await
        .expect("track command for same pane id on other socket");

    let result = server
        .kill_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: Some(socket_a.into()),
        }))
        .await
        .expect("kill pane");

    assert_eq!(result.is_error, Some(false));
    assert!(server.tracker.snapshot(killed_id).await.is_ok());
    assert!(server.tracker.snapshot(kept_id).await.is_ok());
}

#[tokio::test]
async fn kill_pane_tmux_failure_does_not_purge_tracked_commands() {
    let mut stub = TmuxStub::new();
    let server = server_default();
    let id = server
        .tracker
        .submit(CommandSpec::new("%1", "echo still tracked"))
        .await
        .expect("track command");

    stub.set_var("TMUX_STUB_ERROR_CMD", "kill-pane");
    stub.set_var("TMUX_STUB_ERROR_MSG", "kill-pane-fail");
    let result = server
        .kill_pane(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("kill pane");

    assert_eq!(result.is_error, Some(true));
    assert!(server.tracker.snapshot(id).await.is_ok());
}

#[tokio::test]
async fn get_current_session_success_and_error() {
    let mut stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .get_current_session(Parameters(SocketInput { socket: None }))
        .await
        .expect("get current session");
    assert_eq!(result.is_error, Some(false));
    let session: Session = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(session.name, "alpha");

    stub.set_var("TMUX_STUB_ERROR_CMD", "display-message");
    stub.set_var("TMUX_STUB_ERROR_MSG", "display-fail");
    let result = server
        .get_current_session(Parameters(SocketInput { socket: None }))
        .await
        .expect("get current session");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error getting current session"));
}

#[tokio::test]
async fn get_current_session_respects_allowed_sessions() {
    let _stub = TmuxStub::new();
    let server = server_with_policy("[security]\nallowed_sessions = [\"%2\"]\n");

    let result = server
        .get_current_session(Parameters(SocketInput { socket: None }))
        .await
        .expect("get current session");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("session '%1' is not in allowed sessions list"));
}

#[tokio::test]
async fn rename_tools_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_rename = false\n");

    let result = server
        .rename_window(Parameters(RenameWindowInput {
            window_id: "@1".into(),
            name: "name".into(),
            socket: None,
        }))
        .await
        .expect("rename window");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .rename_pane(Parameters(RenamePaneInput {
            pane_id: "%1".into(),
            title: "title".into(),
            socket: None,
        }))
        .await
        .expect("rename pane");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn rename_tmux_errors() {
    let mut stub = TmuxStub::new();
    let server = server_default();

    stub.set_var("TMUX_STUB_ERROR_CMD", "rename-window");
    stub.set_var("TMUX_STUB_ERROR_MSG", "rename-window-fail");
    let result = server
        .rename_window(Parameters(RenameWindowInput {
            window_id: "@1".into(),
            name: "name".into(),
            socket: None,
        }))
        .await
        .expect("rename window");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error renaming window"));

    stub.set_var("TMUX_STUB_ERROR_CMD", "select-pane");
    stub.set_var("TMUX_STUB_ERROR_MSG", "rename-pane-fail");
    let result = server
        .rename_pane(Parameters(RenamePaneInput {
            pane_id: "%1".into(),
            title: "title".into(),
            socket: None,
        }))
        .await
        .expect("rename pane");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error renaming pane"));
}

#[tokio::test]
async fn move_window_denied_and_error() {
    let server = server_with_policy("[security]\nallow_move = false\n");
    let result = server
        .move_window(Parameters(MoveWindowInput {
            window_id: "@1".into(),
            target_session_id: "%1".into(),
            target_index: None,
            socket: None,
        }))
        .await
        .expect("move window");
    assert_eq!(result.is_error, Some(true));

    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "move-window");
    stub.set_var("TMUX_STUB_ERROR_MSG", "move-fail");
    let server = server_default();
    let result = server
        .move_window(Parameters(MoveWindowInput {
            window_id: "@1".into(),
            target_session_id: "%1".into(),
            target_index: None,
            socket: None,
        }))
        .await
        .expect("move window");
    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("Error moving window"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_non_literal_command_denied() {
    let server = server_with_policy(
        "[security]\ncommand_filter = { mode = \"denylist\", patterns = [\"hi\"] }\n",
    );

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "hi".into(),
            literal: Some(false),
            enter: None,
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(true));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_literal_command_denied() {
    let server = server_with_policy(
        "[security]\ncommand_filter = { mode = \"denylist\", patterns = [\"rm -rf\"] }\n",
    );

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "rm -rf /important".into(),
            literal: Some(true),
            enter: Some(true),
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");

    assert_eq!(result.is_error, Some(true));
    assert!(first_text(&result).contains("in the denylist"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_literal_command_allowed_when_filter_passes() {
    let _stub = TmuxStub::new();
    let server = server_with_policy(
        "[security]\ncommand_filter = { mode = \"denylist\", patterns = [\"rm -rf\"] }\n",
    );

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "printf ok".into(),
            literal: Some(true),
            enter: Some(true),
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");

    assert_eq!(result.is_error, Some(false));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_tmux_errors() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "send-keys");
    stub.set_var("TMUX_STUB_ERROR_MSG", "send-keys-fail");
    let server = server_default();

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "hi".into(),
            literal: Some(true),
            enter: None,
            repeat: None,
            delay_ms: Some(1),
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "C-c".into(),
            literal: Some(false),
            enter: None,
            repeat: None,
            delay_ms: Some(1),
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(true));

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "ls".into(),
            literal: Some(false),
            enter: None,
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(true));
}

#[cfg(feature = "special-keys")]
#[tokio::test]
async fn send_special_key_tmux_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "send-keys");
    stub.set_var("TMUX_STUB_ERROR_MSG", "send-keys-fail");
    let server = server_default();

    let result = server
        .send_cancel(Parameters(PaneIdInput {
            pane_id: "%1".into(),
            socket: None,
        }))
        .await
        .expect("send cancel");
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn list_resources_policy_skips() {
    let _stub = TmuxStub::new();

    let server = server_with_policy("[security]\nallow_list = false\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    assert_eq!(result.resources.len(), 1);
    assert_eq!(result.resources[0].uri, "tmux://server/info");

    let server = server_with_policy("[security]\nallowed_sessions = []\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    assert_eq!(
        resource_uris(&result.resources),
        BTreeSet::from([
            "skill://tmux-buffer-explorer/SKILL.md".to_string(),
            "skill://tmux-via-mcp/SKILL.md".to_string(),
            "ui://tmux/inspector.html".to_string(),
            "tmux://clients".to_string(),
            "tmux://server/info".to_string(),
        ])
    );

    let server = server_with_policy("[security]\nallowed_panes = []\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    assert_eq!(
        resource_uris(&result.resources),
        BTreeSet::from([
            "skill://tmux-buffer-explorer/SKILL.md".to_string(),
            "skill://tmux-via-mcp/SKILL.md".to_string(),
            "ui://tmux/inspector.html".to_string(),
            "tmux://clients".to_string(),
            "tmux://server/info".to_string(),
        ])
    );
}

#[tokio::test]
// r[verify tmux.policy.scope]
async fn list_resources_enforces_composite_capability_matrix() {
    let _stub = TmuxStub::new();

    let deny_windows =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-windows\"]\n");
    let (context, _client_transport, _running) = context_for_server(&deny_windows);
    let resources = deny_windows
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert_eq!(
        uris,
        BTreeSet::from([
            "skill://tmux-buffer-explorer/SKILL.md".to_string(),
            "ui://tmux/inspector.html".to_string(),
            "tmux://clients".to_string(),
            "tmux://server/info".to_string(),
        ])
    );

    let deny_panes =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-panes\"]\n");
    let (context, _client_transport, _running) = context_for_server(&deny_panes);
    let resources = deny_panes
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert!(uris.iter().any(|uri| uri.starts_with("tmux://window/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://pane/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://session/")));

    let deny_capture =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"capture-pane\"]\n");
    let (context, _client_transport, _running) = context_for_server(&deny_capture);
    let resources = deny_capture
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert!(uris.iter().any(|uri| uri.starts_with("tmux://window/")));
    assert!(uris.iter().any(|uri| uri.starts_with("tmux://session/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://pane/")));

    let topology_only = server_with_policy(
            "[security.tools]\nmode = \"allow\"\nitems = [\"list-sessions\", \"list-windows\", \"list-panes\"]\n",
        );
    let (context, _client_transport, _running) = context_for_server(&topology_only);
    let resources = topology_only
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert!(uris.iter().any(|uri| uri.starts_with("tmux://window/")));
    assert!(uris.iter().any(|uri| uri.starts_with("tmux://session/")));
    assert!(!uris.contains("tmux://clients"));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://pane/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://command/")));
}

#[tokio::test]
async fn list_resources_keeps_clients_independent_from_topology() {
    let _stub = TmuxStub::new();
    let server =
        server_with_policy("[security.tools]\nmode = \"deny\"\nitems = [\"list-sessions\"]\n");

    let (context, _client_transport, _running) = context_for_server(&server);
    let resources = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    let uris = resource_uris(&resources.resources);
    assert!(uris.contains("tmux://server/info"));
    assert!(uris.contains("tmux://clients"));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://pane/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://window/")));
    assert!(!uris.iter().any(|uri| uri.starts_with("tmux://session/")));
}

#[tokio::test]
async fn list_resources_returns_error_when_sessions_fail() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "list-sessions");
    stub.set_var("TMUX_STUB_ERROR_MSG", "sessions-fail");
    let server = server_default();
    let (context, _client_transport, _running) = context_for_server(&server);

    let error = server
        .list_resources(None, context)
        .await
        .expect_err("list resources should fail");

    assert!(error.message.contains("Error listing tmux sessions"));
    assert!(error.message.contains("sessions-fail"));
}

#[tokio::test]
async fn list_resources_returns_error_when_nested_windows_or_panes_fail() {
    let mut stub = TmuxStub::new();
    let server = server_default();

    stub.set_var("TMUX_STUB_ERROR_CMD", "list-windows");
    stub.set_var("TMUX_STUB_ERROR_MSG", "windows-fail");
    let (context, _client_transport, _running) = context_for_server(&server);
    let error = server
        .list_resources(None, context)
        .await
        .expect_err("list resources should fail");
    assert!(error.message.contains("Error listing tmux windows"));
    assert!(error.message.contains("windows-fail"));

    stub.set_var("TMUX_STUB_ERROR_CMD", "list-panes");
    stub.set_var("TMUX_STUB_ERROR_MSG", "panes-fail");
    let (context, _client_transport, _running) = context_for_server(&server);
    let error = server
        .list_resources(None, context)
        .await
        .expect_err("list resources should fail");
    assert!(error.message.contains("Error listing tmux panes"));
    assert!(error.message.contains("panes-fail"));
}

#[tokio::test]
async fn list_resources_denied_by_socket_policy() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_MCP_SOCKET", "/tmp/disallowed.sock");

    let server = server_with_policy("[security]\nallowed_sockets = [\"/tmp/allowed.sock\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resources(None, context)
        .await
        .expect("list resources");
    assert!(result
        .resources
        .iter()
        .all(|r| !r.uri.starts_with("tmux://")));
}

#[tokio::test]
async fn list_resources_hides_pane_uris_when_capture_denied() {
    let _stub = TmuxStub::new();

    let server =
        server_with_policy("[security]\nallow_capture = false\nallowed_panes = [\"%1\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let result = server
        .list_resources(None, context)
        .await
        .expect("list resources");

    assert!(!result
        .resources
        .iter()
        .any(|res| res.uri.starts_with("tmux://pane/")));
}

#[tokio::test]
async fn read_resource_pane_error() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "capture-pane");
    stub.set_var("TMUX_STUB_ERROR_MSG", "capture-fail");
    let server = server_default();
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://pane/%1".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Error:"));
}

#[tokio::test]
async fn read_resource_denied_by_socket_policy() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_MCP_SOCKET", "/tmp/disallowed.sock");
    let server = server_with_policy("[security]\nallowed_sockets = [\"/tmp/allowed.sock\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://pane/%1".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Access denied"));
}

#[tokio::test]
async fn read_server_info_denied_by_socket_policy() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_MCP_SOCKET", "/tmp/disallowed.sock");
    let server = server_with_policy("[security]\nallowed_sockets = [\"/tmp/allowed.sock\"]\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://server/info".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Access denied"));
    assert!(!text.contains("\"default_socket\""));
    assert!(!text.contains("\"ssh\""));
}

#[tokio::test]
async fn list_sessions_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let result = server
        .list_sessions(Parameters(SocketInput { socket: None }))
        .await
        .expect("list sessions");

    assert_eq!(result.is_error, Some(false));
    let sessions: Vec<Session> = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].name, "alpha");
    assert_eq!(result.structured_content, Some(serde_json::json!(sessions)));
}

#[tokio::test]
async fn find_session_found() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(FindSessionInput {
        name: "alpha".into(),
        socket: None,
    });

    let result = server.find_session(input).await.expect("find session");

    assert_eq!(result.is_error, Some(false));
    let session: Session = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(session.name, "alpha");
}

#[tokio::test]
async fn find_session_missing() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(FindSessionInput {
        name: "missing".into(),
        socket: None,
    });

    let result = server.find_session(input).await.expect("find session");

    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("Session not found"));
    assert_eq!(result.structured_content, Some(Value::Null));
}

#[tokio::test]
async fn list_windows_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(SessionIdInput {
        session_id: "%1".into(),
        socket: None,
    });

    let result = server.list_windows(input).await.expect("list windows");

    assert_eq!(result.is_error, Some(false));
    let windows: Vec<Window> = serde_json::from_value(result.structured_content.unwrap()).unwrap();
    assert_eq!(windows.len(), 2);
    assert_eq!(windows[0].name, "first");
}

#[tokio::test]
async fn list_panes_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(WindowIdInput {
        window_id: "@1".into(),
        socket: None,
    });

    let result = server.list_panes(input).await.expect("list panes");

    assert_eq!(result.is_error, Some(false));
    let panes: Vec<Pane> = serde_json::from_value(result.structured_content.unwrap()).unwrap();
    assert_eq!(panes.len(), 2);
    assert_eq!(panes[0].title, "pane-one");
}

#[tokio::test]
async fn list_panes_respects_allowed_panes() {
    let mut stub = TmuxStub::new();
    stub.set_var(
        "TMUX_STUB_LIST_PANES",
        "%1\tpane-one\t1\n%2\tpane-two\t0\n%3\tpane-three\t0",
    );
    let server = server_with_policy("[security]\nallowed_panes = [\"%1\"]\n");
    let input = Parameters(WindowIdInput {
        window_id: "@1".into(),
        socket: None,
    });

    let result = server.list_panes(input).await.expect("list panes");

    assert_eq!(result.is_error, Some(false));
    let panes: Vec<Pane> = serde_json::from_value(result.structured_content.unwrap()).unwrap();
    let pane_ids: Vec<&str> = panes.iter().map(|pane| pane.id.as_str()).collect();
    assert_eq!(pane_ids, vec!["%1"]);
}

#[tokio::test]
async fn capture_pane_happy_path_with_colors() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(CapturePaneInput {
        pane_id: "%1".into(),
        lines: Some(50),
        colors: Some(true),
        start: None,
        end: None,
        join: None,
        socket: None,
    });

    let result = server.capture_pane(input).await.expect("capture pane");

    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("stub-output"));
}

#[tokio::test]
async fn create_session_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(CreateSessionInput {
        name: "new-session".into(),
        socket: None,
    });

    let result = server.create_session(input).await.expect("create session");

    assert_eq!(result.is_error, Some(false));
    let session: Session = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(session.name, "new-session");
}

#[tokio::test]
async fn create_window_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(CreateWindowInput {
        session_id: "%1".into(),
        name: "new-window".into(),
        socket: None,
    });

    let result = server.create_window(input).await.expect("create window");

    assert_eq!(result.is_error, Some(false));
    let window: Window = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(window.name, "new-window");
}

#[tokio::test]
async fn split_pane_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let input = Parameters(SplitPaneInput {
        pane_id: "%1".into(),
        direction: Some("horizontal".into()),
        size: Some(50),
        socket: None,
    });

    let result = server.split_pane(input).await.expect("split pane");

    assert_eq!(result.is_error, Some(false));
    let pane: Pane = serde_json::from_str(&first_text(&result)).unwrap();
    assert_eq!(pane.id, "%3");
}

#[tokio::test]
async fn kill_operations_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let session = Parameters(SessionIdInput {
        session_id: "%1".into(),
        socket: None,
    });
    let window = Parameters(WindowIdInput {
        window_id: "@1".into(),
        socket: None,
    });
    let pane = Parameters(PaneIdInput {
        pane_id: "%1".into(),
        socket: None,
    });

    let result = server.kill_session(session).await.expect("kill session");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("has been killed"));

    let result = server.kill_window(window).await.expect("kill window");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("has been killed"));

    let result = server.kill_pane(pane).await.expect("kill pane");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("has been killed"));
}

#[tokio::test]
async fn rename_and_move_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let rename_window = Parameters(RenameWindowInput {
        window_id: "@1".into(),
        name: "renamed".into(),
        socket: None,
    });
    let result = server
        .rename_window(rename_window)
        .await
        .expect("rename window");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("renamed"));

    let rename_pane = Parameters(RenamePaneInput {
        pane_id: "%1".into(),
        title: "new-title".into(),
        socket: None,
    });
    let result = server.rename_pane(rename_pane).await.expect("rename pane");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("title set"));

    let move_window = Parameters(MoveWindowInput {
        window_id: "@1".into(),
        target_session_id: "%1".into(),
        target_index: Some(1),
        socket: None,
    });
    let result = server.move_window(move_window).await.expect("move window");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("moved"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_variants_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();

    let literal = Parameters(SendKeysInput {
        pane_id: "%1".into(),
        keys: "hi".into(),
        literal: Some(true),
        enter: None,
        repeat: Some(2),
        delay_ms: Some(0),
        socket: None,
    });
    let result = server.send_keys(literal).await.expect("send keys");
    assert_eq!(result.is_error, Some(false));

    let delayed = Parameters(SendKeysInput {
        pane_id: "%1".into(),
        keys: "C-c".into(),
        literal: Some(false),
        enter: None,
        repeat: Some(1),
        delay_ms: Some(0),
        socket: None,
    });
    let result = server.send_keys(delayed).await.expect("send keys");
    assert_eq!(result.is_error, Some(false));

    let immediate = Parameters(SendKeysInput {
        pane_id: "%1".into(),
        keys: "ls".into(),
        literal: Some(false),
        enter: None,
        repeat: None,
        delay_ms: None,
        socket: None,
    });
    let result = server.send_keys(immediate).await.expect("send keys");
    assert_eq!(result.is_error, Some(false));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_rechecks_recipients_before_each_independent_send() {
    let source = "1000\t123456\t1234\t%1\t0\t1\t%1\tbash\talpha\t@1";
    let peer = "1000\t123456\t5678\t%2\t0\t1\t%1\tbash\talpha\t@1";
    let both = format!("{source}\n{peer}");
    for (keys, delay_ms, repeat, enter, changed) in [
        (
            "ab".into(),
            Some(1),
            None,
            false,
            both.replace("5678", "7777"),
        ),
        ("x".into(), None, Some(2), false, source.to_owned()),
        ("x".into(), None, None, true, both.replace("1000", "9999")),
        (
            "x".repeat(4001),
            None,
            None,
            false,
            format!(
                "{both}\n{}",
                peer.replace("%1\tbash\talpha", "%2\tbash\tbeta")
            ),
        ),
    ] {
        let mut stub = TmuxStub::new();
        let count = NamedTempFile::new().unwrap();
        let log = NamedTempFile::new().unwrap();
        stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
        stub.set_var("TMUX_STUB_TRACKER_PANES", &both);
        stub.set_var("TMUX_STUB_INVENTORY_COUNT", count.path());
        // Lookups one and two cover the lease and first send. Change the
        // inventory before the next character, repeat, Enter or chunk.
        stub.set_var("TMUX_STUB_CHANGE_AT", "3");
        stub.set_var("TMUX_STUB_CHANGED_PANES", changed);
        let server = server_with_policy("[security]\nallowed_sessions = [\"%1\"]\n");
        let result = server
            .send_keys(Parameters(SendKeysInput {
                pane_id: "%1".into(),
                keys,
                literal: Some(true),
                enter: Some(enter),
                repeat,
                delay_ms,
                socket: None,
            }))
            .await
            .unwrap();
        // r[verify tmux.input.recipients]
        assert_eq!(result.is_error, Some(true));
        let sent = std::fs::read_to_string(log.path()).unwrap();
        assert_eq!(sent.lines().count(), 1);
        assert!(!sent.contains("Enter"));
        // An aborted call must release both lanes.
        server.tracker.interactive_input("%1", None).await.unwrap();
    }
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn hex_chunks_and_staged_paste_stop_if_synchronization_changes() {
    let mut stub = TmuxStub::new();
    let count = NamedTempFile::new().unwrap();
    let sends = NamedTempFile::new().unwrap();
    let pastes = NamedTempFile::new().unwrap();
    let deletes = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", sends.path());
    stub.set_var("TMUX_STUB_PASTE_BUFFER_LOG", pastes.path());
    stub.set_var("TMUX_STUB_DELETE_BUFFER_LOG", deletes.path());
    stub.set_var("TMUX_STUB_INVENTORY_COUNT", count.path());
    stub.set_var("TMUX_STUB_CHANGE_AT", "3");
    stub.set_var(
        "TMUX_STUB_CHANGED_PANES",
        "1000\t123456\t1234\t%1\t0\t1\t%1\tbash\talpha\t@1",
    );
    let server = server_default();
    let result = server
        .send_hex(Parameters(SendHexInput {
            pane_id: "%1".into(),
            hex: "61 ".repeat(1001),
            socket: None,
        }))
        .await
        .unwrap();
    // r[verify tmux.input.recipients]
    assert_eq!(result.is_error, Some(true));
    assert_eq!(
        std::fs::read_to_string(sends.path())
            .unwrap()
            .lines()
            .count(),
        1
    );
    stub.set_var("TMUX_STUB_CHANGE_AT", "5");
    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "test".into(),
            socket: None,
        }))
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    assert_eq!(pastes.as_file().metadata().unwrap().len(), 0);
    assert!(deletes.as_file().metadata().unwrap().len() > 0);
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn send_keys_enter_flag_sends_enter() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().expect("create log file");
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
    let server = server_default();

    let result = server
        .send_keys(Parameters(SendKeysInput {
            pane_id: "%1".into(),
            keys: "ls".into(),
            literal: Some(false),
            enter: Some(true),
            repeat: None,
            delay_ms: None,
            socket: None,
        }))
        .await
        .expect("send keys");
    assert_eq!(result.is_error, Some(false));

    let logged = std::fs::read_to_string(log.path()).expect("read send-keys log");
    assert!(
        logged.contains("ls"),
        "expected payload send, got: {logged}"
    );
    assert!(
        logged.contains("Enter"),
        "expected Enter send, got: {logged}"
    );
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn paste_text_denied_by_policy() {
    let server = server_with_policy("[security]\nallow_send_keys = false\n");
    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "hello".into(),
            socket: None,
        }))
        .await
        .expect("paste text");
    assert_eq!(result.is_error, Some(true));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn paste_text_command_denied_by_policy() {
    let server = server_with_policy(
        "[security]\ncommand_filter = { mode = \"denylist\", patterns = [\"blocked\"] }\n",
    );
    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "blocked".into(),
            socket: None,
        }))
        .await
        .expect("paste text");
    assert_eq!(result.is_error, Some(true));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn paste_text_multiline_command_denied_by_policy() {
    let server = server_with_policy(
        "[security]\ncommand_filter = { mode = \"denylist\", patterns = [\"^rm \"] }\n",
    );
    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "echo ok\nrm -rf /".into(),
            socket: None,
        }))
        .await
        .expect("paste text");
    assert_eq!(result.is_error, Some(true));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn paste_text_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "line1\nline2\n".into(),
            socket: None,
        }))
        .await
        .expect("paste text");
    assert_eq!(result.is_error, Some(false));
    assert!(first_text(&result).contains("Pasted text"));
}

#[cfg(feature = "interactive")]
#[tokio::test]
async fn paste_text_uses_bracketed_paste_flags() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().expect("create paste-buffer log");
    stub.set_var("TMUX_STUB_PASTE_BUFFER_LOG", log.path());
    let server = server_default();

    let result = server
        .paste_text(Parameters(PasteTextInput {
            pane_id: "%1".into(),
            content: "line1\nline2\n".into(),
            socket: None,
        }))
        .await
        .expect("paste text");
    assert_eq!(result.is_error, Some(false));

    let logged = std::fs::read_to_string(log.path()).expect("read paste-buffer log");
    assert!(
        logged.contains("paste-buffer"),
        "expected paste-buffer call, got: {logged}"
    );
    assert!(
        logged.contains("-p"),
        "expected bracketed flag -p, got: {logged}"
    );
    assert!(
        logged.contains("-d"),
        "expected delete flag -d, got: {logged}"
    );
    assert!(logged.contains("%1"), "expected target pane, got: {logged}");
}

#[cfg(all(feature = "interactive", feature = "special-keys"))]
#[tokio::test]
async fn send_special_keys_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let pane_id = "%1".to_string();
    let pane = || {
        Parameters(PaneIdInput {
            pane_id: pane_id.clone(),
            socket: None,
        })
    };

    assert_eq!(
        server.send_cancel(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(server.send_eof(pane()).await.unwrap().is_error, Some(false));
    assert_eq!(
        server.send_escape(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_enter(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(server.send_tab(pane()).await.unwrap().is_error, Some(false));
    assert_eq!(
        server.send_backspace(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(server.send_up(pane()).await.unwrap().is_error, Some(false));
    assert_eq!(
        server.send_down(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_left(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_right(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_page_up(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_page_down(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(
        server.send_home(pane()).await.unwrap().is_error,
        Some(false)
    );
    assert_eq!(server.send_end(pane()).await.unwrap().is_error, Some(false));
}

#[tokio::test]
async fn read_resource_pane_happy_path() {
    let _stub = TmuxStub::new();
    let server = server_default();
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://pane/%1".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("stub-output"));
}

#[tokio::test]
async fn read_resource_unknown_uri() {
    let server = server_default();
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://unknown".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert_eq!(text, "Unknown resource");
}

#[tokio::test]
async fn read_resource_pane_denied() {
    let server = server_with_policy("[security]\nallowed_panes = []\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://pane/%1".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Access denied"));
}

#[tokio::test]
async fn read_resource_pane_denied_by_capture_policy() {
    let _stub = TmuxStub::new();
    let server = server_with_policy("[security]\nallow_capture = false\n");
    let (context, _client_transport, _running) = context_for_server(&server);
    let request = read_resource_request! {
        uri: "tmux://pane/%1".into(),
        meta: None,
    };

    let result = server
        .read_resource(request, context)
        .await
        .expect("read resource");
    let text = first_text_resource(&completed_read(&result).contents);
    assert!(text.contains("Access denied"));
}
