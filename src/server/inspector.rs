//! The Pane Inspector serves a static MCP App and read-only snapshots.
//! On refresh, `targetId` guards against pane replacement. `knownRevision`
//! only saves response bytes; it never skips authorization or capture.
use super::*;
use rmcp::model::{CacheScope, MetaObject, ReadResourceResult};
use serde_json::json;

pub(super) const INSPECTOR_URI: &str = "ui://tmux/inspector.html";
const MIME: &str = "text/html;profile=mcp-app";
// Regenerate with `sh scripts/minify-inspector.sh`. Cargo builds need no Node tooling.
const HTML: &str = include_str!("inspector.min.html");

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectInput {
    /// Exact pane ID, e.g. %4.
    #[schemars(regex(pattern = r"^%[0-9]+$"))]
    pane_id: String,
    socket: Option<String>,
    /// Maximum tail rows including the screen (default 100, at most 500).
    #[schemars(range(min = 1, max = 500))]
    lines: Option<u32>,
    /// Pass the previous revision to skip retransmitting an unchanged snapshot.
    known_revision: Option<String>,
    /// Pass the previous targetId to refuse a replacement pane on refresh.
    target_id: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct QueueEntry {
    command_id: String,
    phase: String,
    overdue: bool,
    elapsed_ms: u64,
}

#[derive(Serialize, JsonSchema)]
struct QueueSummary {
    blocked: bool,
    queue: Vec<QueueEntry>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Inspection {
    pane_id: String,
    target_id: String,
    /// Process-local server label for display only, never a refresh token.
    server_id: String,
    remote: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_id: Option<String>,
    width: u32,
    height: u32,
    text: String,
    truncated: bool,
    #[serde(flatten)]
    summary: Option<QueueSummary>,
}

impl Inspection {
    // r[impl tmux.inspector.live+2]
    fn revision(&self) -> String {
        // Hash only the permitted wire projection. Time passing alone is not a change.
        let mut value = json!(self);
        if let Some(queue) = value.get_mut("queue").and_then(|q| q.as_array_mut()) {
            for entry in queue
                .iter_mut()
                .filter_map(serde_json::Value::as_object_mut)
            {
                entry.remove("elapsedMs");
            }
        }
        rmcp::model::sha256_digest(value.to_string().as_bytes())
    }
}

#[derive(Serialize, JsonSchema)]
struct InspectionError {
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
#[schemars(extend("type" = "object"))]
enum InspectOutput {
    Snapshot {
        revision: String,
        #[serde(flatten)]
        snapshot: Inspection,
    },
    Unchanged {
        unchanged: bool,
        revision: String,
        #[serde(rename = "targetId")]
        target_id: String,
    },
    Failure {
        error: InspectionError,
    },
}

// tmux capture without -e drops styling. Also strip literal terminal controls
// from the returned text, including OSC hyperlinks, before either wire format.
fn tail(text: &str, lines: usize) -> (String, bool) {
    static ESCAPES: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(concat!(
            r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|",
            r"(?:\x1b[\]PX^_]|[\x90\x98\x9d-\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|",
            r"\x1b[ -/]*[0-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f]"
        ))
        .unwrap()
    });
    let plain = ESCAPES.replace_all(text, "");
    let plain = plain.trim_end_matches('\n');
    let row_start = plain
        .rmatch_indices('\n')
        .nth(lines - 1)
        .map_or(0, |(i, _)| i + 1);
    let mut start = row_start.max(plain.len().saturating_sub(64 * 1024));
    while !plain.is_char_boundary(start) {
        start += 1;
    }
    (plain[start..].to_owned(), start != 0)
}

fn ui_meta(value: serde_json::Value) -> MetaObject {
    let mut meta = MetaObject::new();
    meta.0.insert("ui".into(), value);
    meta
}

#[tool_router(router = inspector_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    // r[impl tmux.pane.inspector+2]
    pub(super) fn inspector_visible(policy: &SecurityPolicy) -> bool {
        ["inspect-pane", "list-panes", "capture-pane"]
            .iter()
            .all(|name| policy.check_tool(name).is_ok())
    }

    pub(super) fn inspector_resource(&self) -> Option<Resource> {
        Self::inspector_visible(&self.policy).then(|| {
            Resource::new(INSPECTOR_URI, "Pane inspector")
                .with_mime_type(MIME)
                .with_size(HTML.len() as u64)
        })
    }

    pub(super) fn read_inspector(&self) -> Result<ReadResourceResult, McpError> {
        if !Self::inspector_visible(&self.policy) {
            return Err(McpError::resource_not_found("Inspector unavailable", None));
        }
        let content = ResourceContents::text(HTML, INSPECTOR_URI)
            .with_mime_type(MIME)
            .with_meta(ui_meta(
                json!({"csp":{"connectDomains":[],"resourceDomains":[]}}),
            ));
        Ok(ReadResourceResult::new(vec![content])
            .with_ttl_ms(60_000)
            .with_cache_scope(CacheScope::Private))
    }

    // r[impl tmux.pane.inspector+2]
    fn inspect_queue(&self, key: &crate::commands::PaneKey) -> crate::errors::Result<QueueSummary> {
        let (blocked, queue) = self.tracker.active_queue(key)?;
        Ok(QueueSummary {
            blocked,
            queue: queue
                .into_iter()
                .map(|record| {
                    let cmd = record.execution;
                    let phase = match cmd.reason.as_deref() {
                        Some("outcome_unknown") => "outcome_unknown",
                        _ => record.phase.unwrap_or(cmd.status.as_str()),
                    };
                    QueueEntry {
                        command_id: cmd.id,
                        phase: phase.into(),
                        overdue: record.overdue,
                        elapsed_ms: cmd
                            .completed_at
                            .unwrap_or_else(std::time::Instant::now)
                            .saturating_duration_since(cmd.started_at)
                            .as_millis() as u64,
                    }
                })
                .collect(),
        })
    }

    // r[impl tmux.pane.inspector+2]
    // r[impl tmux.inspector.live+2]
    #[tool(
        name = "inspect-pane",
        title = "Inspect pane",
        description = "Read a plain-text pane tail (up to 64 KiB) and permitted queue phases. Refresh with targetId and optionally knownRevision; omit knownRevision for a full snapshot. Scrollback may contain sensitive commands. Not evidence of command success.",
        annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = true),
        meta = ui_meta(json!({"resourceUri": INSPECTOR_URI})),
        output_schema = rmcp::handler::server::common::schema_for_output::<InspectOutput>()
    )]
    async fn inspect_pane(
        &self,
        Parameters(input): Parameters<InspectInput>,
    ) -> Result<CallToolResult, McpError> {
        let failure = |code, message| {
            Ok(CallToolResult::structured_error(json!(
                InspectOutput::Failure {
                    error: InspectionError { code, message }
                }
            )))
        };
        let lines = input.lines.unwrap_or(100);
        let pane = &input.pane_id;
        if !(1..=500).contains(&lines)
            || !pane
                .strip_prefix('%')
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            return failure("invalid_argument", "Use a pane ID like %4 and 1–500 lines.");
        }
        let resolved = tmux::resolve_socket(input.socket.as_deref());
        let socket = resolved.as_deref();
        if !Self::inspector_visible(&self.policy)
            || self.policy.check_socket(socket).is_err()
            || self.policy.check_pane(pane).is_err()
        {
            return failure("denied", "Pane access denied.");
        }
        let verify_target = async || match self.tracker.inspection_target(pane, socket).await {
            Ok(key) => Ok(key),
            Err(crate::errors::Error::PolicyDenied { .. }) => {
                Err(("denied", "Pane access denied."))
            }
            Err(crate::errors::Error::InvalidArgument { message }) if message == "pane gone" => {
                Err(("gone", "Pane gone."))
            }
            Err(_) => Err(("unavailable", "Pane unavailable.")),
        };
        let target = match verify_target().await {
            Ok(key) => key,
            Err((code, message)) => return failure(code, message),
        };
        let target_id = target.inspection_id();
        if input.target_id.as_ref().is_some_and(|id| id != &target_id) {
            return failure("replaced", "Pane replaced. Inspect it again.");
        }
        let raw = tmux::inspect_capture(pane, lines + 1, socket).await;
        // The post-capture inventory authorizes both the screen and its queue.
        let verified = match verify_target().await {
            Ok(key) if key != target => {
                return failure("replaced", "Pane replaced. Inspect it again.")
            }
            Ok(key) => key,
            Err((code, message)) => return failure(code, message),
        };
        // Screen access alone must not reveal even whether the queue is
        // blocked. Omit both fields rather than reporting an empty queue.
        let summary = self
            .policy
            .check_tool("get-command-result")
            .is_ok()
            .then(|| self.inspect_queue(&verified));
        let (Ok(raw), Ok(summary), Ok(remote)) = (raw, summary.transpose(), tmux::ssh_enabled())
        else {
            return failure("unavailable", "Pane unavailable.");
        };
        if self
            .policy
            .check_session_identity(&raw.session_id, Some(&raw.session_name))
            .is_err()
        {
            return failure("denied", "Pane access denied.");
        }
        let (text, truncated) = tail(&raw.text, lines as usize);
        let snapshot = Inspection {
            pane_id: input.pane_id,
            target_id,
            server_id: verified.server_id(),
            remote,
            session_id: self
                .policy
                .check_tool("list-sessions")
                .is_ok()
                .then_some(raw.session_id),
            window_id: self
                .policy
                .check_tool("list-windows")
                .is_ok()
                .then_some(raw.window_id),
            width: raw.width,
            height: raw.height,
            text,
            truncated,
            summary,
        };
        let revision = snapshot.revision();
        let output = if input.known_revision.as_ref() == Some(&revision) {
            InspectOutput::Unchanged {
                unchanged: true,
                revision,
                target_id: snapshot.target_id,
            }
        } else {
            InspectOutput::Snapshot { revision, snapshot }
        };
        Ok(CallToolResult::structured(json!(output)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{security::SecurityConfig, test_support::TmuxStub, types::ShellType};

    fn server(config: &str) -> TmuxMcpServer {
        let config: SecurityConfig = toml::from_str(config).unwrap();
        TmuxMcpServer::new(
            CommandTracker::new(ShellType::Bash),
            SecurityPolicy::from_config(config).unwrap(),
        )
    }

    #[test]
    fn test_tail_controls_and_utf8_boundaries() {
        assert_eq!(
            tail("\x1b]8;;url\x07\x1b[1m雪\x1b[0m\x1b]8;;\x1b\\\n", 1),
            ("雪".into(), false)
        );
        let (text, truncated) = tail(&"雪".repeat(30_000), 3);
        assert!(truncated);
        assert_eq!(text.len(), 65_535);
        assert_eq!(tail("\n\n", 1), (String::new(), false));
    }

    // r[verify tmux.pane.inspector+2]
    #[tokio::test]
    async fn test_inspector_policy_and_resource_agree() {
        for denied in ["inspect-pane", "list-panes", "capture-pane"] {
            let server = server(&format!("[tools]\nitems = ['{denied}']"));
            assert!(server.inspector_resource().is_none());
            assert!(server.read_inspector().is_err());
            assert!(!server.router.map.contains_key("inspect-pane"));
        }
        let server = server("");
        let tool = json!(server.router.map["inspect-pane"].attr);
        assert_eq!(tool["_meta"]["ui"]["resourceUri"], INSPECTOR_URI);
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["outputSchema"]["type"], "object");
        let listed = json!(server.inspector_resource().unwrap());
        let read = json!(server.read_inspector().unwrap());
        assert_eq!(listed["mimeType"], MIME);
        assert_eq!(read["contents"][0]["mimeType"], MIME);
        assert_eq!(read["contents"][0]["uri"], listed["uri"]);
        assert_eq!(read["contents"][0]["text"], HTML);
    }

    // r[verify tmux.pane.inspector+2]
    #[tokio::test]
    async fn test_inspector_queue_is_target_scoped_and_never_includes_command_text() {
        let mut stub = TmuxStub::new();
        let server = server("");
        let tracker = &server.tracker;
        // Keep the command queued without launching a worker or typing into the pane.
        let _lease = tracker
            .lease_input(&["%1".into()], Some("a"))
            .await
            .unwrap();
        // tmux reports the same server socket through either spelling.
        stub.set_var("TMUX_STUB_SOCKET_PATH", "a");
        assert!(tracker
            .lease_input(&["%1".into()], Some("./a"))
            .await
            .is_err());
        let spec = crate::commands::CommandSpec::new("%1", "echo private").socket("./a");
        let id = tracker.submit(spec).await.unwrap();
        stub.remove_var("TMUX_STUB_SOCKET_PATH");
        let queue_for = async |pane: &str, socket: &str| {
            let key = tracker.inspection_target(pane, Some(socket)).await?;
            server.inspect_queue(&key)
        };
        let summary = json!(queue_for("%1", "a").await.unwrap());
        assert_eq!(summary["blocked"], false);
        let queue = &summary["queue"];
        assert_eq!(queue[0]["commandId"], id.to_string());
        assert_eq!(queue[0]["phase"], "queued");
        assert!(queue[0]["elapsedMs"].is_u64());
        assert_eq!(queue[0]["overdue"], false);
        assert_eq!(queue[0].as_object().unwrap().len(), 4);
        assert!(queue_for("%1", "b").await.unwrap().queue.is_empty());
        assert!(queue_for("%2", "a").await.is_err());
        stub.set_var(
            "TMUX_STUB_TRACKER_PANES",
            "1001\t123457\t4567\t%1\t0\t0\t%1\tbash\talpha",
        );
        assert!(queue_for("%1", "a").await.unwrap().queue.is_empty());
        stub.set_var(
            "TMUX_STUB_TRACKER_PANES",
            "1000\t123456\t1234\t%1\t0\t0\t%1\tbash\talpha",
        );
        tracker.cancel(id).await.unwrap();
        assert!(queue_for("%1", "a").await.unwrap().queue.is_empty());
    }

    // r[verify tmux.inspector.live+2]
    #[tokio::test]
    async fn refresh_checks_target_and_ignores_elapsed_time() {
        let mut stub = TmuxStub::new();
        stub.set_var("TMUX_STUB_CAPTURE_OUTPUT", "original");
        stub.remove_var("TMUX_MCP_SSH");
        let server = server("");
        let _lease = server
            .tracker
            .lease_input(&["%1".into()], None)
            .await
            .unwrap();
        let id = server
            .tracker
            .submit(crate::commands::CommandSpec::new("%1", "true"))
            .await
            .unwrap();
        let inspect = async |args| {
            let input = Parameters(serde_json::from_value(args).unwrap());
            server
                .inspect_pane(input)
                .await
                .unwrap()
                .structured_content
                .unwrap()
        };
        let first = inspect(json!({"paneId":"%1"})).await;
        assert_eq!(first["remote"], false);
        let other = inspect(json!({"paneId":"%1", "socket":"/other/default"})).await;
        assert_ne!(first["serverId"], other["serverId"]);
        assert!(!other.to_string().contains("/other/default"));
        assert_eq!(first["queue"][0]["commandId"], id.to_string());
        assert_eq!(first["blocked"], false);
        assert!(first["targetId"].is_string() && first["revision"].is_string());
        let refresh = || json!({"paneId":"%1", "knownRevision":first["revision"], "targetId":first["targetId"]});
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        assert_eq!(
            inspect(refresh()).await,
            json!({"unchanged":true,"revision":first["revision"],"targetId":first["targetId"]})
        );
        server.tracker.cancel(id).await.unwrap();
        assert_eq!(inspect(refresh()).await["queue"], json!([]));
        stub.set_var("TMUX_STUB_CAPTURE_OUTPUT", "changed");
        let changed = inspect(refresh()).await;
        assert_eq!(changed["text"], "changed");
        assert_ne!(changed["revision"], first["revision"]);
        for (inventory, code) in [
            ("1001\t123457\t4567\t%1\t0\t0\t%1\tbash\talpha", "replaced"),
            ("1001\t123457\t4567\t%2\t0\t0\t%1\tbash\talpha", "gone"),
            ("malformed", "unavailable"),
        ] {
            stub.set_var("TMUX_STUB_TRACKER_PANES", inventory);
            let error = inspect(refresh()).await;
            assert_eq!(error["error"]["code"], code);
            assert!(error.get("text").is_none());
        }
    }

    // r[verify tmux.inspector.live+2]
    #[tokio::test]
    async fn replacement_during_capture_discards_the_screen_even_without_queue_access() {
        let mut stub = TmuxStub::new();
        let log = tempfile::NamedTempFile::new().unwrap();
        stub.set_var("TMUX_STUB_CAPTURE_LOG", log.path());
        stub.set_var("TMUX_STUB_CAPTURE_SLEEP_SECS", "0.2");
        stub.set_var("TMUX_STUB_CAPTURE_OUTPUT", "private-screen");
        let server = server("[tools]\nitems = ['get-command-result']");
        let input = Parameters(serde_json::from_value(json!({"paneId":"%1"})).unwrap());
        let replace = async {
            // The log marks capture start, after the first identity check.
            while log.as_file().metadata().unwrap().len() == 0 {
                tokio::task::yield_now().await;
            }
            stub.set_var(
                "TMUX_STUB_TRACKER_PANES",
                "1001\t123457\t4567\t%1\t0\t0\t%1\tbash\talpha",
            );
        };
        let (result, replaced) = tokio::join!(
            server.inspect_pane(input),
            tokio::time::timeout(std::time::Duration::from_secs(3), replace)
        );
        replaced.unwrap();
        let result = json!(result.unwrap());
        assert_eq!(result["structuredContent"]["error"]["code"], "replaced");
        assert!(!result.to_string().contains("private-screen"));
    }

    // r[verify tmux.inspector.live+2]
    #[tokio::test]
    async fn unknown_outcome_is_visible_without_reason_or_command_text() {
        let mut stub = TmuxStub::new();
        stub.set_var("TMUX_STUB_ERROR_CMD", "send-keys");
        let server = server("");
        let id = server
            .tracker
            .submit(crate::commands::CommandSpec::new("%1", "echo private"))
            .await
            .unwrap();
        let result = server
            .tracker
            .wait(id, std::time::Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!result.wait_timed_out);
        assert_eq!(result.snapshot.reason.as_deref(), Some("outcome_unknown"));
        let key = server.tracker.inspection_target("%1", None).await.unwrap();
        let summary = json!(server.inspect_queue(&key).unwrap());
        assert_eq!(summary["blocked"], true);
        assert_eq!(summary["queue"][0]["phase"], "outcome_unknown");
        assert!(!summary.to_string().contains("private"));
        server.tracker.shutdown().await;
    }

    // r[verify tmux.pane.inspector+2]
    #[tokio::test]
    async fn test_inspector_fallback_and_authorization() {
        let mut stub = TmuxStub::new();
        stub.set_var("TMUX_STUB_CAPTURE_OUTPUT", "first\n  <img src=x>\nlast\n");
        let input = || {
            Parameters(InspectInput {
                pane_id: "%1".into(),
                socket: None,
                lines: Some(2),
                target_id: None,
                known_revision: None,
            })
        };
        for config in [
            "allowed_panes=[]",
            "allowed_sessions=[]",
            "allowed_sockets=[]",
        ] {
            let denied = json!(server(config).inspect_pane(input()).await.unwrap());
            assert_eq!(denied["structuredContent"]["error"]["code"], "denied");
            assert_eq!(denied["isError"], true);
            assert!(!denied.to_string().contains("img"));
        }
        stub.set_var("TMUX_MCP_SSH", "private-ssh-host");
        let full = server("")
            .inspect_pane(input())
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(full["sessionId"], "%1");
        assert_eq!(full["windowId"], "@1");
        assert_eq!(full["remote"], true);
        assert!(!full.to_string().contains("private-ssh-host"));
        let server =
            server("[tools]\nitems = ['get-command-result', 'list-sessions', 'list-windows']");
        let result = json!(server.inspect_pane(input()).await.unwrap());
        let snapshot = &result["structuredContent"];
        assert_eq!(snapshot["text"], "  <img src=x>\nlast");
        assert_eq!(snapshot["truncated"], true);
        assert!(snapshot.get("queue").is_none());
        assert!(snapshot.get("blocked").is_none());
        assert!(snapshot.get("sessionId").is_none());
        assert!(snapshot.get("windowId").is_none());
        assert_eq!(
            &serde_json::from_str::<serde_json::Value>(
                result["content"][0]["text"].as_str().unwrap()
            )
            .unwrap(),
            snapshot
        );
    }
}
