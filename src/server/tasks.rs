//! Command tools and Native Tasks share one Tracked Command record. A completed
//! task means the tool result is ready, even when it reports a failed shell exit.
use super::*;
use crate::commands::{CommandRecord, CommandSpec};
use rmcp::model::{
    CallToolResponse, ClientCapabilities, CreateTaskResult, DetailedTask, GetTaskResult,
    ProtocolVersion, Task, TaskPayload, TaskStatus,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Execute {
    pane_id: String,
    /// One shell line. Use the separately authorized input tools for interactive programs.
    command: String,
    socket: Option<String>,
    delay_ms: Option<u64>,
    /// Wait for completion before returning a handle (default 250 ms, 0 for immediate return).
    #[schemars(range(max = 120000))]
    wait_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Get {
    command_id: String,
    #[schemars(range(max = 120000))]
    wait_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cancel {
    command_id: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
enum Capture<'a> {
    Available { text: &'a str, truncated: bool },
    Unavailable { unavailable: &'a str },
}

#[derive(Serialize, JsonSchema)]
struct Rejection<'a> {
    code: &'a str,
    message: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Outcome<'a> {
    Snapshot {
        schema_version: u8,
        command_id: &'a str,
        pane_id: &'a str,
        status: CommandStatus,
        elapsed_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        phase: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        overdue: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        capture: Option<Capture<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        wait_timed_out: Option<bool>,
    },
    AcceptedUnavailable {
        command_id: &'a str,
        error: Rejection<'a>,
    },
    Rejected {
        error: Rejection<'a>,
    },
}

fn rejected(code: &str, message: impl ToString) -> CallToolResult {
    structured_error_output(&Outcome::Rejected {
        error: Rejection {
            code,
            message: message.to_string(),
        },
    })
}

// r[impl tmux.command.snapshot]
fn project(record: &CommandRecord, timed_out: bool) -> CallToolResult {
    let cmd = &record.execution;
    let terminal = cmd.status.is_terminal();
    let result = Outcome::Snapshot {
        schema_version: 2,
        command_id: &cmd.id,
        pane_id: &cmd.pane_id,
        status: cmd.status,
        elapsed_ms: cmd
            .completed_at
            .unwrap_or_else(std::time::Instant::now)
            .saturating_duration_since(cmd.started_at)
            .as_millis() as u64,
        phase: record.phase,
        overdue: record.overdue.then_some(true),
        exit_code: cmd.exit_code,
        reason: cmd.reason.as_deref(),
        capture: terminal.then(|| match &cmd.output {
            Some(text) => Capture::Available {
                text,
                truncated: cmd.output_truncated,
            },
            None => Capture::Unavailable {
                unavailable: "No isolated command output",
            },
        }),
        wait_timed_out: (timed_out && !terminal).then_some(true),
    };
    if matches!(
        cmd.status,
        CommandStatus::Failed | CommandStatus::TrackingError
    ) {
        structured_error_output(&result)
    } else {
        structured_output(&result)
    }
}

// Discovery advertises support, but only the current request can opt in.
// r[impl tmux.tasks.negotiation]
fn opted_in(ctx: &RequestContext<RoleServer>) -> bool {
    ctx.meta.protocol_version() == Some(ProtocolVersion::V_2026_07_28)
        && ctx
            .meta
            .client_capabilities()
            .is_some_and(|c| c.supports_tasks())
}

fn task(record: &CommandRecord) -> Task {
    let cmd = &record.execution;
    let stamp = |t| {
        OffsetDateTime::from(t)
            .format(&Rfc3339)
            .expect("system timestamp")
    };
    let status = match cmd.status {
        CommandStatus::Cancelled => TaskStatus::Cancelled,
        CommandStatus::Queued | CommandStatus::Running => TaskStatus::Working,
        _ => TaskStatus::Completed,
    };
    let mut task = Task::new(
        &cmd.id,
        status,
        stamp(record.created_at),
        stamp(record.updated_at),
    );
    let phase = cmd
        .reason
        .as_deref()
        .or(record.phase)
        .unwrap_or_else(|| cmd.status.as_str());
    task.status_message = Some(if record.overdue {
        format!("{phase} (overdue)")
    } else {
        phase.into()
    });
    if cmd.status.is_terminal() {
        task.ttl_ms = Some(
            record
                .updated_at
                .duration_since(record.created_at)
                .unwrap_or_default()
                .as_millis() as u64
                + 300_000,
        );
    } else {
        task.poll_interval_ms = Some(1000);
    }
    task
}

#[tool_router(router = command_tool_router, vis = "pub(super)")]
impl TmuxMcpServer {
    #[tool(name="execute-command", title="Execute command", description="Queue one tracked shell line in a pane. Use the returned commandId to wait or cancel. Never resubmit on timeout.", annotations(open_world_hint=true, destructive_hint=true, idempotent_hint=false), output_schema=rmcp::handler::server::common::schema_for_output::<Outcome>() )]
    async fn execute_command(
        &self,
        Parameters(input): Parameters<Execute>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let wait = input.wait_ms.unwrap_or(250);
        if wait > 120_000 {
            return Ok(rejected("invalid_wait", "waitMs exceeds 120000").into());
        }
        let mut spec = CommandSpec::new(input.pane_id, input.command);
        if let Some(socket) = input.socket {
            spec = spec.socket(socket);
        }
        if let Some(delay) = input.delay_ms {
            spec = spec.delay_ms(delay);
        }
        let id = match self.tracker.submit(spec).await {
            Ok(id) => id.to_string(),
            Err(e) => return Ok(rejected("not_sent", e).into()),
        };
        // Once admitted, a failed observation must still return the command ID.
        // Reporting it as not sent could lead the client to submit twice.
        // r[impl tmux.command.receipt]
        Ok(self.observe_command(&id, wait, opted_in(&ctx)).await.unwrap_or_else(|_| {
            structured_error_output(&Outcome::AcceptedUnavailable {
                command_id: &id,
                error: Rejection {
                    code: "unavailable",
                    message: "Command accepted, but its result is unavailable. Do not resubmit. Use get-command-result with this commandId.".into(),
                },
            }).into()
        }))
    }

    #[tool(name="get-command-result", title="Get command result", description="Read a command by ID. waitMs waits up to 120000 ms without cancelling the job.", annotations(read_only_hint=true,idempotent_hint=true), output_schema=rmcp::handler::server::common::schema_for_output::<Outcome>())]
    async fn get_command_result(
        &self,
        Parameters(input): Parameters<Get>,
    ) -> Result<CallToolResponse, McpError> {
        let wait = input.wait_ms.unwrap_or_default();
        if wait > 120_000 {
            return Ok(rejected("invalid_wait", "waitMs exceeds 120000").into());
        }
        if let Err(e) = self
            .tracker
            .authorize_command(&input.command_id, "get-command-result")
            .await
        {
            return Ok(rejected("unavailable", e).into());
        }
        Ok(self
            .observe_command(&input.command_id, wait, false)
            .await
            .unwrap_or_else(Into::into))
    }

    #[tool(name="cancel-command", title="Cancel command", description="Withdraw queued work or request a single interrupt. A running command is not confirmed cancelled.", annotations(destructive_hint=true,idempotent_hint=true,open_world_hint=true), output_schema=rmcp::handler::server::common::schema_for_output::<Outcome>())]
    async fn cancel_command(
        &self,
        Parameters(input): Parameters<Cancel>,
    ) -> Result<CallToolResult, McpError> {
        let id = &input.command_id;
        if let Err(e) = self.tracker.authorize_command(id, "cancel-command").await {
            return Ok(rejected("unavailable", e));
        }
        if let Err(e) = self
            .tracker
            .authorize_command(id, "get-command-result")
            .await
        {
            return Ok(rejected("unavailable", e));
        }
        if let Err(e) = self.tracker.cancel_command(id).await {
            return Ok(rejected("cancel_refused", e));
        }
        Ok(match self.tracker.record(id, false).await {
            Some(r) => project(&r, false),
            None => rejected("unavailable", "Command expired"),
        })
    }
}

impl TmuxMcpServer {
    // r[impl tmux.command.wait]
    async fn observe_command(
        &self,
        id: &str,
        wait: u64,
        issue: bool,
    ) -> Result<CallToolResponse, CallToolResult> {
        if wait > 0 {
            if let Err(e) = self.tracker.wait_for(id, wait).await {
                return Err(rejected("wait_failed", e));
            }
        }
        if let Err(e) = self
            .tracker
            .authorize_command(id, "get-command-result")
            .await
        {
            return Err(rejected("unavailable", e));
        }
        // Completion can win during the wait or authorization. The tracker
        // decides issuance and copies the snapshot under the same lock.
        let Some(record) = self.tracker.record(id, issue).await else {
            return Err(rejected("unavailable", "Command expired"));
        };
        if issue && record.native && !record.execution.status.is_terminal() {
            Ok(CallToolResponse::Task(CreateTaskResult::new(task(&record))))
        } else {
            Ok(project(&record, wait > 0).into())
        }
    }

    // Task IDs reuse command IDs, but a follow-up cannot turn an ordinary
    // command into a Native Task. Denied and unissued IDs look alike.
    pub(super) async fn native_record(
        &self,
        ctx: &RequestContext<RoleServer>,
        id: &str,
        tool: &str,
    ) -> Result<CommandRecord, McpError> {
        if !opted_in(ctx) {
            return Err(McpError::missing_required_client_capability(
                ClientCapabilities::builder().enable_tasks().build(),
            ));
        }
        let unavailable = || McpError::invalid_params("Unknown or unavailable task", None);
        self.tracker
            .authorize_command(id, tool)
            .await
            .map_err(|_| unavailable())?;
        self.tracker
            .record(id, false)
            .await
            .filter(|r| r.native)
            .ok_or_else(unavailable)
    }
}

// r[impl tmux.tasks.lifecycle]
pub(super) fn result(record: &CommandRecord) -> Result<GetTaskResult, McpError> {
    let base = task(record);
    let payload = match base.status {
        TaskStatus::Working => TaskPayload::Working,
        TaskStatus::Cancelled => TaskPayload::Cancelled,
        _ => TaskPayload::Completed {
            result: serde_json::to_value(project(record, false))
                .ok()
                .and_then(|v| v.as_object().cloned())
                .ok_or_else(|| McpError::internal_error("Invalid command result", None))?,
        },
    };
    Ok(GetTaskResult::new(DetailedTask::new(base, payload)))
}
