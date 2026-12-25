# tmux-mcp-rs

[![Crates.io Version](https://img.shields.io/crates/v/tmux-mcp-rs)](https://crates.io/crates/tmux-mcp-rs)
[![CI](https://img.shields.io/github/actions/workflow/status/bnomei/tmux-mcp/ci.yml?branch=main)](https://github.com/bnomei/tmux-mcp/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/tmux-mcp-rs)](LICENSE)

Give an MCP client a real tmux terminal, locally or over SSH. Manage sessions, windows and panes, run commands and search buffers. You can attach to the same session while the client works. [Start an isolated session](#start-an-isolated-session) to try it.

Use [ordinary tools](#run-a-command-once) to run a command and collect its exit status even after the output scrolls away. Clients that support [MCP Tasks](#mcp-clients) can follow the same work as a task. Browse [session resources and guides](#resources-and-guides) for context or [inspect a pane](#pane-inspector) to see what’s on screen.

> **The default policy is permissive.** A client can run commands, type into panes, read sensitive output and change sessions. A separate socket isolates terminals, not files or processes. Use a dedicated OS account or container for untrusted work.

## Capabilities

### Access and targeting

r[tmux.config.startup]
The server reads TOML only with `--config`. Invalid policy expressions and unknown tool or group names fail startup rather than silently widening access.

r[tmux.shell.selection]
The CLI detects the foreground shell at dispatch by default. An explicit dialect must match. A mismatch or an unidentified program ends the command as `not_sent` without typing.

r[tmux.policy.scope]
Tool availability follows the build and runtime policy. Composite operations and direct reads require the underlying permissions; command reads and cancellation check their own permissions against the recorded target, including its current session. Only verified destruction permits historical authorization against the last known authorized session.

### Command results

r[tmux.command.admission]
Each accepted `execute-command` adds one §Tracked Command to a FIFO queue for that pane on that server and socket. The server rejects excess work before typing, with at most 32 waiting per pane, and checks the live target again before dispatch. A new call is a new submission, not a retry of the previous ID.

r[tmux.command.receipt]
If a command was accepted but the server cannot authorize the first result read, the error includes its `commandId` without output. Use `get-command-result` with that ID. Never resubmit the command to recover a missing result.

r[tmux.command.wait]
`execute-command` waits 250 ms by default; `get-command-result` defaults to an immediate read. Both accept `waitMs` from 0 to 120000; an elapsed positive wait on unfinished work sets `waitTimedOut` on that snapshot only. Abandoning the wait does not interrupt the command.

r[tmux.command.snapshot]
Version 2 snapshots identify the command and pane and report elapsed time and status. `queued` has no exit code; `running` includes a phase. A shell exit of zero means `completed`, a nonzero exit means `failed` unless cancellation is confirmed, and pane text proves neither.

r[tmux.command.capture]
A final capture contains `text` and `truncated` or an `unavailable` reason, not invented empty output. The server keeps at most the last 64 KiB of attributable text on a UTF-8 boundary and does not recapture on later reads. This is a pane excerpt, not a separate stdout stream.

tmux 3.0 can pad captured rows with spaces. When the command markers show padding, the tracker strips trailing spaces from completed rows, including any intentional spaces before a newline. Raw pane reads remain unchanged.

r[tmux.command.cancel]
`cancel-command` withdraws queued work or requests one interrupt for a verified foreground job. It can refuse an unsafe interrupt; `interrupt_pending` is not confirmation. Exit 130 after that interrupt means `cancelled`, but normal completion can win the race.

r[tmux.command.uncertainty]
An overdue command remains running and keeps its place; queue time does not count toward the threshold. A `tracking_error` distinguishes `not_sent` from `outcome_unknown`. An unknown outcome blocks reuse even after history expires, until late exit proof or verified pane destruction.

r[tmux.command.retention]
Live records and the first five minutes of terminal history are protected from capacity eviction. Shutdown stops dispatch without killing user shells; restarting loses the in-memory IDs and reservations.

r[tmux.input.recipients]
Interactive input is separate from tracked execution. The server checks all recipients, including synchronized panes, and refuses to type if any recipient cannot be verified or is launching a command.

### MCP clients

r[tmux.tasks.negotiation]
The server advertises Tasks only when execution and retrieval are available. A §Native Task is issued only for unfinished work when the current request opts in to `io.modelcontextprotocol/tasks`; its `taskId` is the command ID. Other callers receive an ordinary result, including callers whose command has already finished.

r[tmux.tasks.lifecycle]
`tasks/get` reports working until the result is ready. A nonzero exit or tracking error completes the task with `isError: true` in the nested tool result; confirmed cancellation returns `cancelled` without a result. `tasks/cancel` acknowledges intent, not termination, and `tasks/update` never types into a pane.

r[tmux.tools.results]
Tools return readable text alongside native JSON on success. Whole lists are arrays, `socket-for-path` returns a string, and `find-session` returns an object or explicit `null` for no match, not for denial. Captures include bounds and truncation; mutations without a returned entity acknowledge success with `{"ok":true}`.

r[tmux.buffer.search]
`search-buffer` and `subsearch-buffer` return byte offsets and continuation cursors for bounded searches. Ordinary searches with a progress token report bytes scanned; cancelling the request stops the streaming read.

### Resources and guides

r[tmux.resources.catalog]
Browse `tmux://` resources on the default socket. For example, read `tmux://session/$0/tree` to find the windows and panes in session `$0` without reading terminal output. The server filters before paging by opaque cursor, with up to 100 resources per page. Cache hints are private: zero lifetime for live data and 60 seconds for stable catalogs and packaged files.

r[tmux.resources.changes]
`subscriptions/listen` can invalidate authorized session trees after topology changes made through this server. Reread the tree after a notification or a gap; this is not a feed of external tmux activity.

r[tmux.skills.catalog]
`skills/list` and `skills/get` describe the guides packaged with the binary, including file sizes and SHA-256 digests. `resources/read` serves the exact Markdown at the listed `skill://` URI. Each guide requires its workflow's tools, and reading it grants no extra permissions.

r[tmux.session.handoff]
The `session-handoff` prompt gives a bounded §Session Handoff for an authorized `sessionId` on the default socket, without scrollback or command execution. Argument completion suggests only permitted targets.

### Pane Inspector

r[tmux.pane.inspector+2]
Call `inspect-pane` with `{"paneId":"%4","lines":100}` to read the screen as plain text and JSON. Clients that support MCP Apps can also show the read-only §Pane Inspector (`ui://tmux/inspector.html`). It displays terminal content as literal text and never sends input.

The header identifies Local or SSH and shows a short `serverId` shared by panes on the same tmux server for the life of this MCP process. It never exposes the configured SSH destination. The terminal scrolls within 15 rows. Each refresh replaces the tail (100 rows by default, up to 500 rows or 64 KiB, whichever comes first). Row numbers refer to that snapshot, not all of tmux history.

| Light · Snapshot | Dark · Live |
| :--- | :--- |
| [![Light Pane Inspector showing a test run and one queued command](.github/images/inspector-light.png)](.github/images/inspector-light.png) | [![Dark Pane Inspector following the same test run as more results arrive](.github/images/inspector-dark.png)](.github/images/inspector-dark.png) |

Inspection and refresh require `inspect-pane`, `list-panes` and `capture-pane`. With `get-command-result`, the inspector also shows running and queued commands.

r[tmux.inspector.live+2]
Choose **Live** to refresh the visible pane automatically, or **Pause** to stop. Scroll up or sideways to hold the output while the queue keeps updating. **Jump to latest** returns to the first column and follows new output again. Refresh checks the original `targetId` and permissions every time. A matching `knownRevision` returns `unchanged: true` without another copy of the output. If access is denied or the pane is gone or replaced, the App clears the snapshot and stops polling.

Live uses one read at a time through the host. It polls after 0.5 seconds during execution or changing output, 2 seconds for queued work and 5 seconds when idle. SSH reads run less frequently. Transport failures back off to 30 seconds. The display samples the terminal, so it may miss short-lived output. Use the tracked command result for the actual exit status.

## Use

### Start an isolated session

Install tmux 3.0 or newer and choose one installation method. Source builds require Rust 1.89 or newer. Use `--shell-type auto` for mixed Bash, Zsh and Fish panes.

```sh
cargo install tmux-mcp-rs --locked
# or: brew install bnomei/tmux-mcp/tmux-mcp-rs
# or: npx @bnomei/tmux-mcp-rs --version
# or, from this checkout: cargo build --release --locked
```

Use a private directory you own. Start the session, then register the server with your client (Codex example):

```sh
mkdir -p -m 700 "$HOME/.tmux-agent"
sock="$HOME/.tmux-agent/workspace.sock"
tmux -S "$sock" -f /dev/null new-session -d -s workspace bash
codex mcp add tmux -- tmux-mcp-rs --socket "$sock" --shell-type bash
tmux -S "$sock" attach -t workspace
```

For Claude Code use `claude mcp add --transport stdio tmux -- tmux-mcp-rs --socket "$sock"`. For Docker use `docker run --rm -i ghcr.io/bnomei/tmux-mcp:1.0.0`; its sessions run inside the container. See [packaging](packaging/README.md) or download a [release archive](https://github.com/bnomei/tmux-mcp/releases).

For Amp, set the absolute socket path in `amp.mcpServers`. This example limits the tools shown to the client; enforce access separately in TOML. Use one server per pane.

```json
{
  "amp.mcpServers": {
    "tmux": {
      "command": "tmux-mcp-rs",
      "args": ["--socket", "/home/me/.tmux-agent/workspace.sock"],
      "includeTools": ["list-sessions", "list-windows", "list-panes", "execute-command", "get-command-result", "cancel-command", "capture-pane", "inspect-pane", "list-buffers", "show-buffer", "search-buffer", "subsearch-buffer"]
    }
  }
}
```

### Run a command once

1. Use `list-sessions`, `list-windows` and `list-panes` to find the intended pane. Substitute its exact ID for `%4` below.
2. Call `execute-command` with `{"paneId":"%4","command":"false"}`. An immediate failure can look like this in `structuredContent`:

```json
{"schemaVersion":2,"commandId":"e87d1f50-186b-4881-8499-1ab4e99407f0","paneId":"%4","status":"failed","elapsedMs":18,"exitCode":1,"capture":{"text":"","truncated":false}}
```

3. For unfinished work call `get-command-result` with `{"commandId":"e87d1f50-186b-4881-8499-1ab4e99407f0","waitMs":5000}`, substituting the returned ID. To request interruption use `cancel-command` with just `commandId`. Neither follow-up accepts `socket`.
4. A [2026-07-28 MCP](https://modelcontextprotocol.io/specification/2026-07-28) host receiving `resultType: "task"` polls `tasks/get` instead. Check the nested exit status, not just the outer task status. Never resubmit after an ambiguous response; inspect the pane and switch to a fresh isolated pane if the outcome remains unknown.

Use the [Pane Inspector](#pane-inspector) for live context. Even plain text can expose secrets. If your client doesn’t discover skills over MCP, install the [command guide](skills/tmux-via-mcp/SKILL.md) and [buffer guide](skills/tmux-buffer-explorer/SKILL.md) manually.

### Configuration reference

Run `tmux-mcp-rs --config /path/to/config.toml`. This example targets an existing remote Zsh pane. Remove `[ssh]` for local use, adjust the paths and IDs, and choose patterns for your workload.

```toml
[shell]
type = "zsh"

[ssh]
remote = "user@host"

[security]
enabled = true
allow_execute_command = true
allow_send_keys = false
allow_kill = false
allow_create = false
allow_split = false
allow_rename = false
allow_move = false
allow_capture = true
allow_list = true
allowed_sockets = ["/tmp/tmux-mcp-agent.sock"]
allowed_sessions = ["workspace"]
allowed_panes = ["%1"]
allowed_buffer_paths = ["/srv/tmux-mcp-buffers"]

[security.command_filter]
mode = "allowlist"
patterns = ["^pwd$", "^git status$"]

[security.tools]
mode = "deny"
items = ["@raw-input"]

[tracking]
capture_initial_lines = 1000
capture_max_lines = 16000
completed_retention_minutes = 240
max_entries = 1000
tracking_deadline_seconds = 600

[search]
streaming_threshold_bytes = 262144
```

| Setting | Highest precedence first |
| --- | --- |
| Socket | Per-call `socket` where supported, `--socket`, `TMUX_MCP_SOCKET`, tmux default. Set `--socket /tmp/tmux-mcp-agent.sock` for the example above. |
| SSH | `--ssh`, `[ssh].remote`, `TMUX_MCP_SSH`, local. Put the destination last; socket paths refer to the remote host. |
| Shell | `[shell].type`, `--shell-type`, `auto`. Pin `bash`, `zsh` or `fish` only when that dialect is required. Rust callers use `ShellType::Unknown` for detection. |
| Tools | `TMUX_MCP_TOOLS`, `[security.tools]`, deny nothing. `RUST_LOG` controls diagnostics on stderr. |

By default security checks are enabled, coarse permissions are on and the command filter is off. `save-buffer` and `load-buffer` use a restricted temporary directory unless you configure allowed directories. Command patterns are not a shell sandbox. For a read-only profile set `TMUX_MCP_TOOLS=allow:@read`; to add execution without cancellation append `,execute-command`. Compile out interactive input with `cargo build --release --no-default-features --features rayon,rapidfuzz`.

### Rust callers

Use `tmux_mcp_rs::serve_stdio` to host the server. For direct tracking, create a `commands::CommandTracker` with `with_tracking`, submit `CommandSpec::new("%4", "pwd")`, then use the returned `CommandId` with `snapshot`, `wait` or `cancel`. Call `shutdown` before dropping the runtime. Low-level `tmux` process helpers are trusted Rust APIs outside MCP policy.

## Navigation

- [Glossary](GLOSSARY.md) and [contributor guidance](AGENTS.md) explain ownership and verification.
- [CLI](src/main.rs), [library](src/lib.rs), [MCP adapter](src/server.rs) and [policy](src/security.rs) define startup and tool availability.
- [Tracker](src/commands.rs) and [tmux adapter](src/tmux.rs) own command outcomes and local or remote I/O.
- [CLI tests](tests/cli.rs), [search tests](tests/search.rs) and [isolated tmux workflows](tests/integration.rs) cover the public interfaces.
- [Changelog](CHANGELOG.md) · [Release guide](docs/RELEASE.md) · [MIT license](LICENSE)
