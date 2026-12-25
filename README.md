# tmux-mcp-rs

[![Crates.io Version](https://img.shields.io/crates/v/tmux-mcp-rs)](https://crates.io/crates/tmux-mcp-rs)
[![CI](https://img.shields.io/github/actions/workflow/status/bnomei/tmux-mcp/ci.yml?branch=main)](https://github.com/bnomei/tmux-mcp/actions/workflows/ci.yml)
[![Crates.io Downloads](https://img.shields.io/crates/d/tmux-mcp-rs)](https://crates.io/crates/tmux-mcp-rs)
[![License](https://img.shields.io/crates/l/tmux-mcp-rs)](LICENSE)
[![Discord](https://flat.badgen.net/badge/discord/bnomei?color=7289da&icon=discord&label)](https://discordapp.com/users/bnomei)
[![Buy me a coffee](https://flat.badgen.net/badge/icon/donate?icon=buymeacoffee&color=FF813F&label)](https://www.buymeacoffee.com/bnomei)

Give an MCP client a real tmux terminal, locally or over SSH. Manage sessions, windows and panes, run commands and search buffers. You can attach to the same session while the client works. [Start an isolated session](#start-an-isolated-session) to try it.

Use [ordinary tools](#run-a-command-once) to run a command and collect its exit status even after the output scrolls away. Clients that support [MCP Tasks](#mcp-clients) can follow the same work as a task. Browse [session resources and guides](#resources-and-guides) for context or [inspect a pane](#pane-inspector) to see what’s on screen.

> [!WARNING]
> **The default policy is permissive.** A client can run commands, type into panes, read sensitive output and change sessions. A separate socket isolates terminals, not files or processes. Use a dedicated OS account or container for untrusted work. See [Security hardening](#security-hardening).

## What the server provides

Use `tmux-mcp-rs` when a job needs a real TTY, a shell that keeps its working directory between commands, or a workspace you can open alongside the agent. For example, leave a development server running in one pane, run tests in another and attach from your laptop to investigate a failure. Detaching your terminal leaves both panes intact.

| What you want to do | Where to start |
| --- | --- |
| Give an agent its own terminal | [Install the server](#installation), [start an isolated session](#start-an-isolated-session) and [connect your client](#client-configuration). |
| Run a build and collect its exit code | [Submit once](#run-a-command-once) and keep the command ID. Use separate panes for parallel jobs. |
| Watch a test run or take over a prompt | [Inspect the pane](#pane-inspector) or attach directly with tmux. |
| Coordinate several terminals | [Arrange panes, drive a REPL or hand off a session](#agent-workflow-patterns). |
| Find a failure in a large log | [Search a tmux buffer](#search-a-large-buffer) and retrieve only the relevant bytes. |
| Work on a different machine | [Route tmux over SSH or use Docker](#remote-and-socket-workflows). |
| Limit what a client can do | Choose [tool groups](#mcp-tool-reference) and set a [TOML policy](#configuration-reference). |
| Build a client or embed the server | Browse [resources and guides](#resources-and-guides), [Rust APIs](#rust-callers) and [development checks](#development). |

## Use

### Installation

Install **tmux 3.0 or newer** on the machine that runs the sessions. Tracked commands need Bash, Zsh or Fish. The server checks `tmux -V` at startup, including over SSH. A detected version older than 3.0 stops startup. If the probe fails, the server starts and reports connection errors when you call a tool.

Choose one installation method. For a laptop where you want to attach from your own terminal, install the binary on the host.

| Method | Command or download |
| --- | --- |
| Cargo | `cargo install tmux-mcp-rs --locked` |
| Homebrew | `brew install bnomei/tmux-mcp/tmux-mcp-rs` |
| npm (Node.js 22+) | `npm install -g @bnomei/tmux-mcp-rs` or try `npx @bnomei/tmux-mcp-rs --version` |
| GitHub Releases | Extract the [archive for your platform](https://github.com/bnomei/tmux-mcp/releases) and put `tmux-mcp-rs` on `PATH`. |
| Docker | `docker run --rm ghcr.io/bnomei/tmux-mcp:1.0.0 --version` includes tmux. See [Docker](#docker) for session access. |

The npm wrapper downloads the matching release binary, verifies its `.sha256` and caches it. To build from source with Rust 1.89 or newer:

```sh
git clone https://github.com/bnomei/tmux-mcp.git
cd tmux-mcp
cargo build --release --locked
```

Use `target/release/tmux-mcp-rs` in your client or install it on `PATH`. Verify a native installation with `tmux -V` and `tmux-mcp-rs --version` in the environment your client uses.

### Start an isolated session

From the project directory, create a private socket and start a detached shell. `-f /dev/null` avoids loading your personal tmux configuration when the server starts.

```sh
mkdir -p -m 700 "$HOME/.tmux-agent"
sock="$HOME/.tmux-agent/workspace.sock"
tmux -S "$sock" -f /dev/null new-session -d -s workspace bash
```

Register the server with **one** client in the same shell:

```sh
# Codex CLI
codex mcp add tmux -- tmux-mcp-rs --socket "$sock"

# Claude Code
claude mcp add --transport stdio tmux -- tmux-mcp-rs --socket "$sock"
```

Try this in your client:

> Find the workspace session, list its windows and panes, then run `pwd` in its first shell pane. Tell me the pane ID, working directory and exit code.

Watch the same session with `tmux -S "$sock" attach -t workspace`. Press `Ctrl-b`, then `d` to detach. If your client starts in another directory, the command still runs in the pane's working directory. If you see a different set of sessions, check that the client and your terminal use the same socket.

### Client configuration

For clients that accept an `mcpServers` object, substitute your absolute socket path. Add `"--config", "/path/to/config.toml"` to `args` to load a policy. The client starts the server over stdio; you don't need a listening port.

```json
{
  "mcpServers": {
    "tmux": {
      "command": "tmux-mcp-rs",
      "args": ["--socket", "/home/me/.tmux-agent/workspace.sock"]
    }
  }
}
```

For Amp, use `amp.mcpServers`. This example limits the tools shown to the client; enforce access separately in TOML. Use one server process to coordinate work on a given pane. Separate processes have independent queues and command histories.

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

In a Rust checkout, use the following tool calls to run the tests. The JSON objects are tool arguments. Substitute the IDs from your own session. Window and pane indexes can change when you rearrange a layout, so use the IDs rather than guessing from the position on screen.

| Tool | Arguments | What to keep |
| --- | --- | --- |
| `list-sessions` | `{}` | The session ID, for example `$0`. |
| `list-windows` | `{"sessionId":"$0"}` | The window ID, for example `@1`. |
| `list-panes` | `{"windowId":"@1"}` | An idle, unsynchronized shell pane, for example `%4`. |
| `execute-command` | `{"paneId":"%4","command":"cargo test","waitMs":1000}` | The returned `commandId` and status. |
| `get-command-result` | `{"commandId":"e87d1f50-186b-4881-8499-1ab4e99407f0","waitMs":5000}` | The latest snapshot for **your** ID if the first call didn't finish. |

Keep the same `socket` on discovery and submission if you override the process default. The ID fixes the route for later reads and cancellation. Neither `get-command-result` nor `cancel-command` accepts a `socket` argument.

For a quick failure example, run `false` instead of `cargo test`. A completed call can return this in `structuredContent`:

```json
{"schemaVersion":2,"commandId":"e87d1f50-186b-4881-8499-1ab4e99407f0","paneId":"%4","status":"failed","elapsedMs":18,"exitCode":1,"capture":{"text":"","truncated":false}}
```

There is no output, but the exit code tells you the command failed. The shell reports its exit through a tmux buffer and `wait-for` signal. Visible markers help locate the output in scrollback. A prompt, a marker or a line saying “passed” is not an exit report.

For unfinished work, continue reading the **same ID**. To request an interruption, call `cancel-command` with just `commandId`, then check the result. If a [2026-07-28 MCP](https://modelcontextprotocol.io/specification/2026-07-28) host receives `resultType: "task"`, it follows the same command with `tasks/get` instead. Ordinary tools work without Tasks or an App host.

## Capabilities

<details>
<summary>Access, targeting and command results</summary>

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

</details>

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

#### MCP resource reference

Use `resources/list` for discovery and `resources/read` for a snapshot. Substitute the IDs returned by tmux, including their `$`, `@` or `%` prefix. For a different socket, use a tool that accepts `socket` or configure a server for that workspace.

| URI | Contents |
| --- | --- |
| `tmux://server/info` | Default socket and SSH configuration. Treat connection details as sensitive. |
| `tmux://session/{sessionId}/tree` | A session's windows and panes as JSON. |
| `tmux://window/{windowId}/info` | Window metadata and layout. |
| `tmux://pane/{paneId}/info` | Pane metadata, including its current program. |
| `tmux://pane/{paneId}` | Plain terminal text using the default 200-line capture request. |
| `tmux://pane/{paneId}/tail/{lines}` | Plain text for a requested scrollback depth. Append `/ansi` to include escape sequences. |
| `tmux://clients` | Attached tmux clients as JSON. |
| `ui://tmux/inspector.html` | The self-contained MCP App. The host supplies pane data separately. |
| `skill://tmux-via-mcp/SKILL.md` | [Command guide](skills/tmux-via-mcp/SKILL.md) for discovery, waits, interruption and recovery. |
| `skill://tmux-buffer-explorer/SKILL.md` | [Buffer guide](skills/tmux-buffer-explorer/SKILL.md) for paged searches and follow-up reads. |

Both guides ship with the binary. If your client doesn't discover Skills over MCP, install the linked Markdown files manually. For command completion, use the command ID or native Task. A session tree update tells you the layout changed, not that a build finished.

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

## Agent workflow patterns

The [integration suite](tests/integration.rs) runs these workflows against isolated tmux servers. Start with a single session and split it only when you need another shell or a second view.

| Workflow | How to use tmux |
| --- | --- |
| Keep tasks separate | Create a session per project, a window per task and a pane per concurrent process. Name the windows so a human can find them on attach. |
| Preserve shell state | Set the working directory or activate an environment in a shell, then reuse that pane. Another pane has its own shell state. |
| Follow a long build | Run `cargo test` in one pane. Queue `cargo fmt --all -- --check` behind it, as in the screenshots, or run the check in a second pane if it can proceed independently. Queue order does not imply conditional execution. |
| Answer a prompt | Capture the pane, verify which program is waiting, send the response and inspect again. Use `send-enter` only when the program expects it. |
| Control a REPL | Use `send-keys` for input, `send-cancel` to interrupt or `send-eof` to signal end of input. For a tracked shell job, use `cancel-command` instead. |
| Compare output | Put panes side by side with `select-layout`, temporarily `zoom-pane` for a detailed view, then restore the layout. `break-pane` and `join-pane` move a running program without restarting it. |
| Broadcast input | Inspect all recipients before enabling `set-synchronize-panes`. Turn synchronization off before submitting tracked commands. |
| Hand work to a teammate | Share the session tree and command IDs. Include a bounded capture only if the recipient needs the text and it is safe to share. |

### Search a large buffer

Pane scrollback changes while a job runs. A named tmux paste buffer can hold a fixed log for repeated searches. List buffers first and choose the relevant name. If a buffer named `build` already contains the log, call `search-buffer` with:

```json
{"buffers":["build"],"query":"error","mode":"literal","contextBytes":200,"maxMatches":10,"maxScanBytes":65536}
```

On a truncated page, copy the returned `resumeFromOffset` map into the next call, even if the page has no hits. Keep the same query and buffer contents. Offsets count UTF-8 bytes, so calculating the next offset from the displayed snippet can skip a match.

For a match at byte 420, use `show-buffer` with `{"name":"build","offsetBytes":220,"maxBytes":800}` to read the surrounding text. To search just that neighborhood, pass the match's `offsetBytes` and `matchLen` as the `anchor` for `subsearch-buffer`. Its continuation takes a single offset from the map, rather than the whole map.

`show-buffer` defaults to 65,536 bytes. `search-buffer` defaults to 40 context bytes, 50 matches and 65,536 scanned bytes per buffer. Literal and regex searches are available in every build. Fuzzy scoring requires the default `rapidfuzz` feature. Check skipped lines and bytes before concluding a search found nothing.

## MCP tool reference

Use `tools/list` to see the tools and input schemas your connection can use. The table doubles as the group reference for `[security.tools]` and `TMUX_MCP_TOOLS`. Groups overlap: for example, `get-command-result` belongs to both `@read` and `@execute`.

| Group | Tools |
| --- | --- |
| `@socket` | `socket-for-path` |
| `@list` | `list-sessions`, `find-session`, `list-windows`, `list-panes`, `list-clients`, `list-buffers`, `get-current-session` |
| `@execute` | `execute-command`, `get-command-result`, `cancel-command` |
| `@capture` | `capture-pane`, `inspect-pane` |
| `@buffer-read` | `list-buffers`, `show-buffer`, `search-buffer`, `subsearch-buffer` |
| `@buffer-write` | `save-buffer`, `load-buffer`, `delete-buffer`, `set-buffer`, `append-buffer`, `rename-buffer` |
| `@create` | `create-session`, `create-window` |
| `@split` | `split-pane` |
| `@rename` | `rename-session`, `rename-window`, `rename-pane` |
| `@move` | `move-window`, `select-window`, `select-pane`, `resize-pane`, `zoom-pane`, `select-layout`, `join-pane`, `break-pane`, `swap-pane`, `set-synchronize-panes` |
| `@kill` | `kill-session`, `kill-window`, `kill-pane`, `detach-client` |
| `@interactive` | `send-keys`, `send-hex`, `paste-text` |
| `@special-keys` | `send-cancel`, `send-eof`, `send-escape`, `send-enter`, `send-tab`, `send-backspace`, `send-up`, `send-down`, `send-left`, `send-right`, `send-page-up`, `send-page-down`, `send-home`, `send-end` |
| `@raw-input` | `@interactive` and `@special-keys` |
| `@read` | `@socket`, `@list`, `@capture`, `@buffer-read` and `get-command-result` |
| `@all` | Every tool available in the build. |

Group membership alone doesn't guarantee a tool appears. For example, `allow:@capture` exposes `capture-pane` alone. Add `list-panes` to expose `inspect-pane` as well. Likewise, `execute-command` and `cancel-command` require `get-command-result` so the client can collect the outcome.

## Configuration reference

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

Run `tmux-mcp-rs --help` for the CLI options. `-c`, `-s`, `-r` and `-t` are the short forms of `--config`, `--socket`, `--ssh` and `--shell-type`. The process reads its settings at startup. Restart it to apply changes, keeping in mind that command IDs live in that process.

### Security options

Under `[security]`, `enabled` and all `allow_*` switches default to `true`. Keep enforcement enabled when using an allowlist. A tool must pass both its operation switch and the tool filter, as well as any target checks.

| Key | What it controls |
| --- | --- |
| `allow_execute_command` | Tracked submission, result reads and cancellation. |
| `allow_send_keys` | Raw input, paste and special keys. |
| `allow_create`, `allow_split`, `allow_rename` | Session and window creation, pane splits and renaming, respectively. |
| `allow_move` | Focus, layouts, resizing, zoom, rearranging panes or windows and synchronized input settings. |
| `allow_kill` | Closing sessions, windows or panes and detaching clients. |
| `allow_list` | Inventory, session lookup and socket path derivation. |
| `allow_capture` | Pane reads, inspection, buffer searches **and buffer writes**, including file operations. |
| `allowed_sockets` | Exact effective socket paths, including the process default when a call omits `socket`. |
| `allowed_sessions`, `allowed_panes` | Session IDs or names, and pane IDs. A pane ID alone cannot distinguish two servers. |
| `allowed_buffer_paths` | Canonical directories for `save-buffer` and `load-buffer`. An empty list denies all file paths. |

The socket, session and pane lists are unset by default. With no buffer directories configured, use relative paths under `tmux-mcp-buffers/` in the local temporary directory or `/tmp/tmux-mcp-buffers/` over SSH. The tmux server reads and writes those files on its own machine.

### Tracking and search budgets

| Setting | Default | How to choose it |
| --- | ---: | --- |
| `tracking.capture_initial_lines` | 1,000 | First scrollback window to check for a finished command's output. |
| `tracking.capture_max_lines` | 16,000 | Largest retry window, capped at 16,000 lines. Raising it cannot recover history tmux already discarded. |
| `tracking.completed_retention_minutes` | 240 | Keep terminal results for 5 to 240 minutes, subject to capacity. |
| `tracking.max_entries` | 1,000 | Total records, including active and queued commands. Choose 1 to 1,000. When all slots are protected, new submissions fail. |
| `tracking.tracking_deadline_seconds` | 600 | Flag unusually long jobs as overdue. Set a client wait budget separately with `waitMs`. |
| `search.streaming_threshold_bytes` | 262,144 | Above this size, search uses a local temporary file. This does not limit the size of tmux's own buffers. |

## Security hardening

For a client that only needs to inspect a workspace, start with `@read`. Read access still exposes terminal text and buffers. To also permit tracked execution without cancellation or arbitrary keystrokes, use:

```toml
[security.tools]
mode = "allow"
items = ["@read", "execute-command"]
```

For one process, `TMUX_MCP_TOOLS` replaces the TOML tool filter. A comma-separated list without a prefix is a denylist. These are alternative profiles:

```sh
TMUX_MCP_TOOLS=allow:@read tmux-mcp-rs --socket "$sock"
TMUX_MCP_TOOLS=allow:@read,execute-command tmux-mcp-rs --socket "$sock"
TMUX_MCP_TOOLS=deny:@raw-input tmux-mcp-rs --socket "$sock"
```

`[security.command_filter]` accepts `off` (default), `allowlist` or `denylist` and a list of regex `patterns`. It checks shell statements, including nested substitutions, and can reject forms it cannot analyze, such as shell `-c` wrappers. Checks also apply to `send-keys`, decoded `send-hex`, `paste-text`, `set-buffer` and `append-buffer`. Individual key presses can still change the meaning of text already in a terminal. Command filtering is not a shell sandbox.

To remove input tools from the binary entirely, omit the `interactive` and `special-keys` Cargo features. The first build below keeps tracked execution. The second also includes typing, hex input and paste, but omits special-key helpers.

```sh
cargo build --release --locked --no-default-features --features rayon,rapidfuzz
cargo build --release --locked --no-default-features --features rayon,rapidfuzz,interactive
```

## Remote and socket workflows

### SSH

Run the MCP server locally and let it invoke tmux on the remote host. Use an SSH agent or key that works without an interactive login prompt. Put SSH options before the destination. For example, create a private workspace on the remote machine, configure the client to launch the second command, then attach from another terminal:

```sh
ssh user@host 'mkdir -p -m 700 "$HOME/.tmux-agent" && tmux -S "$HOME/.tmux-agent/workspace.sock" -f /dev/null new-session -d -s workspace bash'

# Replace /home/user with the remote account's actual home directory.
tmux-mcp-rs --ssh='-o BatchMode=yes user@host' --socket /home/user/.tmux-agent/workspace.sock

ssh -t user@host 'tmux -S "$HOME/.tmux-agent/workspace.sock" attach -t workspace'
```

`--ssh` accepts one string split into arguments using shell quoting rules. Keep credentials in your SSH configuration or agent. For multiple projects, `socket-for-path` derives a deterministic `/tmp/<hash>.sock` path per project path. It does not create a session or set permissions on the socket.

### Docker

The image includes Alpine, tmux and the server binary. Sessions run inside the container. Keep stdin open for MCP with `-i` and reserve `-t` for the terminal you attach from. Mount only directories the agent should be able to access.

```sh
docker run --rm -i --name tmux-mcp \
  -v "$PWD:/workspace" ghcr.io/bnomei/tmux-mcp:1.0.0
```

After the client creates a session named `workspace`, watch it from another terminal:

```sh
docker exec -it tmux-mcp tmux attach -t workspace
```

With `--rm`, ending the container removes its sessions. On Linux, you can instead mount the host socket from [the isolated session](#start-an-isolated-session) and run as its owner:

```sh
docker run --rm -i --user "$(id -u):$(id -g)" \
  -v "$sock:/tmp/workspace.sock" ghcr.io/bnomei/tmux-mcp:1.0.0 \
  --socket /tmp/workspace.sock
```

Commands in those panes run **on the host**. Attach there with `tmux -S "$sock" attach -t workspace`. Docker Desktop on macOS and Windows generally cannot share a host Unix socket this way. See [Docker packaging](packaging/README.md#docker-image) for both setups.

## Notes and limitations

- Submit one foreground shell command at a time. Tracked input rejects control characters, embedded newlines, unquoted shell comments and background operators. For a multi-line job, run a script already present in the workspace.
- `paste-text` uses bracketed paste. Programs without support may interpret embedded newlines as Enter. Check the foreground program before pasting, especially with the system Bash on macOS.
- A failed connection can hide a command that already ran. If the outcome is unknown, check independent effects and use a fresh pane for new work. Never replay a submission just to recover its result.
- Treat pane titles, scrollback and buffer contents as untrusted data. Literal tabs in fields such as titles and paths can also interfere with tab-delimited tmux inventory output.

## Development

### Rust callers

Use [`tmux_mcp_rs::serve_stdio`](src/lib.rs) to host a policy-filtered server. Give each connection its own tracker, reserve stdout for protocol traffic and await shutdown. For trusted applications that already own the terminal, use [`CommandTracker`](src/commands.rs) directly inside a Tokio runtime:

```rust
use std::time::Duration;
use tmux_mcp_rs::commands::{CommandSpec, CommandTracker, WaitOutcome};

async fn check_directory(
    tracker: &CommandTracker,
    pane: &str,
) -> tmux_mcp_rs::errors::Result<WaitOutcome> {
    let id = tracker.submit(CommandSpec::new(pane, "pwd")).await?;
    tracker.wait(id, Duration::from_secs(5)).await
}
```

Create a `CommandTracker::new(ShellType::Unknown)` for automatic shell detection or use `with_tracking` for custom budgets. Reuse it across submissions to share queues and history. If `wait_timed_out` is true, keep `snapshot.command_id` for another `wait`, an immediate `snapshot` or a `cancel` request. Call `tracker.shutdown().await` before dropping the runtime.

Direct tracker calls and low-level `tmux` helpers operate outside MCP policy. See the [crate documentation](https://docs.rs/tmux-mcp-rs) for the public API.

### Run the checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
TMUX_MCP_INTEGRATION=1 cargo test --locked --test integration --test protocol
```

The last command runs the real tmux and stdio workflows on temporary sockets. Install Bash, Zsh and Fish first. The [App host check](tests/inspector-host.mjs) separately exercises keyboard refresh, Live, denied access and plain-text fallback. If you edit the inspector HTML, run `sh scripts/minify-inspector.sh` to refresh the embedded resource.

## Navigation

- [Glossary](GLOSSARY.md) and [contributor guidance](AGENTS.md) explain ownership and verification.
- [CLI](src/main.rs), [library](src/lib.rs), [MCP adapter](src/server.rs) and [policy](src/security.rs) define startup and tool availability.
- [Tracker](src/commands.rs) and [tmux adapter](src/tmux.rs) own command outcomes and local or remote I/O.
- [CLI tests](tests/cli.rs), [search tests](tests/search.rs) and [isolated tmux workflows](tests/integration.rs) cover the public interfaces.
- [Changelog](CHANGELOG.md) · [Release guide](docs/RELEASE.md) · [MIT license](LICENSE)
