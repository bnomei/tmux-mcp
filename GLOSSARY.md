# Glossary

These concepts connect the terminal, Rust library and MCP client. Use the exact § spelling to find their [behavior](README.md#capabilities) and [implementation boundaries](AGENTS.md#systems).

## Map

- Execution: §Tracked Command, §Native Task
- Observation: §Pane Inspector, §Session Handoff

## §Tracked Command

A shell submission with an identity that survives the caller's wait. Its record ties the exit report and any attributable output to one pane. A §Native Task exposes that same record to a host.

- Related: §Native Task, §Pane Inspector
- Owners: `tmux-mcp-rs`

## §Native Task

An MCP host's handle for collecting an unfinished §Tracked Command. Task completion means a result is available, not that the shell command succeeded.

- Related: §Tracked Command
- Owners: `tmux-mcp-rs`

## §Pane Inspector

A read-only view of one terminal's visible output and permitted queue information. Live mode refreshes the same pane until paused or access ends. Unlike a §Tracked Command result, the screen can include text from unrelated processes.

- Related: §Tracked Command, §Session Handoff
- Owners: `tmux-mcp-rs`

## §Session Handoff

A prompt that orients the next operator using the session's windows and panes. It identifies where to look; opening the §Pane Inspector is a separate decision to read terminal content.

- Related: §Pane Inspector
- Owners: `tmux-mcp-rs`
