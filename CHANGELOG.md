# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-25

### Added
- Per-request MCP Tasks for unfinished commands, version-matched Skills, a read-only `inspect-pane` App with text and JSON fallback, and the `session-handoff` prompt.
- Session tree change notifications, argument completion and progress for buffer searches.
- Opt-in Live mode for the inspector, with host themes, adaptive refresh, scroll following and pane replacement detection.

### Changed
- **Breaking upgrade from 0.8.0:** use MCP 2026-07-28 and command snapshots with `schemaVersion: 2`. `execute-command` waits 250 ms by default. Keep the `commandId` for `get-command-result` and `cancel-command`; omit `socket` on both. Replace command resource subscriptions with result reads or native task polling.
- Decode whole lists as arrays, `socket-for-path` as a string and an absent `find-session` as JSON `null`. Check tool errors separately. Captures distinguish empty, truncated and unavailable text.
- Replace `[tracking].completed_max_entries` with `max_entries` (all records, including live work). Keep at least five minutes of terminal history. `tracking_deadline_seconds` marks work overdue rather than ending tracking.
- The library owns the stdio server and the CLI calls it. Source builds require Rust 1.89 or newer.
- Shell detection defaults to `auto`. An explicit `--shell-type` or `[shell].type` now requires a matching live dialect. Remove the pin for mixed shells.

### Removed
- Remove `security.allow_raw_mode` and `tracking.capture_backoff_factor` from TOML. Do not send `rawMode`, `noEnter` or `commandFile` to `execute-command`. Use separately authorized interactive tools for terminal input.
- Command result URIs and their subscriptions are no longer available. Drain jobs before restarting, replace locally installed guides with the matching copies, and use a fresh isolated pane after uncertain shutdown. To roll back, restore the 0.8.0 binary and its config without replaying work.

## [0.8.0] - 2026-12-25

### Changed
- Updated Rust dependencies while keeping the MCP SDK (`rmcp`) at 2.2.0.
- Empty buffer replacements now return an error instead of reporting success.

### Fixed
- Command tracking survives dropped requests. Fixed races in cancellation,
  wait timeouts, queue retention and cleanup of completed commands.
- Large uploads no longer stall when a subprocess fills its output pipes.
- Concurrent appends through one server preserve each write. Renaming a buffer
  to itself preserves its contents. Buffer names, paths and input stay literal.
- Search pages respect UTF-8 boundaries and shrinking buffers. Regex and fuzzy
  searches return the correct context and limit memory used for matches.
- Fixed percentage splits, session targeting and client metadata on older tmux
  versions. Tested with tmux 3.0, 3.5a and 3.8.
- Startup now reads the security policy and server settings from the same
  configuration snapshot.

## [0.7.0] - 2026-12-25

### Added
- `cancel-command` in `@execute` removes queued commands by ID or requests
  Ctrl-C for a running foreground job. The command snapshot stays `running`
  until the shell reports its exit or tracking fails. An unconfirmed
  interrupt blocks further command dispatch on that pane.

### Fixed
- Fixed Windows compilation when selecting the default tmux socket.
- Command snapshots now serialize tracking failures as `tracking_error`,
  matching the documented status and command acceptance responses.
- Corrected `capture-pane` docs: negative offsets count back from the first
  visible row. Omit `end` to capture through the screen bottom, or use `lines`
  alone to include up to that many history lines above the visible screen.

## [0.6.0] - 2026-07-11

### Added
- Tracked commands return a stable `resourceUri` (`tmux://command/{commandId}/result`) from `execute-command`.
- MCP resource subscribe / `resources/updated` / `list_changed` for command lifecycle (preferred completion path).
- Optional `waitMs` on `execute-command` and `get-command-result` (timeout does not force a terminal status).
- Per-pane queue for tracked executes (`queued` → `running`).
- Shared `CommandSnapshot` JSON schema for tools and command resources (`schemaVersion: 1`).

### Changed
- Upgraded the RMCP server dependency to the 2.x API while preserving the existing server-only transport feature set.
- Command completion is side-channel based (`tmux set-buffer` + `wait-for`); scrollback START/DONE markers are debug/bracketing only and no longer authorize completion.
- Command statuses are now `queued`, `running`, `completed`, `failed`, `cancelled`, `tracking_error` (replacing `pending` / sticky `error` from marker parsing).
- Server instructions and skills prefer subscribe → notify → read over client poll loops.

### Security
- Closed DONE-marker spoof early completion: forging `TMUX_MCP_DONE_<id>_<code>` in pane text cannot complete a tracked command.

### Fixed
- Various tracked-command reliability fixes: command results now accurately report incomplete or truncated output across capture races, failures, and still-running commands.
- Fixed buffer-search pagination so boundary-spanning literal matches and cursor progression remain correct across pages.
- Enforced the same composite capability checks for resource discovery, reads, subscriptions, and resource updates.

## [0.5.0] - 2026-06-10
### Added
- Added `[security.tools]` and `TMUX_MCP_TOOLS` allow/deny filters for hiding and denying exact tools or tool groups at runtime.

### Changed
- Runtime-denied tools are pruned from the advertised MCP tool list instead of only failing when called.

## [0.4.0] - 2026-06-01
### Added
- Added `send-keys enter=true` for type-and-submit workflows.
- Added the `paste-text` tool for bracketed multi-line paste into interactive panes.
- Added CI coverage for tmux integration tests, including zsh bracketed-paste behavior.

### Changed
- Moved `paste-text` under the `interactive` feature gate with the other raw input tools.
- Documented hardened builds, paste behavior, memory limits, and tmux tab-delimited parsing limitations.
- Enforced the tmux 3.x startup requirement with a clearer version check.

### Fixed
- Passed leading-dash user values after `--` so tmux does not parse them as flags.
- Switched split sizing to the tmux 3.x-compatible `-l <percent>%` form.
- Bounded abandoned pending command tracking entries.
- Cleaned up temporary paste buffers when paste delivery fails.
- Rejected malformed `TMUX_MCP_SSH` values from the environment during startup.

### Security
- Quoted remote tmux commands for SSH execution so shell-sensitive socket and payload values preserve argv intent.
- Applied command filters to each non-empty pasted or submitted line, closing anchored regex bypasses for multi-line input.

## [0.3.0] - 2026-05-31
### Added
- Added the `send-hex` tool to send raw bytes via `tmux send-keys -H` (e.g. CSI-u sequences).
- Added a configurable `tracking_deadline_seconds` (default 600) for command tracking.
- Added the `interactive` and `special-keys` Cargo features (both on by default) so a
  hardened build can omit the raw keystroke tools entirely, leaving the filtered
  `execute-command` as the sole shell-input path. See the README "Hardened build" section.

### Changed
- Chunked `send-keys -H` payloads to stay within argv/tmux limits, mirroring literal send-keys chunking.
- Switched integration test panes to `/usr/bin/env bash --norc --noprofile` for portability on non-FHS systems.
- Clarified in the README that `send-hex` denylist screening is best-effort.

### Fixed
- Recovered command tracking when the START marker scrolls out of reach instead of marking the command as errored.
- Fixed sticky-`Error` status on still-running tracked commands.
- Fixed a hang in the capture backoff loop when the backoff factor was 1.

### Security
- Rejected line-editing control bytes (`0x08`, `0x15`, `0x17`, `0x7f`) in `send-hex` to prevent denylist bypasses.

## [0.2.1] - 2026-04-15
### Changed
- Upgraded `rmcp` from `1.2` to `1.4`.

## [0.2.0] - 2026-03-23
### Changed
- Upgraded `rmcp` from `0.14` to `1.2`.
- Migrated server metadata and read-resource handling to the `rmcp` 1.x constructor-based model API.
- Refreshed compatible dependency versions in `Cargo.lock`, including `tokio`, `clap`, `uuid`, `tempfile`, `tracing-subscriber`, `schemars`, `regex`, and `toml` 0.9.x.

## [0.1.3] - 2026-02-04
### Added
- Enforced session allowlist checks across pane/window tools and resources.
- Added configurable command tracking settings (capture limits and backoff).
- Added retention controls for completed command history.
- Added search streaming threshold for large buffer searches.

### Changed
- Bound command results to the resolved tmux socket and enforced socket policy on command reads.
- Improved literal send-keys performance with chunked fast paths for large payloads.

## [0.1.2] - 2026-01-26
### Changed
- Upgraded the optional rapidfuzz dependency to 0.5.0 for fuzzy similarity scoring.
- Improved the README

## [0.1.1] - 2026-01-26
### Added
- Added probe-and-refine workflow and tmux-buffer-explorer buffer tooling.

## [0.1.0] - 2026-01-24
- Initial Release
