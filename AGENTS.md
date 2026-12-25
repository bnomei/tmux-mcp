# tmux-mcp-rs guidance

One Cargo package owns the `tmux_mcp_rs` library and the thin `tmux-mcp-rs` stdio executable.

## Mission

Give clients a real terminal that a human can attach to. A §Tracked Command lets either an ordinary tool caller or a §Native Task client collect a shell outcome without parsing terminal text. The §Pane Inspector shows what is on screen; a §Session Handoff describes the layout without exposing that text.

## Systems

- Start with [GLOSSARY.md](GLOSSARY.md) for concepts and [README.md](README.md#capabilities) for observable behavior. Check registration, callers and assertions before changing either.
- `src/main.rs` resolves startup options and calls the library's `serve_stdio`. `src/lib.rs` owns the modules. Keep the MCP adapter private; expose Rust types, not rmcp routers or request contexts.
- `src/security.rs` owns TOML, tool groups and authorization. `src/server.rs` composes routers and policy filters. Update both when changing a tool's reachability.
- Keep tool inputs with their handlers under `src/server/`: `topology.rs` for sessions, windows, panes and clients, `buffers.rs` for storage and search, `input.rs` for typing and special keys. `protocol.rs` dispatches requests and `results.rs` projects shared results.
- `src/commands.rs` owns command identity, pane queues, interrupts and retained results. `src/tmux.rs` owns local and SSH processes, tmux parsing and streaming search. `src/types.rs` and `src/errors.rs` serve Rust callers.
- `skills/` supplies the installed and embedded guides. Keep client-specific tool filters outside served files. Check the wire examples against the same binary as the guides.

## Guardrails

### Invariants

- Treat the socket, server lifetime and pane lifetime as one target. Recheck the live session before dispatch and follow-ups; a lookup error is not proof of destruction (`r[tmux.policy.scope]`).
- Keep I/O outside registry locks. Commit state before notification, check ownership on wake, and never replay an ambiguous send (`r[tmux.command.admission]`, `r[tmux.command.uncertainty]`).
- Use one record for tool and task reads. Decide task issuance against completion on that record, not from an earlier capability declaration (`r[tmux.tasks.negotiation]`).
- Reserve all interactive recipients before typing and release them on every exit path (`r[tmux.input.recipients]`). Test on isolated sockets, never the developer's default server.
- Keep stdout for MCP. Send diagnostics to stderr without terminal text, raw argv or tracker secrets. Render pane titles and scrollback as untrusted data (`r[tmux.pane.inspector]`).
- Define each behavior once under README Capabilities. Cite its ID here, use `// r[impl ID]` at the enforcing site and `// r[verify ID]` at decisive assertions. Preserve IDs for wording edits; increment the Tracey version for a changed contract. Update glossary relationships and owners in the same change.

### Never here

- No second tracker in the CLI or task adapter, persistent job store, or HTTP listener. tmux owns the shell; stopping the server must not terminate it.
- Do not use trusted low-level Rust helpers to bypass MCP checks. Route direct reads, completions, App refreshes and notifications through the underlying permissions.
- Keep migration history in [CHANGELOG.md](CHANGELOG.md) and packaging procedures in [docs/RELEASE.md](docs/RELEASE.md). Do not edit generated `target/` or `dist/` outputs.

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --lib
cargo test --locked --no-default-features --features interactive --lib
cargo test --locked --no-default-features --features special-keys --lib
TMUX_MCP_INTEGRATION=1 cargo test --locked --test integration
tracey query validate
tracey query status
```

- For tracker changes exercise Bash, Zsh and Fish, prompt preservation, socket isolation and SSH routing. Clean up temporary tmux servers even on failure.
- For protocol changes exercise real stdio with and without per-request Tasks. For inspector changes check keyboard refresh, denied access and literal hostile text in an App host, plus the text/JSON fallback. Do not infer host support from discovery.
