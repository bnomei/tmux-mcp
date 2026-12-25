//! Wrap tracked commands for the live shell dialect. The tmux buffer carries
//! the exit code; visible markers only delimit a best-effort scrollback capture.

use super::*;

const START: &str = "TMUX_MCP_START_";
const DONE: &str = "TMUX_MCP_DONE_";

/// Reject common ways to split the line or bypass the reporting epilogue.
/// This lexical check is neither a shell parser nor a command sandbox.
pub(super) fn validate(command: &str) -> Result<()> {
    if command.trim().is_empty() || command.chars().any(char::is_control) {
        return Err(invalid("tracked commands must be nonempty and cannot contain embedded newlines or control characters"));
    }
    let mut chars = command.chars().peekable();
    let mut quote = None;
    let mut word_start = true;
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quote != Some('\'') => {
                chars.next();
            }
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            _ if quote == Some(ch) => quote = None,
            '#' if quote.is_none() && word_start => {
                return Err(invalid(
                    "tracked commands cannot contain unquoted shell comment markers (#)",
                ))
            }
            '&' if quote.is_none() => {
                match chars.peek() {
                    Some('&') => {
                        chars.next();
                    }
                    Some('>') => (),
                    _ => return Err(invalid(
                        "tracked commands cannot contain unquoted shell background operators (&)",
                    )),
                }
            }
            _ => (),
        }
        word_start = quote.is_none()
            && (ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')' | '<' | '>'));
    }
    Ok(())
}

/// Select wrapper syntax from the foreground program, including login shells.
/// `Bash` also covers sh-like shells that lack Bash's prompt fallback.
pub(super) fn dialect(program: &str) -> Option<ShellType> {
    match program.rsplit('/').next()?.trim_start_matches('-') {
        "fish" => Some(ShellType::Fish),
        "zsh" => Some(ShellType::Zsh),
        "bash" | "sh" | "dash" | "ksh" => Some(ShellType::Bash),
        _ => None,
    }
}

pub(super) fn wrap(
    command: &str,
    id: CommandId,
    secret: &str,
    shell: ShellType,
    socket: Option<&str>,
) -> String {
    let start_marker = format!("{START}{id}");
    let tmux_bin = tmux::shell_tmux_prefix(socket);
    let buf_q = tmux::shell_single_quote(&tmux::exit_code_buffer_name(secret));
    let chan_q = tmux::shell_single_quote(&tmux::wait_signal_name(secret));

    // Bash, Zsh and Fish install a one-shot hook in case Ctrl-C skips the
    // epilogue. Normal completion removes it before reporting. Keep the
    // payload at top level so cd, exports and shell options persist.
    let done = format!("__tmux_mcp_done_{secret}");
    let report = format!(
        r#"{tmux_bin} set-buffer -b {buf_q} -- "$__tmux_mcp_ec"; {tmux_bin} wait-for -S {chan_q}; echo "{DONE}{id}_$__tmux_mcp_ec""#
    );
    if shell == ShellType::Fish {
        return format!(
            r#"function {done} --on-event fish_postexec; set -l __tmux_mcp_ec $status; functions -e {done}; {report}; end; echo "{start_marker}"; {command} ; {done}"#
        );
    }
    let (install, remove) = if shell == ShellType::Zsh {
        (
            format!(r#"precmd_functions=({done} "${{precmd_functions[@]}}")"#),
            format!(r#"precmd_functions=("${{(@)precmd_functions:#{done}}}")"#),
        )
    } else {
        // Scalar assignment touches only element zero of a Bash prompt array.
        // The separator distinguishes an existing value from an unset hook.
        (
            format!(
                r#"if [ -n "${{BASH_VERSION-}}" ]; then PROMPT_COMMAND="{done}${{PROMPT_COMMAND+;}}${{PROMPT_COMMAND-}}"; fi"#
            ),
            format!(
                r#"case ${{PROMPT_COMMAND-}} in {done}) unset 'PROMPT_COMMAND[0]';; '{done};'*) PROMPT_COMMAND=${{PROMPT_COMMAND#'{done};'}};; esac"#
            ),
        )
    };
    format!(
        r#"{done}() {{ __tmux_mcp_ec=$?; {remove}; unset -f {done}; {report}; }}; {install}; echo "{start_marker}"; {command} ; {done}"#
    )
}

/// Match DONE against the independently reported exit code. Return the last
/// 64 KiB on a UTF-8 boundary and flag a missing start or discarded prefix.
/// Ambiguous text is unavailable, distinct from a verified empty excerpt.
// r[impl tmux.command.capture]
pub(super) fn extract(
    text: &str,
    id: CommandId,
    code: i32,
    allow_suffix: bool,
) -> Option<(String, bool)> {
    // Only actual echoed lines count. The typed wrapper also contains both
    // marker strings, and commands like printf can run right up to DONE.
    let end = format!("{DONE}{id}_{code}");
    let (before, after) = text.rsplit_once(&end)?;
    if !after.lines().next().unwrap_or_default().trim().is_empty() {
        return None;
    }
    // tmux 3.0's capture-pane -J emits allocated cells, not just used
    // cells. Neither marker prints spaces, so detect padding on the pane
    // itself without changing raw captures or probing the client version.
    let mut padded = after.starts_with(' ');
    let start = format!("{START}{id}");
    let mut offset = 0;
    let mut boundary = None;
    for line in before.split_inclusive('\n') {
        offset += line.len();
        if line.trim_end() == start {
            if boundary.replace(offset).is_some() {
                return None;
            }
            padded |= line[start.len()..].starts_with(' ');
        }
    }
    let body = match boundary {
        Some(i) => &before[i..],
        None if allow_suffix && !before.trim().is_empty() => before,
        _ => return None,
    };
    if [START, DONE, "__tmux_mcp_", "tmux-mcp-ec-"]
        .iter()
        .any(|marker| body.contains(marker))
    {
        return None;
    }
    // Only completed rows can have grid padding. Spaces immediately
    // before DONE on an unterminated line belong to the command.
    let mut normalized = String::new();
    let body = if padded {
        for line in body.split_inclusive('\n') {
            if let Some(row) = line.strip_suffix('\n') {
                normalized.push_str(row.trim_end_matches(' '));
                normalized.push('\n');
            } else {
                normalized.push_str(line);
            }
        }
        normalized.as_str()
    } else {
        body
    };
    let body = body.strip_suffix('\n').unwrap_or(body);
    let mut cut = body.len().saturating_sub(64 * 1024);
    while !body.is_char_boundary(cut) {
        cut += 1;
    }
    Some((body[cut..].to_owned(), boundary.is_none() || cut > 0))
}

pub(super) async fn capture(
    key: &PaneKey,
    id: CommandId,
    code: i32,
    config: &TrackingConfig,
) -> Option<(String, bool)> {
    let max = config.capture_max_lines.clamp(1, 16_000);
    let initial = config.capture_initial_lines.clamp(1, max);
    // The shell signals before printing DONE, so even a full history scan
    // can race the marker. Retry here, never on a later result read.
    for lines in [initial, max, max] {
        if let Ok(text) = tmux::capture_pane(
            &key.pane,
            Some(lines),
            false,
            None,
            None,
            true,
            key.socket.as_deref(),
        )
        .await
        {
            // Request the largest window before settling for a suffix. tmux
            // may retain much less history (often 2,000 lines) than `max`.
            // Require a full initial window before DONE, not later output or
            // blank rows below the cursor, and reject any competing marker.
            let suffix = lines == max
                && text
                    .rsplit_once(&format!("{DONE}{id}_{code}"))
                    .is_some_and(|(before, _)| before.lines().count() >= initial as usize);
            if let Some(output) = extract(&text, id, code, suffix) {
                return Some(output);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}
