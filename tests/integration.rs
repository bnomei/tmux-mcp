//! Exercise the Rust API against real tmux layouts, input, paste buffers and
//! interactive shells. The stdio adapter is covered separately in `protocol.rs`.
//!
//! Each fixture owns a temporary socket. Install tmux, Bash, Zsh and Fish and
//! run `TMUX_MCP_INTEGRATION=1 cargo test --locked --test integration`.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tmux_mcp_rs::commands::{CommandId, CommandSpec, CommandTracker, TrackingConfig};
use tmux_mcp_rs::types::{CommandStatus, ShellType};

/// Unique counter for test session names to avoid collisions.
static TEST_COUNTER: AtomicU32 = AtomicU32::new(0);

fn should_run_integration_tests() -> bool {
    std::env::var("TMUX_MCP_INTEGRATION").is_ok()
}

fn unique_session_name(prefix: &str) -> String {
    let count = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("{}-{}-{}", prefix, std::process::id(), count)
}

/// Keep a boot session alive so removing the last test session does not restart
/// tmux with different defaults. Drop attempts to stop the entire private server,
/// including sessions that were renamed or never registered for cleanup.
struct TmuxFixture {
    _socket_dir: TempDir,
    socket_path: String,
    sessions_to_cleanup: Vec<String>,
}

/// Name of the throwaway session used only to boot the server with a known shell.
const BOOT_SESSION: &str = "__tmux_mcp_boot";

impl TmuxFixture {
    fn new() -> Self {
        let socket_dir = TempDir::new().expect("create tmux socket dir");
        let socket_path = socket_dir.path().join("tmux.sock");
        let socket_path = socket_path.to_string_lossy().to_string();

        // Login shells/async prompts stall tracking; pin a bare bash for determinism.
        let config = socket_dir.path().join("tmux.conf");
        std::fs::write(
            &config,
            "set-option -g default-command \"/usr/bin/env bash --norc --noprofile\"\n",
        )
        .expect("write tmux config");

        let status = Command::new("tmux")
            .args([
                "-S",
                &socket_path,
                "-f",
                config.to_str().expect("config path"),
                "new-session",
                "-d",
                "-s",
                BOOT_SESSION,
            ])
            .status()
            .expect("boot tmux server");
        assert!(
            status.success(),
            "failed to boot tmux server with bash shell"
        );

        Self {
            _socket_dir: socket_dir,
            socket_path,
            sessions_to_cleanup: Vec::new(),
        }
    }

    fn track_session(&mut self, name: &str) {
        self.sessions_to_cleanup.push(name.to_string());
    }

    fn socket(&self) -> &str {
        &self.socket_path
    }
}

impl Drop for TmuxFixture {
    fn drop(&mut self) {
        for session in &self.sessions_to_cleanup {
            let _ = Command::new("tmux")
                .args(["-S", &self.socket_path, "kill-session", "-t", session])
                .output();
        }
        let _ = Command::new("tmux")
            .args(["-S", &self.socket_path, "kill-server"])
            .output();
    }
}

/// Wait for screen or history text, including echoed input. To prove execution,
/// use a marker assembled by the shell or collect the tracked command result.
async fn wait_for_pane_output(
    pane_id: &str,
    needle: &str,
    timeout: Duration,
    socket: &str,
) -> String {
    let start = Instant::now();
    loop {
        let content = tmux_mcp_rs::tmux::capture_pane(
            pane_id,
            Some(200),
            false,
            None,
            None,
            false,
            Some(socket),
        )
        .await
        .unwrap_or_default();

        if content.contains(needle) {
            return content;
        }

        if start.elapsed() > timeout {
            panic!(
                "Timed out waiting for pane output to contain '{needle}'. Last content:\n{content}"
            );
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn completed_output(tracker: &CommandTracker, id: CommandId) -> String {
    let result = tracker
        .wait(id, Duration::from_secs(5))
        .await
        .expect("wait");
    let cmd = result.snapshot;
    assert!(!result.wait_timed_out, "{cmd:?}");
    assert_eq!(cmd.command_id, id);
    assert_eq!(cmd.status, CommandStatus::Completed, "{cmd:?}");
    assert_eq!(cmd.exit_code, Some(0));
    assert!(!cmd.output_truncated, "{cmd:?}");
    cmd.output.expect("captured output")
}

#[tokio::test]
async fn test_smoke_tmux_available() {
    if !should_run_integration_tests() {
        return;
    }

    let output = Command::new("tmux")
        .args(["-V"])
        .output()
        .expect("tmux should be available");

    assert!(output.status.success());
    let version = String::from_utf8_lossy(&output.stdout);
    assert!(version.starts_with("tmux"));
}

#[tokio::test]
async fn test_full_lifecycle() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("lifecycle-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    assert_eq!(session.name, session_name);

    let sessions = tmux::list_sessions(socket_opt)
        .await
        .expect("list sessions");
    assert!(sessions.iter().any(|s| s.name == session_name));

    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    assert!(!windows.is_empty());
    let window = &windows[0];

    let panes = tmux::list_panes(&window.id, socket_opt)
        .await
        .expect("list panes");
    assert_eq!(panes.len(), 1);
    let pane_id = &panes[0].id;

    let width = tmux::pane_info(pane_id, socket_opt).await.unwrap().width;
    let new_pane = tmux::split_pane(pane_id, Some("horizontal"), Some(25), socket_opt)
        .await
        .expect("split pane");
    assert_eq!(
        tmux::pane_info(&new_pane.id, socket_opt)
            .await
            .unwrap()
            .width,
        width / 4
    );

    let panes = tmux::list_panes(&window.id, socket_opt)
        .await
        .expect("list panes after split");
    assert_eq!(panes.len(), 2);

    let new_window = tmux::create_window(&session.id, "second-window", socket_opt)
        .await
        .expect("create window");
    assert_eq!(new_window.name, "second-window");

    tmux::rename_window(&new_window.id, "renamed-window", socket_opt)
        .await
        .expect("rename window");

    tmux::kill_pane(&new_pane.id, socket_opt)
        .await
        .expect("kill pane");
    let panes = tmux::list_panes(&window.id, socket_opt)
        .await
        .expect("list panes after kill");
    assert_eq!(panes.len(), 1);

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");

    let sessions = tmux::list_sessions(socket_opt).await.unwrap_or_default();
    assert!(!sessions.iter().any(|s| s.name == session_name));
}

#[tokio::test]
async fn test_leading_dash_names_are_not_parsed_as_flags() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("dash-test");
    let dashed_session = format!("-{session_name}");
    fixture.track_session(&session_name);
    fixture.track_session(&dashed_session);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let window = &windows[0];

    // Leading '-' names need argv `--` so tmux does not treat them as flags.
    tmux::rename_window(&window.id, "-leading-dash", socket_opt)
        .await
        .expect("rename window to leading-dash name");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows after rename");
    assert!(windows.iter().any(|w| w.name == "-leading-dash"));

    tmux::rename_session(&session.id, &dashed_session, socket_opt)
        .await
        .expect("rename session to leading-dash name");
    let sessions = tmux::list_sessions(socket_opt)
        .await
        .expect("list sessions after rename");
    assert!(sessions.iter().any(|s| s.name == dashed_session));

    tmux::select_layout(&window.id, "even-horizontal", socket_opt)
        .await
        .expect("select a valid layout");

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_paste_text_delivers_content_and_cleans_buffer() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("paste-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    // Single-line paste: multi-line hold-without-submit is covered in the zsh test.
    let token = format!("PASTE_TOKEN_{}", std::process::id());
    tmux::paste_text(pane_id, &token, socket_opt)
        .await
        .expect("paste text");

    let content = wait_for_pane_output(pane_id, &token, Duration::from_secs(2), socket).await;
    assert!(
        content.contains(&token),
        "pasted token should appear in pane, got: {content}"
    );

    let buffers = tmux::list_buffers(socket_opt).await.expect("list buffers");
    assert!(
        !buffers
            .iter()
            .any(|b| b.name.starts_with("__tmux_mcp_paste_")),
        "staging buffer should be cleaned up, found: {:?}",
        buffers.iter().map(|b| &b.name).collect::<Vec<_>>()
    );

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

/// Send a line (keys then Enter) to a pane, non-literal.
async fn send_line(pane_id: &str, keys: &str, socket: Option<&str>) {
    use tmux_mcp_rs::tmux;
    tmux::send_keys(pane_id, keys, false, socket)
        .await
        .expect("send keys");
    tmux::send_keys(pane_id, "Enter", false, socket)
        .await
        .expect("send enter");
}

#[tokio::test]
async fn test_paste_text_holds_newlines_with_bracketed_paste() {
    if !should_run_integration_tests() {
        return;
    }

    use tmux_mcp_rs::tmux;

    // Use Zsh's bracketed-paste widget rather than relying on local Bash settings.
    let zsh_ok = Command::new("zsh")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !zsh_ok {
        eprintln!("skipping bracketed-paste test: zsh not available");
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("bracket-test");
    fixture.track_session(&session_name);

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    // BP_READY_42 is arithmetic output, not the typed command—proves zsh is ready.
    send_line(pane_id, "exec zsh -f", socket_opt).await;
    send_line(
        pane_id,
        "autoload -Uz bracketed-paste-magic; zle -N bracketed-paste bracketed-paste-magic",
        socket_opt,
    )
    .await;
    send_line(pane_id, "print BP_READY_$((6*7))", socket_opt).await;
    wait_for_pane_output(pane_id, "BP_READY_42", Duration::from_secs(8), socket).await;

    tmux::paste_text(pane_id, "AAA_LINE\nBBB_LINE\nCCC_LINE", socket_opt)
        .await
        .expect("paste text");
    let content = wait_for_pane_output(pane_id, "CCC_LINE", Duration::from_secs(8), socket).await;
    assert!(
        content.contains("AAA_LINE"),
        "pasted text should appear in the pane, got: {content}"
    );
    assert!(
        !content.contains("command not found"),
        "bracketed paste should hold newlines, not execute each line: {content}"
    );

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[rstest::rstest]
#[case::bash(
    ShellType::Bash,
    "PROMPT_COMMAND='printf PROMPT_%s BASH'",
    "PROMPT_BASH"
)]
#[case::zsh(
    ShellType::Zsh,
    "hook() { printf 'PROMPT_%s\\n' ZSH; }; precmd_functions=(hook)",
    "PROMPT_ZSH"
)]
#[case::fish(
    ShellType::Fish,
    "function fish_prompt; printf PROMPT_%s FISH; end",
    "PROMPT_FISH"
)]
#[tokio::test]
async fn test_command_tracking(
    #[case] shell: ShellType,
    #[case] setup: &str,
    #[case] prompt: &str,
) {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("cmd-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    match shell {
        ShellType::Bash => (),
        ShellType::Zsh => send_line(pane_id, "exec zsh -f", socket_opt).await,
        ShellType::Fish => send_line(pane_id, "exec fish --no-config", socket_opt).await,
        ShellType::Unknown => unreachable!(),
    }
    send_line(pane_id, setup, socket_opt).await;
    wait_for_pane_output(pane_id, prompt, Duration::from_secs(5), socket).await;
    let tracker = CommandTracker::new(shell);
    let cmd_id = tracker
        .submit(CommandSpec::new(pane_id, "printf 'hello-%s\\n' integration-test").socket(socket))
        .await
        .expect("execute command");

    // r[verify tmux.command.capture]
    let output = completed_output(&tracker, cmd_id).await;
    assert_eq!(output, "hello-integration-test");
    let spaced = tracker
        .submit(CommandSpec::new(pane_id, "printf '  first  row\\n\\nlast  '").socket(socket))
        .await
        .expect("submit whitespace command");
    assert_eq!(
        completed_output(&tracker, spaced).await,
        "  first  row\n\nlast  "
    );
    let failed = tracker
        .submit(CommandSpec::new(pane_id, "echo success; sh -c 'exit 17'").socket(socket))
        .await
        .expect("submit nonzero command");
    let result = tracker.wait(failed, Duration::from_secs(5)).await.unwrap();
    // r[verify tmux.command.snapshot]
    assert!(!result.wait_timed_out);
    assert_eq!(result.snapshot.pane_id, *pane_id);
    assert_eq!(result.snapshot.status, CommandStatus::Failed);
    assert_eq!(result.snapshot.exit_code, Some(17));
    assert_eq!(result.snapshot.output.as_deref(), Some("success"));
    assert_eq!(tracker.snapshot(cmd_id).await.unwrap().output, Some(output));
    tracker.shutdown().await;

    // The shell's own prompt must still run after the tracker has gone away.
    send_line(pane_id, "printf 'AFTER_%s\\n' TRACKING", socket_opt).await;
    wait_for_pane_output(
        pane_id,
        &format!("AFTER_TRACKING\n{prompt}"),
        Duration::from_secs(5),
        socket,
    )
    .await;

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[rstest::rstest]
#[case("sleep 300", CommandStatus::Cancelled)]
#[case("sh -c 'trap \"\" INT; exec sleep 2'", CommandStatus::Completed)]
// Bash is in the foreground during read, but the command still owns stdin.
#[case(
    "sh -c 'trap \"\" INT; exec sleep 1'; read -r -t 1 response; test -z \"$response\"",
    CommandStatus::Completed
)]
#[case("sh -c 'trap \"\" INT; exec sleep 300'", CommandStatus::Running)]
#[tokio::test]
async fn test_cancel_command_interrupts_running(
    #[case] command: &str,
    #[case] expected: CommandStatus,
) {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("cancel-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    // The launcher can also be named bash. Wait for the interactive shell to
    // execute a builtin, splitting the token so echoed input cannot match it.
    send_line(pane_id, "printf 'READY_%s\\n' BASH", socket_opt).await;
    wait_for_pane_output(pane_id, "READY_BASH", Duration::from_secs(5), socket).await;
    let shell = tmux::pane_info(pane_id, socket_opt)
        .await
        .expect("pane info");
    assert_eq!(shell.current_command, "bash", "{shell:?}");

    let tracker = CommandTracker::with_tracking(
        ShellType::Bash,
        TrackingConfig {
            tracking_deadline_seconds: 1,
            ..Default::default()
        },
    );
    let cmd_id = tracker
        .submit(CommandSpec::new(pane_id, command).socket(socket))
        .await
        .expect("execute command");

    // A different route to the same tmux server must still queue behind the job.
    let alias = socket.replace("/tmux.sock", "/./tmux.sock");
    assert_ne!(alias, socket);
    let follow_up = tracker
        .submit(CommandSpec::new(pane_id, "echo after-cancel").socket(alias))
        .await
        .expect("queue follow-up");
    // r[verify tmux.command.admission]
    assert_ne!(cmd_id, follow_up);
    let queued = tracker.snapshot(follow_up).await.unwrap();
    assert_eq!(queued.status, CommandStatus::Queued);
    assert_eq!(queued.exit_code, None);

    // The typed command can appear in scrollback before the job starts.
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > Duration::from_secs(5) {
            panic!("pane did not start executing sleep");
        }
        if let Ok(info) = tmux::pane_info(pane_id, socket_opt).await {
            if info.current_command == "sleep" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // r[verify tmux.command.cancel]
    let outcome = tracker.cancel(cmd_id).await.expect("cancel command");
    assert_eq!(outcome.status, CommandStatus::Running);
    assert!(outcome.exit_code.is_none());
    if expected != CommandStatus::Cancelled {
        // A job ignoring Ctrl-C must keep its slot, including on a retry.
        assert_eq!(outcome.phase, Some("interrupt_pending"));
        // r[verify tmux.command.wait]
        let short = tracker
            .wait(cmd_id, Duration::from_millis(350))
            .await
            .unwrap();
        assert!(short.wait_timed_out);
        assert_eq!(short.snapshot.status, CommandStatus::Running);
        assert!(
            !tracker
                .wait(cmd_id, Duration::ZERO)
                .await
                .unwrap()
                .wait_timed_out
        );
        assert_eq!(
            tracker.cancel(cmd_id).await.unwrap().phase,
            Some("interrupt_pending")
        );
        assert_eq!(
            tracker.snapshot(follow_up).await.unwrap().status,
            CommandStatus::Queued
        );
    }

    // Interactive bash can skip the epilogue entirely on Ctrl-C.
    let budget = if expected == CommandStatus::Running {
        2
    } else {
        10
    };
    let result = tracker
        .wait(cmd_id, Duration::from_secs(budget))
        .await
        .expect("wait");
    let cmd = result.snapshot;
    assert_eq!(cmd.status, expected, "{:?}", cmd.reason);
    if expected == CommandStatus::Running {
        // r[verify tmux.command.uncertainty]
        assert!(result.wait_timed_out && cmd.overdue);
        assert_eq!(cmd.exit_code, None);
        let queued = tracker.snapshot(follow_up).await.unwrap();
        assert_eq!(queued.status, CommandStatus::Queued);
        assert!(!queued.overdue);
        let fresh = tracker
            .submit(CommandSpec::new(pane_id, "echo fresh-check").socket(socket))
            .await
            .unwrap();
        assert_eq!(
            tracker.snapshot(fresh).await.unwrap().status,
            CommandStatus::Queued
        );
        let withdrawn = tracker.cancel(fresh).await.unwrap();
        assert_eq!(withdrawn.status, CommandStatus::Cancelled);
        assert_eq!(withdrawn.exit_code, None);

        // r[verify tmux.command.retention]
        tracker.shutdown().await;
        for (id, reason) in [(cmd_id, "outcome_unknown"), (follow_up, "not_sent")] {
            let stopped = tracker.snapshot(id).await.unwrap();
            assert_eq!(stopped.status, CommandStatus::TrackingError);
            assert_eq!(stopped.reason.as_deref(), Some(reason));
        }
        assert!(tracker
            .submit(CommandSpec::new(pane_id, "echo fresh-check").socket(socket))
            .await
            .is_err());
        assert_eq!(
            tmux::pane_info(pane_id, socket_opt)
                .await
                .unwrap()
                .current_command,
            "sleep"
        );
        let pane = tmux::capture_pane(pane_id, None, false, None, None, false, socket_opt)
            .await
            .unwrap();
        assert!(
            !pane.contains("after-cancel") && !pane.contains("fresh-check"),
            "follow-up reached the busy pane: {pane}"
        );
    } else {
        assert!(!result.wait_timed_out);
        assert_eq!(
            cmd.exit_code,
            Some(if expected == CommandStatus::Cancelled {
                130
            } else {
                0
            })
        );
        assert_eq!(completed_output(&tracker, follow_up).await, "after-cancel");
        tracker.shutdown().await;
    }

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_synchronized_panes_broadcast() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-sync");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let window_id = &windows[0].id;

    let panes = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes");
    let first_pane = &panes[0].id;
    let _second_pane = tmux::split_pane(first_pane, Some("horizontal"), Some(50), socket_opt)
        .await
        .expect("split pane");

    tmux::set_synchronize_panes(window_id, true, socket_opt)
        .await
        .expect("enable synchronize-panes");

    let token = format!("sync-{session_name}");
    tmux::send_keys(first_pane, &format!("echo {token}"), false, socket_opt)
        .await
        .expect("send sync command");
    tmux::send_keys(first_pane, "Enter", false, socket_opt)
        .await
        .expect("enter sync command");

    let panes = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes after sync");
    for pane in panes {
        let output = wait_for_pane_output(&pane.id, &token, Duration::from_secs(2), socket).await;
        assert!(output.contains(&token));
    }

    tmux::set_synchronize_panes(window_id, false, socket_opt)
        .await
        .expect("disable synchronize-panes");

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_pane_rearrangements() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-rearrange");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let window_id = &windows[0].id;

    let panes = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes");
    let base_pane_id = panes[0].id.clone();
    let second_pane = tmux::split_pane(&base_pane_id, Some("vertical"), Some(50), socket_opt)
        .await
        .expect("split pane");

    tmux::select_layout(window_id, "even-horizontal", socket_opt)
        .await
        .expect("select layout");

    tmux::swap_pane(&base_pane_id, &second_pane.id, socket_opt)
        .await
        .expect("swap panes");

    let panes_after_swap = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes after swap");
    assert!(panes_after_swap.iter().any(|p| p.id == base_pane_id));
    assert!(panes_after_swap.iter().any(|p| p.id == second_pane.id));

    let breakout_window = tmux::break_pane(&second_pane.id, Some("breakout"), socket_opt)
        .await
        .expect("break pane");

    let panes_in_original = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes after break");
    assert_eq!(panes_in_original.len(), 1);

    let panes_in_breakout = tmux::list_panes(&breakout_window.id, socket_opt)
        .await
        .expect("list panes in breakout");
    assert_eq!(panes_in_breakout.len(), 1);
    let breakout_pane_id = panes_in_breakout[0].id.clone();

    tmux::join_pane(&breakout_pane_id, &base_pane_id, socket_opt)
        .await
        .expect("join pane");

    let panes_after_join = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes after join");
    assert_eq!(panes_after_join.len(), 2);

    let windows_after_join = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows after join");
    assert!(!windows_after_join
        .iter()
        .any(|window| window.id == breakout_window.id));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_metadata_and_zoom() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-meta");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let window_id = &windows[0].id;

    let new_session_name = format!("renamed-{session_name}");
    tmux::rename_session(&session.id, &new_session_name, socket_opt)
        .await
        .expect("rename session");

    let sessions = tmux::list_sessions(socket_opt)
        .await
        .expect("list sessions");
    assert!(sessions.iter().any(|s| s.name == new_session_name));

    tmux::rename_window(window_id, "meta-window", socket_opt)
        .await
        .expect("rename window");
    let window_info = tmux::window_info(window_id, socket_opt)
        .await
        .expect("window info");
    assert_eq!(window_info.name, "meta-window");

    let panes = tmux::list_panes(window_id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    tmux::rename_pane(pane_id, "meta-pane", socket_opt)
        .await
        .expect("rename pane");
    let pane_info = tmux::pane_info(pane_id, socket_opt)
        .await
        .expect("pane info");
    assert_eq!(pane_info.title, "meta-pane");

    // Zoom is a no-op until the window has more than one pane.
    let extra_pane = tmux::split_pane(pane_id, Some("horizontal"), Some(50), socket_opt)
        .await
        .expect("split pane for zoom");

    tmux::zoom_pane(pane_id, socket_opt)
        .await
        .expect("zoom pane");
    let window_info = tmux::window_info(window_id, socket_opt)
        .await
        .expect("window info after zoom");
    assert!(window_info.zoomed);

    tmux::zoom_pane(pane_id, socket_opt)
        .await
        .expect("unzoom pane");
    let window_info = tmux::window_info(window_id, socket_opt)
        .await
        .expect("window info after unzoom");
    assert!(!window_info.zoomed);

    tmux::kill_pane(&extra_pane.id, socket_opt)
        .await
        .expect("kill extra pane");

    tmux::resize_pane(pane_id, Some("right"), Some(1), None, None, socket_opt)
        .await
        .expect("resize pane");
    let pane_info = tmux::pane_info(pane_id, socket_opt)
        .await
        .expect("pane info after resize");
    assert!(pane_info.width > 0);
    assert!(pane_info.height > 0);

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_buffer_roundtrip() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-buffer");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");

    let buffer_name = format!("buffer-{session_name};");
    let buffer_value = format!("buffer-value-{session_name}");

    tmux::set_buffer(&buffer_name, &buffer_value, socket_opt)
        .await
        .expect("set buffer");

    let buffers = tmux::list_buffers(socket_opt).await.expect("list buffers");
    assert!(buffers.iter().any(|b| b.name == buffer_name));

    let content = tmux::show_buffer(Some(&buffer_name), socket_opt)
        .await
        .expect("show buffer");
    assert!(content.contains(&buffer_value));

    let temp_file = tempfile::Builder::new()
        .suffix("#Work;")
        .tempfile()
        .unwrap();
    let path = temp_file.path().to_string_lossy().to_string();
    assert!(tmux::set_buffer(&buffer_name, "", socket_opt)
        .await
        .is_err());
    assert!(tmux::load_buffer(&buffer_name, &path, socket_opt)
        .await
        .is_err());
    tmux::save_buffer(&buffer_name, &path, socket_opt)
        .await
        .expect("save buffer");
    let saved = std::fs::read_to_string(&path).expect("read saved buffer");
    assert!(saved.contains(&buffer_value));
    tmux::delete_buffer(&buffer_name, socket_opt).await.unwrap();
    tmux::load_buffer(&buffer_name, &path, socket_opt)
        .await
        .unwrap();

    tmux::rename_buffer(&buffer_name, &buffer_name, socket_opt)
        .await
        .expect("same-name rename");
    tmux::set_buffer("renamed", "old content", socket_opt)
        .await
        .unwrap();
    tmux::rename_buffer(&buffer_name, "renamed", socket_opt)
        .await
        .expect("rename buffer");
    assert_eq!(
        tmux::show_buffer(Some("renamed"), socket_opt)
            .await
            .unwrap(),
        buffer_value
    );
    assert!(tmux::show_buffer(Some(&buffer_name), socket_opt)
        .await
        .is_err());
    tmux::delete_buffer("renamed", socket_opt)
        .await
        .expect("delete buffer");
    let buffers = tmux::list_buffers(socket_opt)
        .await
        .expect("list buffers after delete");
    assert!(!buffers.iter().any(|b| b.name == "renamed"));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_concurrent_buffer_appends_preserve_all_writes() {
    if !should_run_integration_tests() {
        return;
    }

    use tmux_mcp_rs::tmux;
    let fixture = TmuxFixture::new();
    let socket = Some(fixture.socket());
    let name = " log";
    tmux::set_buffer(name, "start:", socket).await.unwrap();
    let (first, second) = tokio::join!(
        tmux::append_buffer(name, "one", socket),
        tmux::append_buffer(name, "two", socket),
    );
    first.unwrap();
    second.unwrap();
    let text = tmux::show_buffer(Some(name), socket).await.unwrap();
    assert!(
        matches!(text.as_str(), "start:onetwo" | "start:twoone"),
        "{text:?}"
    );
}

#[tokio::test]
async fn test_workflow_agent_orchestration() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-agent");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");

    let server_window = tmux::create_window(&session.id, "server", socket_opt)
        .await
        .expect("create server window");
    let tests_window = tmux::create_window(&session.id, "tests", socket_opt)
        .await
        .expect("create tests window");
    let logs_window = tmux::create_window(&session.id, "logs", socket_opt)
        .await
        .expect("create logs window");

    let tracker = CommandTracker::new(ShellType::Bash);

    let server_pane = tmux::list_panes(&server_window.id, socket_opt)
        .await
        .expect("list server panes")[0]
        .id
        .clone();
    let tests_panes = tmux::list_panes(&tests_window.id, socket_opt)
        .await
        .expect("list test panes");
    let runner_pane = tests_panes[0].id.clone();
    let watcher_pane = tmux::split_pane(&runner_pane, Some("horizontal"), Some(50), socket_opt)
        .await
        .expect("split test pane");
    let logs_pane = tmux::list_panes(&logs_window.id, socket_opt)
        .await
        .expect("list logs panes")[0]
        .id
        .clone();

    tmux::rename_pane(&runner_pane, "runner", socket_opt)
        .await
        .expect("rename runner pane");
    tmux::rename_pane(&watcher_pane.id, "watcher", socket_opt)
        .await
        .expect("rename watcher pane");

    let server_token = format!("srv-ready-{session_name}");
    let tests_token = format!("tests-done-{session_name}");
    let logs_token = format!("log-2-{session_name}");

    let server_cmd =
        format!("sh -c 'printf \"srv-start\\n\"; sleep 0.2; printf \"{server_token}\\n\"'");
    let tests_cmd =
        format!("sh -c 'printf \"test-start\\n\"; sleep 0.1; printf \"{tests_token}\\n\"'");

    let server_cmd_id = tracker
        .submit(CommandSpec::new(&server_pane, server_cmd).socket(socket))
        .await
        .expect("execute server command");
    let tests_cmd_id = tracker
        .submit(CommandSpec::new(&runner_pane, tests_cmd).socket(socket))
        .await
        .expect("execute tests command");

    let logs_cmd = format!("sh -c 'printf \"log-1\\n\"; sleep 0.1; printf \"{logs_token}\\n\"'");
    tmux::send_keys(&logs_pane, &logs_cmd, false, socket_opt)
        .await
        .expect("send logs command");
    tmux::send_keys(&logs_pane, "Enter", false, socket_opt)
        .await
        .expect("enter logs command");

    let _ = wait_for_pane_output(&server_pane, &server_token, Duration::from_secs(3), socket).await;
    let _ = wait_for_pane_output(&runner_pane, &tests_token, Duration::from_secs(3), socket).await;
    let _ = wait_for_pane_output(&logs_pane, &logs_token, Duration::from_secs(3), socket).await;

    assert_eq!(
        completed_output(&tracker, server_cmd_id).await,
        format!("srv-start\n{server_token}")
    );
    assert_eq!(
        completed_output(&tracker, tests_cmd_id).await,
        format!("test-start\n{tests_token}")
    );
    tracker.shutdown().await;

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_interactive_interrupts() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-interrupt");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    tmux::send_keys(pane_id, "sleep 5", false, socket_opt)
        .await
        .expect("send sleep");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter sleep");

    tokio::time::sleep(Duration::from_millis(200)).await;
    tmux::send_keys(pane_id, "C-c", false, socket_opt)
        .await
        .expect("send cancel");
    tmux::send_keys(pane_id, "echo canceled", false, socket_opt)
        .await
        .expect("send canceled");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter canceled");

    let output = wait_for_pane_output(pane_id, "canceled", Duration::from_secs(2), socket).await;
    assert!(output.contains("canceled"));

    let eof_token = format!("eof-{session_name}");
    tmux::send_keys(pane_id, "cat", false, socket_opt)
        .await
        .expect("send cat");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter cat");
    tmux::send_keys(pane_id, &eof_token, false, socket_opt)
        .await
        .expect("send eof token");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter eof token");

    let _ = wait_for_pane_output(pane_id, &eof_token, Duration::from_secs(2), socket).await;

    tmux::send_keys(pane_id, "C-d", false, socket_opt)
        .await
        .expect("send eof");
    tmux::send_keys(pane_id, "echo after-eof", false, socket_opt)
        .await
        .expect("send after-eof");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter after-eof");

    let output = wait_for_pane_output(pane_id, "after-eof", Duration::from_secs(2), socket).await;
    assert!(output.contains("after-eof"));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_send_keys_and_capture() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("sendkeys-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    let line = "printf 'sent-via-%s\\n' keys";
    tmux::send_keys(pane_id, line, true, socket_opt)
        .await
        .expect("send keys");
    let pending = wait_for_pane_output(pane_id, line, Duration::from_secs(2), socket).await;
    assert!(
        !pending.contains("sent-via-keys"),
        "submitted before Enter: {pending}"
    );
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("send enter");

    wait_for_pane_output(pane_id, "sent-via-keys", Duration::from_secs(2), socket).await;

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_task_per_session_layout() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-layout");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");

    let build_window = tmux::create_window(&session.id, "build", socket_opt)
        .await
        .expect("create build window");
    let test_window = tmux::create_window(&session.id, "test", socket_opt)
        .await
        .expect("create test window");
    let docs_window = tmux::create_window(&session.id, "docs", socket_opt)
        .await
        .expect("create docs window");

    let test_panes = tmux::list_panes(&test_window.id, socket_opt)
        .await
        .expect("list test panes");
    let runner_pane = &test_panes[0];
    let logs_pane = tmux::split_pane(&runner_pane.id, Some("horizontal"), Some(50), socket_opt)
        .await
        .expect("split test window");

    tmux::rename_pane(&runner_pane.id, "runner", socket_opt)
        .await
        .expect("rename runner pane");
    tmux::rename_pane(&logs_pane.id, "logs", socket_opt)
        .await
        .expect("rename logs pane");

    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let window_names: Vec<&str> = windows.iter().map(|w| w.name.as_str()).collect();
    assert!(window_names.contains(&build_window.name.as_str()));
    assert!(window_names.contains(&test_window.name.as_str()));
    assert!(window_names.contains(&docs_window.name.as_str()));

    let panes = tmux::list_panes(&test_window.id, socket_opt)
        .await
        .expect("list panes after split");
    assert_eq!(panes.len(), 2);
    assert!(panes.iter().any(|p| p.title == "runner"));
    assert!(panes.iter().any(|p| p.title == "logs"));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_stateful_shell_context() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-state");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    let token = format!("wf-state-{session_name}");

    tmux::send_keys(
        pane_id,
        &format!("export WF_STATE={token}"),
        false,
        socket_opt,
    )
    .await
    .expect("export state");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter export");

    tmux::send_keys(pane_id, "echo $WF_STATE", false, socket_opt)
        .await
        .expect("echo state");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter echo");

    let output = wait_for_pane_output(pane_id, &token, Duration::from_secs(2), socket).await;
    assert!(output.contains(&token));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_interactive_prompt() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-prompt");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    let token = format!("prompt-{session_name}");
    let command = "sh -c 'printf \"input? \"; read ANSWER; echo \"prompt:$ANSWER\"'";

    tmux::send_keys(pane_id, command, false, socket_opt)
        .await
        .expect("send prompt command");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter prompt command");

    let _ = wait_for_pane_output(pane_id, "input?", Duration::from_secs(2), socket).await;

    tmux::send_keys(pane_id, &token, false, socket_opt)
        .await
        .expect("send prompt response");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter prompt response");

    let output = wait_for_pane_output(
        pane_id,
        &format!("prompt:{token}"),
        Duration::from_secs(2),
        socket,
    )
    .await;
    assert!(output.contains(&format!("prompt:{token}")));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_continuous_output_capture() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-stream");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    let tick_one = format!("tick-1-{session_name}");
    let tick_two = format!("tick-2-{session_name}");
    let command = format!("sh -c 'printf \"{tick_one}\\n\"; sleep 0.2; printf \"{tick_two}\\n\"'");

    tmux::send_keys(pane_id, &command, false, socket_opt)
        .await
        .expect("send command");
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .expect("enter command");

    let output = wait_for_pane_output(pane_id, &tick_two, Duration::from_secs(3), socket).await;
    assert!(output.contains(&tick_one));
    assert!(output.contains(&tick_two));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_audit_context_bundle() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-audit");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");
    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let panes = tmux::list_panes(&windows[0].id, socket_opt)
        .await
        .expect("list panes");
    let pane_id = &panes[0].id;

    let token = format!("audit-{session_name}");
    let tracker = CommandTracker::new(ShellType::Bash);
    let cmd_id = tracker
        .submit(CommandSpec::new(pane_id, format!("echo {token}")).socket(socket))
        .await
        .expect("execute command");

    assert_eq!(completed_output(&tracker, cmd_id).await, token);
    tracker.shutdown().await;

    let output = wait_for_pane_output(pane_id, &token, Duration::from_secs(2), socket).await;
    assert!(output.contains(&token));

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_workflow_id_first_targeting() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("workflow-ids");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    let session = tmux::create_session(&session_name, socket_opt)
        .await
        .expect("create session");

    let window_name = "dup-window";
    let first_window = tmux::create_window(&session.id, window_name, socket_opt)
        .await
        .expect("create first window");
    let _second_window = tmux::create_window(&session.id, window_name, socket_opt)
        .await
        .expect("create second window");

    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows");
    let dup_windows: Vec<_> = windows
        .iter()
        .filter(|window| window.name == window_name)
        .collect();
    assert!(
        dup_windows.len() >= 2,
        "Expected duplicate window names for id-based targeting"
    );

    tmux::rename_window(&first_window.id, "dup-window-renamed", socket_opt)
        .await
        .expect("rename window by id");

    let windows = tmux::list_windows(&session.id, socket_opt)
        .await
        .expect("list windows after rename");
    let renamed_count = windows
        .iter()
        .filter(|window| window.name == "dup-window-renamed")
        .count();
    let remaining_dup = windows
        .iter()
        .filter(|window| window.name == window_name)
        .count();

    assert_eq!(renamed_count, 1);
    assert!(remaining_dup >= 1);

    tmux::kill_session(&session.id, socket_opt)
        .await
        .expect("kill session");
}

#[tokio::test]
async fn test_capture_pane_history_offsets() {
    if !should_run_integration_tests() {
        return;
    }

    let mut fixture = TmuxFixture::new();
    let session_name = unique_session_name("capture-tail-test");
    fixture.track_session(&session_name);

    use tmux_mcp_rs::tmux;

    let socket = fixture.socket();
    let socket_opt = Some(socket);

    // Run the command directly so the shell cannot echo the markers as input.
    let pane = Command::new("tmux")
        .args([
            "-S",
            socket,
            "new-session",
            "-d",
            "-P",
            "-F",
            "#{pane_id}",
            "-s",
            &session_name,
            "-y",
            "5",
            r"printf 'A\nB\nC\nD\nE'; read line; printf 'F\nG'; read line",
        ])
        .output()
        .expect("create five-row pane");
    assert!(pane.status.success(), "{pane:?}");
    let pane_id = std::str::from_utf8(&pane.stdout).unwrap().trim();
    let capture = |lines, start, end| {
        tmux::capture_pane(pane_id, lines, false, start, end, false, socket_opt)
    };

    wait_for_pane_output(pane_id, "D\nE", Duration::from_secs(5), socket).await;
    assert_eq!(
        capture(None, Some(-20), Some(-1)).await.unwrap().trim_end(),
        "A"
    );
    assert_eq!(
        capture(None, Some(-20), None).await.unwrap().trim_end(),
        "A\nB\nC\nD\nE"
    );

    // Enter advances to F, scrolling A and B into history once G appears.
    tmux::send_keys(pane_id, "Enter", false, socket_opt)
        .await
        .unwrap();
    wait_for_pane_output(pane_id, "F\nG", Duration::from_secs(5), socket).await;
    assert_eq!(
        capture(None, Some(-20), Some(-1)).await.unwrap().trim_end(),
        "A\nB"
    );
    assert_eq!(
        capture(None, None, Some(-1)).await.unwrap().trim_end(),
        "B\nC"
    );
    assert_eq!(
        capture(Some(1), None, None).await.unwrap().trim_end(),
        "B\nC\nD\nE\nF\nG"
    );
}
