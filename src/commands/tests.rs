//! Tracker regressions use a tmux stub to vary pane identity, interrupt races
//! and exit reporting independently of the keys actually sent.
//! Short inventory rows omit the window and socket: the stub appends `@1`
//! and the socket path. An input lease holds dispatch while fixtures change.

use super::*;
use crate::test_support::TmuxStub;
use tempfile::NamedTempFile;

fn spec() -> CommandSpec {
    CommandSpec::new("%1", "true")
}

async fn terminal(tracker: &CommandTracker, id: CommandId) -> CommandSnapshot {
    let result = tracker.wait(id, Duration::from_secs(3)).await.unwrap();
    assert!(!result.wait_timed_out, "{:?}", result.snapshot);
    result.snapshot
}

#[test]
fn rejects_unsafe_shell_lines_and_detects_live_dialect() {
    for line in [
        "",
        "a\nb",
        "a\rb",
        "# comment",
        "grep x # y",
        "sleep 1 &",
        "sleep 60&true",
    ] {
        assert!(shell::validate(line).is_err(), "{line}");
    }
    for line in ["echo '# literal'", "echo \"x#y\"", "a && b", "a &> file"] {
        shell::validate(line).unwrap();
    }
    assert_eq!(shell::dialect("/bin/fish"), Some(ShellType::Fish));
    assert_eq!(shell::dialect("-zsh"), Some(ShellType::Zsh));
    assert_eq!(shell::dialect("vim"), None);
    let wrapped = shell::wrap(
        "grep foo\\",
        CommandId(Uuid::new_v4()),
        "deadbeef",
        ShellType::Bash,
        Some("/tmp/test.sock"),
    );
    for part in [
        "grep foo\\ ; ",
        "wait-for -S",
        "tmux-mcp-ec-deadbeef",
        "/tmp/test.sock",
    ] {
        assert!(wrapped.contains(part));
    }
}

// r[verify tmux.command.capture]
#[test]
fn output_requires_unambiguous_boundaries_and_preserves_utf8_tail() {
    let id = CommandId(Uuid::new_v4());
    let start = format!("TMUX_MCP_START_{id}");
    let done = format!("TMUX_MCP_DONE_{id}_1");
    for bad in [
        format!("{start}\nopen"),
        format!("previous\n{done}"),
        format!("echo \"{start}\"\n{done}"),
        format!("{start}\nTMUX_MCP_START_other\n{done}"),
    ] {
        assert_eq!(shell::extract(&bad, id, 1, false), None);
    }
    assert_eq!(
        shell::extract(&format!("{start}\n{done}"), id, 1, false),
        Some((String::new(), false))
    );
    assert_eq!(
        shell::extract(&format!("error\n{done}"), id, 1, true),
        Some(("error".into(), true))
    );
    assert_eq!(
        shell::extract(&format!("TMUX_MCP_DONE_other_0\n{done}"), id, 1, true),
        None
    );
    let large = format!("{start}\n{}error\n{done}\nnext", "💥".repeat(20_000));
    let (text, truncated) = shell::extract(&large, id, 1, false).unwrap();
    assert!(truncated && text.ends_with("error") && (65533..=65536).contains(&text.len()));
}

// r[verify tmux.command.admission]
// r[verify tmux.input.recipients]
#[tokio::test]
async fn lease_blocks_fifo_and_queued_cancellation_never_types() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
    let tracker = CommandTracker::new(ShellType::Bash);
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    assert!(tracker.lease_input(&["%1".into()], None).await.is_err());
    let first = tracker
        .submit(CommandSpec::new("%1", "echo first"))
        .await
        .unwrap();
    let doomed = tracker
        .submit(CommandSpec::new("%1", "echo never"))
        .await
        .unwrap();
    let last = tracker
        .submit(CommandSpec::new("%1", "echo last"))
        .await
        .unwrap();
    assert!(
        tracker
            .record(&first.to_string(), true)
            .await
            .unwrap()
            .native
    );
    assert_eq!(
        tracker.cancel(doomed).await.unwrap().status,
        CommandStatus::Cancelled
    );
    assert_eq!(
        tracker.snapshot(first).await.unwrap().status,
        CommandStatus::Queued
    );
    assert!(
        !tracker
            .wait(first, Duration::ZERO)
            .await
            .unwrap()
            .wait_timed_out
    );
    assert!(
        tracker
            .wait(first, Duration::from_millis(1))
            .await
            .unwrap()
            .wait_timed_out
    );
    assert_eq!(log.as_file().metadata().unwrap().len(), 0);
    drop(lease);
    assert_eq!(
        terminal(&tracker, last).await.status,
        CommandStatus::Completed
    );
    let text = std::fs::read_to_string(log.path()).unwrap();
    assert!(!text.contains("never"));
    assert!(text.find("echo first").unwrap() < text.find("echo last").unwrap());
    assert_eq!(text.matches("Enter").count(), 2);
    assert!(
        !tracker
            .record(&last.to_string(), true)
            .await
            .unwrap()
            .native
    );
    tracker.shutdown().await;
}

// r[verify tmux.command.retention]
#[tokio::test]
async fn total_capacity_protects_live_and_recent_records_then_evicts_oldest() {
    let _stub = TmuxStub::new();
    let tracker = CommandTracker::with_tracking(
        ShellType::Bash,
        TrackingConfig {
            max_entries: 1,
            ..Default::default()
        },
    );
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    let id = tracker.submit(spec()).await.unwrap();
    assert!(tracker.submit(spec()).await.is_err());
    tracker.cancel(id).await.unwrap();
    assert!(tracker.submit(spec()).await.is_err());
    // Cross the five-minute eviction floor without reaching the history TTL.
    tracker
        .lock()
        .records
        .get_mut(&id)
        .unwrap()
        .view
        .execution
        .completed_at = Some(Instant::now() - Duration::from_secs(301));
    let next = tracker.submit(spec()).await.unwrap();
    assert!(tracker.snapshot(id).await.is_err());
    tracker.shutdown().await;
    drop(lease);
    assert_eq!(
        tracker.snapshot(next).await.unwrap().reason.as_deref(),
        Some("not_sent")
    );
    assert!(tracker.submit(spec()).await.is_err());
}

// r[verify tmux.command.uncertainty]
#[tokio::test]
async fn lost_waiter_recovers_exit_without_releasing_overdue_lane() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_WAIT_FOR_FAIL", "1");
    stub.set_var("TMUX_STUB_ERROR_CMD", "show-buffer");
    let tracker = CommandTracker::with_tracking(
        ShellType::Bash,
        TrackingConfig {
            tracking_deadline_seconds: 0,
            ..Default::default()
        },
    );
    let id = tracker.submit(spec()).await.unwrap();
    let next = tracker.submit(spec()).await.unwrap();
    let result = tracker.wait(id, Duration::from_millis(200)).await.unwrap();
    assert!(result.wait_timed_out && result.snapshot.overdue);
    assert_eq!(
        tracker.snapshot(next).await.unwrap().status,
        CommandStatus::Queued
    );
    stub.set_var("TMUX_STUB_EXIT_CODE", "130");
    stub.remove_var("TMUX_STUB_ERROR_CMD");
    let result = terminal(&tracker, id).await;
    assert_eq!(result.status, CommandStatus::Failed);
    assert_eq!(result.exit_code, Some(130));
    assert_eq!(terminal(&tracker, next).await.exit_code, Some(130));
    tracker.shutdown().await;
}

#[tokio::test]
async fn unknown_outcome_blocks_followups_even_without_record() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_ERROR_CMD", "send-keys");
    let tracker = CommandTracker::new(ShellType::Bash);
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    let id = tracker.submit(spec()).await.unwrap();
    let next = tracker.submit(spec()).await.unwrap();
    drop(lease);
    assert_eq!(
        terminal(&tracker, id).await.reason.as_deref(),
        Some("outcome_unknown")
    );
    assert_eq!(
        terminal(&tracker, next).await.reason.as_deref(),
        Some("not_sent")
    );
    tracker.lock().records.remove(&id);
    assert!(tracker.submit(spec()).await.is_err());
    tracker.shutdown().await;
}

// r[verify tmux.command.uncertainty]
#[tokio::test]
async fn preflight_only_blocks_the_lane_after_typing_starts() {
    // Inventory 1 selects the shell; 2 and 3 guard successive characters or chunks.
    let long = || CommandSpec::new("%1", format!("echo {}", "x".repeat(8000)));
    for (command, change_at, expected) in [
        (spec().delay_ms(1), "2", "not_sent"),
        (spec().delay_ms(1), "3", "outcome_unknown"),
        (long(), "2", "not_sent"),
        (long(), "3", "outcome_unknown"),
    ] {
        let mut stub = TmuxStub::new();
        let log = NamedTempFile::new().unwrap();
        let count = NamedTempFile::new().unwrap();
        stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
        let tracker = CommandTracker::new(ShellType::Bash);
        let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
        let first = tracker.submit(command).await.unwrap();
        let next = tracker
            .submit(CommandSpec::new("%1", "echo next"))
            .await
            .unwrap();
        stub.set_var("TMUX_STUB_INVENTORY_COUNT", count.path());
        stub.set_var("TMUX_STUB_CHANGE_AT", change_at);
        stub.set_var(
            "TMUX_STUB_CHANGED_PANES",
            "1000\t123456\t1234\t%1\t0\t0\t%1\tvim\talpha",
        );
        drop(lease);
        assert_eq!(
            terminal(&tracker, first).await.reason.as_deref(),
            Some(expected)
        );
        let second = terminal(&tracker, next).await;
        let sends = std::fs::read_to_string(log.path()).unwrap();
        if expected == "not_sent" {
            assert_eq!(second.status, CommandStatus::Completed);
            assert_eq!(sends.lines().count(), 2);
            assert!(sends.contains("echo next"));
        } else {
            assert_eq!(second.reason.as_deref(), Some("not_sent"));
            assert_eq!(sends.lines().count(), 1);
            assert!(!sends.contains("Enter"));
        }
        tracker.shutdown().await;
    }
}

// r[verify tmux.command.admission]
// r[verify tmux.shell.selection]
#[tokio::test]
async fn explicit_shell_must_match_and_auto_requires_a_known_dialect() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
    for (expected, program) in [
        (ShellType::Bash, "fish"),
        (ShellType::Unknown, "vim"),
        (ShellType::Unknown, "fish"),
    ] {
        stub.set_var(
            "TMUX_STUB_TRACKER_PANES",
            format!("1000\t123456\t1234\t%1\t0\t0\t%1\t{program}\talpha"),
        );
        let tracker = CommandTracker::new(expected);
        let id = tracker.submit(spec()).await.unwrap();
        let result = terminal(&tracker, id).await;
        if expected == ShellType::Unknown && program == "fish" {
            assert_eq!(result.status, CommandStatus::Completed);
            assert!(std::fs::read_to_string(log.path())
                .unwrap()
                .contains("$status"));
        } else {
            assert_eq!(result.reason.as_deref(), Some("not_sent"));
            assert_eq!(log.as_file().metadata().unwrap().len(), 0);
        }
        tracker.shutdown().await;
    }
}

#[tokio::test]
async fn rechecks_pane_incarnation_before_typing() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
    let tracker = CommandTracker::new(ShellType::Bash);
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    let id = tracker.submit(spec()).await.unwrap();
    stub.set_var(
        "TMUX_STUB_TRACKER_PANES",
        "1000\t123456\t8888\t%1\t0\t0\t%1\tbash\talpha",
    );
    drop(lease);
    assert_eq!(
        terminal(&tracker, id).await.reason.as_deref(),
        Some("not_sent")
    );
    assert_eq!(log.as_file().metadata().unwrap().len(), 0);
    tracker.shutdown().await;
}

// r[verify tmux.policy.scope]
#[tokio::test]
async fn linked_forbidden_session_blocks_dispatch_and_failed_lookup_is_not_destruction() {
    let mut stub = TmuxStub::new();
    let policy = SecurityPolicy::from_config(crate::security::SecurityConfig {
        allowed_sessions: Some(vec!["alpha".into()]),
        ..Default::default()
    })
    .unwrap();
    let tracker = CommandTracker::new(ShellType::Bash).with_policy(policy);
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    let id = tracker.submit(spec()).await.unwrap();
    let read = || async {
        tracker
            .authorize_command(&id.to_string(), "get-command-result")
            .await
    };
    let alpha = "1000\t123456\t1234\t%1\t0\t0\t$1\tbash\talpha";
    stub.set_var(
        "TMUX_STUB_TRACKER_PANES",
        format!("{alpha}\n1000\t123456\t1234\t%1\t0\t0\t$2\tbash\tbeta"),
    );
    drop(lease);
    assert_eq!(
        terminal(&tracker, id).await.reason.as_deref(),
        Some("not_sent")
    );
    assert!(matches!(read().await, Err(Error::PolicyDenied { .. })));
    stub.set_var("TMUX_STUB_ERROR_CMD", "list-panes");
    assert!(read().await.is_err());
    stub.remove_var("TMUX_STUB_ERROR_CMD");
    stub.set_var("TMUX_STUB_TRACKER_PANES", alpha.replace("%1", "%9"));
    read().await.unwrap();
    tracker.shutdown().await;
}

// r[verify tmux.command.cancel]
#[tokio::test]
async fn interrupt_is_guarded_and_sent_at_most_once() {
    let mut stub = TmuxStub::new();
    let log = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SEND_KEYS_LOG", log.path());
    stub.set_var("TMUX_STUB_WAIT_FOR_FAIL", "1");
    stub.set_var("TMUX_STUB_ERROR_CMD", "show-buffer");
    let tracker = CommandTracker::new(ShellType::Bash);
    let id = tracker.submit(spec()).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while tracker.snapshot(id).await.unwrap().phase != Some("executing") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(tracker.cancel(id).await.is_err());
    let row = "1000\t123456\t1234\t%1\t0\t0\t%1\tsleep\talpha";
    stub.set_var(
        "TMUX_STUB_TRACKER_PANES",
        row.replace("\t0\t0\t", "\t0\t1\t"),
    );
    assert!(tracker.cancel(id).await.is_err());
    stub.set_var("TMUX_STUB_TRACKER_PANES", row);
    let lease = tracker.lease_input(&["%1".into()], None).await.unwrap();
    assert!(tracker.cancel(id).await.is_err());
    drop(lease);
    let (first, repeat) = tokio::join!(tracker.cancel(id), tracker.cancel(id));
    for result in [first, repeat] {
        assert_eq!(result.unwrap().phase, Some("interrupt_pending"));
    }
    assert_eq!(
        std::fs::read_to_string(log.path())
            .unwrap()
            .matches("C-c")
            .count(),
        1
    );
    stub.set_var("TMUX_STUB_EXIT_CODE", "130");
    stub.remove_var("TMUX_STUB_ERROR_CMD");
    assert_eq!(
        terminal(&tracker, id).await.status,
        CommandStatus::Cancelled
    );
    tracker.shutdown().await;
}

#[tokio::test]
async fn ssh_lanes_and_waiting_limit_are_socket_scoped() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_MCP_SSH", "example.invalid");
    let log = NamedTempFile::new().unwrap();
    stub.set_var("TMUX_STUB_SSH_LOG", log.path());
    let tracker = CommandTracker::new(ShellType::Bash);
    let lease = tracker
        .lease_input(&["%1".into()], Some("/a"))
        .await
        .unwrap();
    for _ in 0..32 {
        tracker.submit(spec().socket("/a")).await.unwrap();
    }
    assert!(tracker.submit(spec().socket("/a")).await.is_err());
    let id = tracker.submit(spec().socket("/b")).await.unwrap();
    assert_eq!(
        terminal(&tracker, id).await.status,
        CommandStatus::Completed
    );
    let argv = std::fs::read_to_string(log.path()).unwrap();
    assert!(argv
        .lines()
        .any(|line| line.contains("send-keys") && line.contains("/b")));
    assert!(!argv
        .lines()
        .any(|line| line.contains("send-keys") && line.contains("/a")));
    tracker.shutdown().await;
    drop(lease);
}

#[tokio::test]
async fn capture_is_published_once_and_does_not_hold_lane() {
    let mut stub = TmuxStub::new();
    stub.set_var("TMUX_STUB_CAPTURE_SLEEP_SECS", "2");
    let tracker = CommandTracker::new(ShellType::Bash);
    let id = tracker.submit(spec()).await.unwrap();
    let next = tracker.submit(spec()).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while tracker.snapshot(next).await.unwrap().phase != Some("collecting_output") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        tracker.snapshot(id).await.unwrap().phase,
        Some("collecting_output")
    );
    let snapshot = terminal(&tracker, id).await;
    assert_eq!(snapshot.status, CommandStatus::Completed);
    assert_eq!(snapshot.output, None);
    // Make a fresh capture succeed so an accidental recapture would be visible.
    stub.remove_var("TMUX_STUB_CAPTURE_SLEEP_SECS");
    stub.set_var("TMUX_MCP_TEST_COMMAND_ID", id.to_string());
    assert_eq!(tracker.snapshot(id).await.unwrap().output, None);
    assert_eq!(
        tracker.snapshot(id).await.unwrap().elapsed_ms,
        snapshot.elapsed_ms
    );
    tracker.shutdown().await;
}
