#![cfg(unix)]

//! Exercise tracked commands, Native Tasks and resource subscriptions over stdio.
//! Requests on one connection can opt in to Tasks independently. Discovery
//! must not change how a later ordinary caller collects a command result.
//! Run with `TMUX_MCP_INTEGRATION=1 cargo test --locked --test protocol`.

use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const TASKS: &str = "io.modelcontextprotocol/tasks";

/// Own the socket and shell independently of the MCP child. Restarting only
/// the child discards its command records without replacing the pane.
struct Tmux(tempfile::TempDir);

impl Tmux {
    fn new() -> Self {
        let tmux = Self(tempfile::tempdir().unwrap());
        tmux.run(&[
            "-f",
            "/dev/null",
            "new-session",
            "-d",
            "-s",
            "wire",
            "bash",
            "--norc",
            "--noprofile",
        ]);
        tmux
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new("tmux");
        cmd.env_remove("TMUX")
            .arg("-S")
            .arg(self.0.path().join("sock"))
            .current_dir(self.0.path());
        cmd
    }

    fn run(&self, args: &[&str]) -> String {
        let out = self.command().args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn server(&self, policy: &str) -> Server {
        let dir = self.0.path();
        std::fs::write(
            dir.join("config.toml"),
            format!("[security]\nenabled=true\n{policy}"),
        )
        .unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_tmux-mcp-rs"))
            .current_dir(dir)
            .env_clear()
            // Exercise the minimal environment of a non-interactive SSH session.
            .env("LANG", "C")
            .env(
                "PATH",
                std::env::join_paths(
                    std::iter::once(dir.to_owned())
                        .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
                )
                .unwrap(),
            )
            .args([
                "--shell-type",
                "bash",
                "--config",
                "config.toml",
                "--socket",
            ])
            .arg(dir.join("sock"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Server {
            child,
            lines,
            id: 0,
        }
    }
}

impl Drop for Tmux {
    fn drop(&mut self) {
        let _ = self.command().arg("kill-server").output();
    }
}

struct Server {
    child: Child,
    lines: Receiver<String>,
    id: u32,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn send(&mut self, method: &str, mut params: Value, tasks: bool) {
        self.id += 1;
        let caps = if tasks {
            json!({"extensions": {(TASKS): {}}})
        } else {
            json!({})
        };
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"wire","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":caps
        });
        let request = json!({"jsonrpc":"2.0", "id":self.id, "method":method, "params":params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
    }

    fn receive(&self) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(15))
            .expect("stdio message");
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["jsonrpc"], "2.0");
        reply
    }

    /// Wait for one outstanding request, discarding notifications. Subscription
    /// tests use `send` and `receive` because events can precede the reply.
    fn request(&mut self, method: &str, params: Value, tasks: bool) -> Value {
        self.send(method, params, tasks);
        loop {
            let reply = self.receive();
            if reply.get("id").is_some() {
                assert_eq!(reply["id"], self.id, "{reply}");
                return reply;
            }
        }
    }

    fn result(&mut self, method: &str, params: Value, tasks: bool) -> Value {
        let mut reply = self.request(method, params, tasks);
        assert!(reply["result"].is_object(), "{method}: {reply}");
        reply["result"].take()
    }

    fn tool(&mut self, name: &str, args: Value, tasks: bool) -> Value {
        self.result("tools/call", json!({"name":name,"arguments":args}), tasks)
    }

    fn execute(&mut self, command: &str, wait: u64, tasks: bool) -> Value {
        self.tool(
            "execute-command",
            json!({"paneId":"%0","command":command,"waitMs":wait}),
            tasks,
        )
    }

    fn get(&mut self, id: &Value, wait: u64) -> Value {
        self.tool(
            "get-command-result",
            json!({"commandId":id,"waitMs":wait}),
            false,
        )
    }
}

// r[verify tmux.command.uncertainty]
#[test]
fn killing_last_target_finishes_active_and_queued_commands() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    for (tool, target, policy) in [
        ("kill-pane", json!({"paneId":"%0"}), ""),
        (
            "kill-window",
            json!({"windowId":"@0"}),
            "allowed_sessions=['wire']",
        ),
        (
            "kill-session",
            json!({"sessionId":"wire"}),
            "allowed_sessions=['wire']",
        ),
    ] {
        let tmux = Tmux::new();
        let mut server = tmux.server(policy);
        let task = server.execute("sleep 30", 0, true);
        let id = &task["taskId"];
        let deadline = Instant::now() + Duration::from_secs(5);
        while server.get(id, 50)["structuredContent"]["phase"] != "executing" {
            assert!(Instant::now() < deadline, "command never started");
        }
        let queued = server.execute("echo queued", 0, false);
        assert_eq!(queued["structuredContent"]["status"], "queued");
        if tool == "kill-pane" {
            // Removing one session link must leave both records live.
            tmux.run(&["new-session", "-d", "-s", "linked", "-t", "wire"]);
            let unlink = server.tool("kill-session", json!({"sessionId":"linked"}), false);
            assert_ne!(unlink["isError"], true, "{unlink}");
            assert_eq!(server.get(id, 0)["structuredContent"]["phase"], "executing");
        }
        let killed = server.tool(tool, target, false);
        assert_ne!(killed["isError"], true, "{killed}");
        let result = server.get(id, 500);
        assert_eq!(
            result["structuredContent"]["reason"], "outcome_unknown",
            "{tool}: {result}"
        );
        let next = server.get(&queued["structuredContent"]["commandId"], 0);
        assert_eq!(next["structuredContent"]["reason"], "not_sent", "{next}");
        let task = server.result("tasks/get", json!({"taskId":id}), true);
        assert_eq!(task["status"], "completed", "{task}");
    }
}

// r[verify tmux.resources.changes]
#[test]
fn test_subscription_invalidates_first_and_last_session() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let tmux = Tmux(tempfile::tempdir().unwrap());
    let mut server = tmux.server("allowed_sessions=['wire']");
    server.send(
        "subscriptions/listen",
        json!({"notifications":{"resourcesListChanged":true}}),
        false,
    );
    let ack = server.receive();
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
    assert_eq!(ack["params"]["notifications"]["resourcesListChanged"], true);

    server.send(
        "tools/call",
        json!({"name":"create-session","arguments":{"name":"hidden"}}),
        false,
    );
    let denied = server.receive();
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert!(matches!(
        server.lines.recv_timeout(Duration::from_millis(200)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    for (name, args) in [
        ("create-session", json!({"name":"wire"})),
        ("kill-session", json!({"sessionId":"wire"})),
    ] {
        server.send("tools/call", json!({"name":name,"arguments":args}), false);
        let mut messages = [server.receive(), server.receive()];
        messages.sort_by_key(|m| m.get("id").is_some());
        let [event, reply] = messages;
        assert_eq!(reply["id"], server.id, "{name}: {reply}");
        assert_eq!(reply["result"]["isError"], false, "{name}: {reply}");
        assert_eq!(event["method"], "notifications/resources/list_changed");
        assert_eq!(
            event["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
            1
        );
    }
}

// r[verify tmux.resources.changes]
#[test]
fn test_tree_subscription_filters_and_delivers_updates() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let tmux = Tmux::new();
    tmux.run(&["new-session", "-d", "-s", "other"]);
    tmux.run(&["new-session", "-d", "-s", "hidden"]);
    tmux.run(&["new-window", "-d", "-t", "wire:", "-n", "second"]);
    let mut server = tmux.server("allowed_sessions=['wire', '$1']");
    let tree = "tmux://session/$0/tree";
    let other = "tmux://session/$1/tree";
    let read = server.result("resources/read", json!({"uri":tree}), false);
    let snapshot: Value =
        serde_json::from_str(read["contents"][0]["text"].as_str().unwrap()).unwrap();
    let windows = snapshot["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 2);
    for (window, pane) in windows.iter().zip(["%0", "%3"]) {
        assert_eq!(window["panes"].as_array().unwrap().len(), 1);
        assert_eq!(window["panes"][0]["id"], pane);
    }
    server.send("subscriptions/listen", json!({"notifications":{"resourcesListChanged":true,"resourceSubscriptions":[tree,other,"tmux://session/$2/tree","tmux://pane/%0"]}}), false);
    let subscription_id = server.id;
    let ack = server.receive();
    assert_eq!(
        ack["method"], "notifications/subscriptions/acknowledged",
        "{ack}"
    );
    assert_eq!(
        ack["params"]["notifications"]["resourceSubscriptions"],
        json!([tree, other])
    );
    server.send(
        "tools/call",
        json!({"name":"rename-window","arguments":{"windowId":"@0","name":"changed"}}),
        false,
    );
    let first = server.receive();
    if first.get("id").is_some() {
        assert_eq!(first["result"]["isError"], false, "{first}");
    }
    let mut messages = [first, server.receive()];
    messages.sort_by_key(|m| m.get("id").is_some());
    assert_eq!(
        messages[0]["method"], "notifications/resources/updated",
        "{messages:?}"
    );
    assert_eq!(messages[0]["params"]["uri"], tree);
    assert_eq!(
        messages[0]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        subscription_id
    );
    assert_eq!(messages[1]["id"], server.id);
    assert_eq!(messages[1]["result"]["isError"], false);

    tmux.run(&["rename-session", "-t", "wire", "outside"]);
    server.send(
        "tools/call",
        json!({"name":"create-window","arguments":{"sessionId":"$1","name":"extra"}}),
        false,
    );
    let mut messages = [server.receive(), server.receive(), server.receive()];
    messages.sort_by_key(|m| m["method"].as_str().unwrap_or_default().to_owned());
    assert_eq!(messages[0]["result"]["isError"], false, "{messages:?}");
    assert_eq!(
        messages[1]["method"],
        "notifications/resources/list_changed"
    );
    assert_eq!(messages[2]["params"]["uri"], other);
    let denied = server.result("resources/read", json!({"uri":tree}), false);
    assert!(denied["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Access denied"));
}

// r[verify tmux.command.admission]
// r[verify tmux.policy.scope]
// r[verify tmux.command.receipt]
#[test]
fn test_accepted_command_survives_transient_lookup_failure() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let tmux = Tmux::new();
    // The command itself disables inventory lookups after dispatch. The pane
    // and exit report remain available while authorization cannot be rechecked.
    let wrapper = tmux.0.path().join("tmux");
    std::fs::write(
        &wrapper,
        r#"#!/bin/sh
case " $* " in
    *" list-panes -a "*) if test -f offline; then exit 1; fi ;;
esac
PATH=${PATH#*:} exec tmux "$@"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut server = tmux.server("allowed_sessions=['wire']");
    let reply = server.execute("touch offline; echo PRIVATE_RESULT; false", 5000, true);
    let body = &reply["structuredContent"];
    assert_eq!(reply["resultType"], "complete", "{reply}");
    assert_eq!(reply["isError"], true);
    assert_eq!(body["error"]["code"], "unavailable", "{reply}");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Do not resubmit"));
    assert_eq!(body.as_object().unwrap().len(), 2);
    assert!(!reply.to_string().contains("PRIVATE_RESULT"));
    let id = &body["commandId"];
    assert!(id.is_string());
    std::fs::remove_file(tmux.0.path().join("offline")).unwrap();
    let recovered = server.get(id, 5000);
    assert_eq!(recovered["structuredContent"]["commandId"], *id);
    assert_eq!(recovered["structuredContent"]["exitCode"], 1);
}

// r[verify tmux.tasks.negotiation]
// r[verify tmux.command.snapshot]
// r[verify tmux.command.capture]
// r[verify tmux.command.wait]
// r[verify tmux.command.retention]
#[test]
fn test_fast_failure_and_ordinary_wait() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let tmux = Tmux::new();
    let mut server = tmux.server("");
    let discovery = server.result("server/discover", json!({}), true);
    assert!(discovery["capabilities"]["extensions"][TASKS].is_object());
    let fast = server.execute("false", 5000, true);
    assert_eq!(fast["resultType"], "complete", "{fast}");
    assert_eq!(fast["isError"], true);
    let failed = &fast["structuredContent"];
    assert_eq!(failed["schemaVersion"], 2);
    assert_eq!(failed["paneId"], "%0");
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["exitCode"], 1);
    assert!(failed["elapsedMs"].is_u64());

    let ordinary = server.execute("sleep 1; echo wire-ok", 1, false);
    assert_eq!(ordinary["resultType"], "complete");
    let snapshot = &ordinary["structuredContent"];
    assert_eq!(snapshot["waitTimedOut"], true, "{ordinary}");
    let id = &snapshot["commandId"];
    assert!(id.is_string());
    for command_id in [id, &failed["commandId"]] {
        let denied = server.request("tasks/get", json!({"taskId":command_id}), true);
        assert_eq!(denied["error"]["code"], -32602, "{denied}");
    }
    let done = server.get(id, 5000);
    let result = &done["structuredContent"];
    assert_eq!(result["commandId"], *id);
    assert_eq!(result["status"], "completed", "{done}");
    assert_eq!(result["exitCode"], 0);
    assert!(result.get("waitTimedOut").is_none());
    assert!(result["capture"]["text"]
        .as_str()
        .unwrap()
        .contains("wire-ok"));
    assert_eq!(server.get(id, 0), done);
    drop(server);
    let mut restarted = tmux.server("");
    assert_eq!(
        restarted.get(id, 0)["structuredContent"]["error"]["code"],
        "unavailable"
    );
}

// r[verify tmux.tasks.lifecycle]
// r[verify tmux.command.cancel]
// r[verify tmux.command.admission]
#[test]
fn test_running_task_and_pane_queue_share_one_tracker() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let tmux = Tmux::new();
    let mut server = tmux.server("");
    let slow = server.execute("sleep 30", 0, true);
    assert_eq!(slow["resultType"], "task", "{slow}");
    let id = &slow["taskId"];
    assert!(id.is_string());
    let params = json!({"taskId":id});
    let denied = server.request("tasks/get", params.clone(), false);
    assert_eq!(denied["error"]["code"], -32021, "{denied}");
    let running = server.result("tasks/get", params.clone(), true);
    assert_eq!(running["status"], "working");
    assert!(running.get("result").is_none());
    for tool in ["get-command-result", "cancel-command"] {
        let rejected = server.tool(tool, json!({"commandId":id,"socket":"other"}), false);
        assert_eq!(rejected["isError"], true, "{rejected}");
        assert!(rejected["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("socket"));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = server.get(id, 0);
        assert_eq!(current["structuredContent"]["commandId"], *id);
        if current["structuredContent"]["phase"] == "executing"
            && tmux
                .run(&["display-message", "-p", "#{pane_current_command}"])
                .trim()
                == "sleep"
        {
            break;
        }
        assert!(Instant::now() < deadline, "{current}");
        thread::sleep(Duration::from_millis(25));
    }
    server.result(
        "tasks/update",
        json!({"taskId":id,"inputResponses":{"unexpected":"WIRE_INPUT"}}),
        true,
    );
    assert!(!tmux.run(&["capture-pane", "-p"]).contains("WIRE_INPUT"));

    let queued = server.execute("echo skipped >> order", 0, false);
    let snapshot = &queued["structuredContent"];
    assert_eq!(snapshot["status"], "queued", "{queued}");
    assert!(snapshot.get("exitCode").is_none());
    let cancelled = server.tool(
        "cancel-command",
        json!({"commandId":snapshot["commandId"]}),
        false,
    );
    assert_eq!(cancelled["structuredContent"]["status"], "cancelled");
    let next = server.execute("echo first >> order; false", 0, true);
    assert_eq!(next["resultType"], "task");
    let next_id = &next["taskId"];
    assert_ne!(next_id, id);
    let last = server.execute("echo last >> order", 0, false);
    assert_eq!(last["structuredContent"]["status"], "queued");
    assert_eq!(
        server.get(next_id, 1)["structuredContent"]["waitTimedOut"],
        true
    );
    let ack = server.result("tasks/cancel", params.clone(), true);
    assert!(ack.get("status").is_none());
    let stopped = server.get(id, 5000);
    assert_eq!(
        stopped["structuredContent"]["status"], "cancelled",
        "{stopped}"
    );
    assert_eq!(stopped["structuredContent"]["exitCode"], 130);
    let task = server.result("tasks/get", params, true);
    assert_eq!(task["status"], "cancelled");
    assert!(task.get("result").is_none());
    let failed = server.get(next_id, 5000);
    let task = server.result("tasks/get", json!({"taskId":next_id}), true);
    assert_eq!(task["status"], "completed", "{task}");
    assert_eq!(task["result"]["isError"], true);
    assert_eq!(task["result"]["structuredContent"]["exitCode"], 1);
    assert_eq!(
        task["result"]["structuredContent"],
        failed["structuredContent"]
    );
    let final_result = server.get(&last["structuredContent"]["commandId"], 5000);
    assert_eq!(final_result["structuredContent"]["status"], "completed");
    assert_eq!(
        std::fs::read_to_string(tmux.0.path().join("order")).unwrap(),
        "first\nlast\n"
    );
}

// r[verify tmux.policy.scope]
// r[verify tmux.tasks.negotiation]
#[test]
fn test_command_policy_and_invalid_arguments() {
    if std::env::var("TMUX_MCP_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let tmux = Tmux::new();
    let mut server = tmux.server(
        "allowed_sessions=['wire']\n[security.tools]\nmode='deny'\nitems=['cancel-command']",
    );
    for (key, value) in [
        ("rawMode", json!(true)),
        ("noEnter", json!(true)),
        ("commandFile", json!("file")),
    ] {
        let args = json!({"paneId":"%0","command":"true",(key):value});
        let invalid = server.tool("execute-command", args, true);
        assert_eq!(invalid["isError"], true, "{invalid}");
        assert!(invalid["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(key));
    }
    let invalid = server.execute("true", 120001, true);
    assert_eq!(invalid["isError"], true);
    assert_eq!(
        invalid["structuredContent"]["error"]["code"],
        "invalid_wait"
    );
    let task = server.execute("sleep 1", 0, true);
    assert_eq!(task["resultType"], "task", "{task}");
    let id = &task["taskId"];
    let denied = server.request("tasks/cancel", json!({"taskId":id}), true);
    assert_eq!(denied["error"]["code"], -32602);
    assert_eq!(denied["error"]["message"], "Unknown or unavailable task");
    assert_eq!(
        server.get(id, 5000)["structuredContent"]["status"],
        "completed"
    );
    tmux.run(&["rename-session", "-t", "wire", "outside"]);
    assert_eq!(
        server.get(id, 0)["structuredContent"]["error"]["code"],
        "unavailable"
    );
    let denied = server.request("tasks/get", json!({"taskId":id}), true);
    assert_eq!(denied["error"]["code"], -32602);
    let denied = server.execute("true", 0, true);
    assert_eq!(denied["structuredContent"]["error"]["code"], "not_sent");
    drop(server);
    let mut restricted = tmux.server("[security.tools]\nmode='deny'\nitems=['get-command-result']");
    let discovery = restricted.result("server/discover", json!({}), true);
    assert!(discovery["capabilities"]["extensions"].get(TASKS).is_none());
    let tools = restricted.result("tools/list", json!({}), true);
    assert!(!tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "execute-command" || t["name"] == "cancel-command"));
}
