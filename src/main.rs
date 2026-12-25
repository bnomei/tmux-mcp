//! Resolve startup policy and process-wide tmux routing before serving MCP over stdio.
//!
//! Only `--config` loads TOML. A detected tmux older than 3.0 stops startup;
//! an unavailable version probe leaves connection errors to individual calls.
//! Diagnostics go to stderr so stdout stays available for protocol messages.

use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use tmux_mcp_rs::types::ShellType;

/// Process CLI: shell dialect, config path, and socket/SSH isolation overrides.
#[derive(Parser, Debug)]
#[command(name = "tmux-mcp-rs")]
#[command(about = "Tmux MCP server in Rust")]
#[command(version)]
struct Cli {
    /// Detect the live shell (`auto`) or require a specific dialect (`bash`, `zsh`, `fish`).
    /// Overridden by `[shell].type` in config.toml when that field is set.
    #[arg(short = 't', long = "shell-type", default_value = "auto")]
    shell_type: String,

    /// Path to config.toml (security, tracking, search, shell, ssh sections).
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,

    /// Tmux socket path written to `TMUX_MCP_SOCKET` for process-wide isolation.
    #[arg(short = 's', long = "socket")]
    socket: Option<PathBuf>,

    /// Remote tmux via OpenSSH (`user@host` or extra ssh argv). Overrides config/env.
    #[arg(short = 'r', long = "ssh")]
    ssh: Option<String>,
}

/// `auto` defers detection until dispatch. A misspelled requirement must fail
/// startup rather than silently enabling detection.
fn parse_shell_type(s: &str) -> Result<ShellType, String> {
    match s.to_lowercase().as_str() {
        "auto" => Ok(ShellType::Unknown),
        "bash" => Ok(ShellType::Bash),
        "zsh" => Ok(ShellType::Zsh),
        "fish" => Ok(ShellType::Fish),
        _ => Err(format!(
            "unknown shell type \"{s}\", expected one of: bash, zsh, fish, auto"
        )),
    }
}

fn init_tracing() {
    if let Ok(filter) = EnvFilter::try_from_default_env() {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
            .init();
    }
}

/// Signal the stdio service to stop tracking on Ctrl-C or Unix SIGTERM.
/// If the runtime cannot install a SIGTERM listener, keep waiting for Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = ctrl_c.await;
                return;
            }
        };

        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

#[tokio::main]
async fn main() {
    init_tracing();
    if let Err(error) = run(Cli::parse()).await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

// r[impl tmux.config.startup]
async fn run(cli: Cli) -> Result<(), String> {
    use tmux_mcp_rs::{security::ConfigFile, tmux};
    let config = if let Some(path) = cli.config {
        let contents =
            std::fs::read_to_string(path).map_err(|e| format!("Error reading config file: {e}"))?;
        ConfigFile::parse(&contents).map_err(|e| format!("Error parsing config file: {e}"))?
    } else {
        ConfigFile::default()
    };
    let shell = parse_shell_type(
        config
            .shell
            .shell_type
            .as_deref()
            .unwrap_or(&cli.shell_type),
    )
    .map_err(|e| format!("Error parsing shell type: {e}"))?;
    // Freeze the route before the version probe and tracker construction so
    // both use the same tmux endpoint. Unspecified overrides leave the
    // corresponding environment defaults in effect.
    if let Some(socket) = cli.socket {
        std::env::set_var("TMUX_MCP_SOCKET", socket);
    }
    if let Some(ssh) = cli.ssh.or(config.ssh.remote) {
        std::env::set_var("TMUX_MCP_SSH", ssh);
    }
    tmux::freeze_process_defaults()
        .map_err(|e| format!("Error parsing SSH connection string: {e}"))?;
    let policy = tmux_mcp_rs::security::SecurityPolicy::from_config_with_env(config.security)
        .map_err(|e| format!("Error loading security policy: {e}"))?;
    if let Some((major, minor)) = tmux_mcp_rs::tmux::tmux_version().await {
        if major < 3 {
            return Err(format!(
                "Error: tmux-mcp-rs requires tmux 3.0 or newer; found tmux {major}.{minor}"
            ));
        }
    }
    let tracker = tmux_mcp_rs::commands::CommandTracker::with_tracking(shell, config.tracking);
    tmux_mcp_rs::serve_stdio(tracker, policy, config.search, shutdown_signal())
        .await
        .map_err(|e| format!("Failed to start server: {e}"))
}

#[cfg(test)]
mod tests {
    use super::parse_shell_type;
    use tmux_mcp_rs::types::ShellType;

    #[test]
    fn parse_shell_type_recognizes_known_shells() {
        assert_eq!(parse_shell_type("auto"), Ok(ShellType::Unknown));
        assert_eq!(parse_shell_type("bash"), Ok(ShellType::Bash));
        assert_eq!(parse_shell_type("zsh"), Ok(ShellType::Zsh));
        assert_eq!(parse_shell_type("fish"), Ok(ShellType::Fish));
    }

    #[test]
    fn parse_shell_type_is_case_insensitive() {
        assert_eq!(parse_shell_type("ZSH"), Ok(ShellType::Zsh));
    }

    #[test]
    fn parse_shell_type_rejects_unknown_shells() {
        let err = parse_shell_type("unknown").expect_err("unknown shell should fail");
        assert!(err.contains("unknown shell type \"unknown\""));
        assert!(err.contains("bash, zsh, fish"));
    }
}
