//! Run an MCP server or track commands in a tmux session you can attach to.
//!
//! Use [`serve_stdio`] for a policy-filtered client connection. For trusted
//! Rust callers, [`commands::CommandTracker`] queues work per pane and collects
//! shell exit status independently of scrollback. Direct tracker calls and
//! low-level [`tmux`] operations do not inherit an MCP client's permissions.
//!
//! # Embedding a read-only server
//!
//! This example restricts the tool surface without reading `TMUX_MCP_TOOLS`.
//! Read access can still expose terminal output and paste buffers.
//!
//! ```no_run
//! use tmux_mcp_rs::{commands::CommandTracker, security::{ConfigFile, SecurityPolicy},
//!                   serve_stdio, tmux, types::ShellType};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! tmux::freeze_process_defaults()?;
//! let config = ConfigFile::parse(r#"
//!     [security.tools]
//!     mode = "allow"
//!     items = ["@read"]
//! "#)?;
//! let policy = SecurityPolicy::from_config(config.security)?;
//! let tracker = CommandTracker::with_tracking(ShellType::Unknown, config.tracking);
//! serve_stdio(tracker, policy, config.search, async {
//!     let _ = tokio::signal::ctrl_c().await;
//! }).await?;
//! # Ok(())
//! # }
//! ```

mod server;

/// Serve one MCP client over stdin and stdout until EOF or `shutdown` resolves.
///
/// Reserve stdout for protocol messages and supply a fresh, dedicated tracker.
/// Keep the socket and SSH defaults fixed for the connection. After the service
/// stops, the server shuts down the tracker without terminating tmux shells.
/// Resolve `shutdown` and await this function to allow that cleanup to run.
///
/// # Errors
/// Returns an error if the MCP service fails to start or its task fails to join.
pub async fn serve_stdio(
    tracker: commands::CommandTracker,
    policy: security::SecurityPolicy,
    search: security::SearchConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rmcp::ServiceExt;
    let server = server::TmuxMcpServer::new_with_search(tracker, policy, search);
    let service = server.clone().serve(rmcp::transport::io::stdio()).await?;
    let token = service.cancellation_token();
    let mut wait = Box::pin(service.waiting());
    let result = tokio::select! {
        result = &mut wait => result,
        _ = shutdown => { token.cancel(); wait.await }
    };
    server.tracker.shutdown().await;
    result?;
    Ok(())
}

/// Side-channel command execution tracking across tmux panes.
pub mod commands;
/// Domain errors and the crate-wide `Result` alias.
pub mod errors;
/// Security policy: tool surface, allowlists, command filters, buffer path sandbox.
pub mod security;
/// Local/SSH tmux process adapter, parsers, and buffer search.
pub mod tmux;
/// Shared session/window/pane/buffer/search DTOs used by tools and resources.
pub mod types;

#[cfg(test)]
mod test_support;
