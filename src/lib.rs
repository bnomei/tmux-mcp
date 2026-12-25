//! Library surface for embedding the tmux MCP control plane.
//!
//! Modules cover side-channel command tracking, security policy, the tmux process
//! adapter, and shared DTO types. [`serve_stdio`] runs the policy-filtered MCP
//! adapter without exposing SDK types to embedders.

mod server;

/// Serve a single client until EOF or shutdown. The caller owns signal handling.
/// Use a dedicated tracker and keep its tmux target fixed for this server's lifetime.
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
