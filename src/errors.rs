//! Distinguish configuration, authorization and tmux failures from shell outcomes.
//!
//! Shell exit codes belong to [`crate::commands::CommandSnapshot`], even on failure.
//! A lookup error alone says nothing about whether the pane still exists.

#![allow(dead_code)]

use thiserror::Error;

/// Convenience result type for tmux-mcp-rs operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Failures reported by the Rust API when it cannot perform an operation.
///
/// Match variants rather than parsing diagnostic strings. Messages may include
/// caller input or process diagnostics; review them before logging or sharing.
#[derive(Debug, Error)]
pub enum Error {
    /// Configuration file IO or TOML/schema failure (including invalid regex patterns).
    #[error("config error: {message}")]
    Config {
        /// The setting, expression or file operation that prevented startup.
        message: String,
    },

    /// Security policy denied the requested tool, target, path, or command.
    #[error("policy denied: {message}")]
    PolicyDenied {
        /// The rejected operation or target and the policy constraint it failed.
        message: String,
    },

    /// The tmux operation failed locally or over SSH.
    #[error("tmux error: {message}")]
    Tmux {
        /// Process diagnostics or the operation that could not be confirmed.
        message: String,
    },

    /// Tabular or marker output from tmux could not be parsed into DTOs.
    #[error("parse error: {message}")]
    Parse {
        /// Why the returned data could not be interpreted.
        message: String,
    },

    /// The request is invalid for the supplied arguments or current target state.
    #[error("invalid argument: {message}")]
    InvalidArgument {
        /// The unmet precondition, which may depend on a live tmux lookup.
        message: String,
    },
}
