#![allow(dead_code)]

//! Distinguish operation failures from the outcome of a tracked command.
//!
//! A successful lookup can return a [`crate::commands::CommandSnapshot`] with
//! a nonzero exit code or a tracking error. A failed lookup gives no such
//! evidence and does not by itself establish that the pane was destroyed.

use thiserror::Error;

/// Result of a policy check, tracker request or tmux operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Failures reported by the Rust API when it cannot perform an operation.
///
/// Match variants rather than parsing diagnostic strings. Messages may include
/// caller input or process diagnostics; review them before logging or sharing.
#[derive(Debug, Error)]
pub enum Error {
    /// Reading settings, parsing TOML or compiling a policy failed.
    #[error("config error: {message}")]
    Config {
        /// The setting, expression or file operation that failed validation or loading.
        message: String,
    },

    /// Security policy denied the requested tool, target, path, or command.
    #[error("policy denied: {message}")]
    PolicyDenied {
        /// The rejected operation or target and the policy constraint it failed.
        message: String,
    },

    /// The local or SSH client could not confirm the tmux operation.
    /// A transport failure after dispatch does not rule out side effects.
    #[error("tmux error: {message}")]
    Tmux {
        /// Process diagnostics or the operation that could not be confirmed.
        message: String,
    },

    /// The tmux reply lacked the metadata needed to identify or describe a target.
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
