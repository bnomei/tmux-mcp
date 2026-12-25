//! Compile MCP permissions and check operations against their live tmux targets.
//!
//! [`ConfigFile::parse`] reads startup settings. [`SecurityPolicy`] compiles
//! tool groups and command patterns, but does no tmux discovery. The caller
//! supplies current identities and checks each permission a workflow needs.

use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::commands::TrackingConfig;
use crate::errors::{Error, Result};

const TOOLS_ENV_VAR: &str = "TMUX_MCP_TOOLS";
const DEFAULT_BUFFER_DIR_NAME: &str = "tmux-mcp-buffers";

/// Whether `ToolFilter` items disable tools or form an exclusive allow set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ToolFilterMode {
    /// Exclude listed tools and groups from those otherwise permitted.
    #[default]
    Deny,
    /// Keep only listed tools and groups, subject to the capability flags.
    Allow,
}

/// Runtime tool-surface filtering configuration (`[security.tools]` / `TMUX_MCP_TOOLS`).
///
/// Use exact tool names such as `execute-command` or prefix a group with `@`,
/// as in `@read` or `@raw-input`. Unknown names fail policy compilation.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ToolFilter {
    /// Defaults to `deny`. With no items, `deny` excludes nothing and `allow` excludes all.
    #[serde(default)]
    pub mode: ToolFilterMode,
    /// Names and groups (`@all` includes every known tool). Compilation trims
    /// whitespace, folds ASCII case and ignores blank entries and duplicates.
    #[serde(default)]
    pub items: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledToolFilter {
    mode: ToolFilterMode,
    tools: BTreeSet<String>,
}

impl Default for CompiledToolFilter {
    fn default() -> Self {
        Self {
            mode: ToolFilterMode::Deny,
            tools: BTreeSet::new(),
        }
    }
}

struct ToolManifestEntry {
    name: &'static str,
    groups: &'static [&'static str],
}

// Policy names span all builds. The server filters its registered routes;
// expanding a group here cannot enable a feature omitted from the binary.
const TOOL_MANIFEST: &[ToolManifestEntry] = &[
    ToolManifestEntry {
        name: "socket-for-path",
        groups: &["socket", "read"],
    },
    ToolManifestEntry {
        name: "list-sessions",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "find-session",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "list-windows",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "list-panes",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "list-clients",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "list-buffers",
        groups: &["list", "buffer-read", "read"],
    },
    ToolManifestEntry {
        name: "capture-pane",
        groups: &["capture", "read"],
    },
    ToolManifestEntry {
        name: "inspect-pane",
        groups: &["capture", "read"],
    },
    ToolManifestEntry {
        name: "show-buffer",
        groups: &["buffer-read", "read"],
    },
    ToolManifestEntry {
        name: "search-buffer",
        groups: &["buffer-read", "read"],
    },
    ToolManifestEntry {
        name: "subsearch-buffer",
        groups: &["buffer-read", "read"],
    },
    ToolManifestEntry {
        name: "save-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "load-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "delete-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "set-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "append-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "rename-buffer",
        groups: &["buffer-write"],
    },
    ToolManifestEntry {
        name: "create-session",
        groups: &["create"],
    },
    ToolManifestEntry {
        name: "create-window",
        groups: &["create"],
    },
    ToolManifestEntry {
        name: "split-pane",
        groups: &["split"],
    },
    ToolManifestEntry {
        name: "kill-session",
        groups: &["kill"],
    },
    ToolManifestEntry {
        name: "kill-window",
        groups: &["kill"],
    },
    ToolManifestEntry {
        name: "kill-pane",
        groups: &["kill"],
    },
    ToolManifestEntry {
        name: "detach-client",
        groups: &["kill"],
    },
    ToolManifestEntry {
        name: "execute-command",
        groups: &["execute"],
    },
    ToolManifestEntry {
        name: "get-command-result",
        groups: &["execute", "read"],
    },
    ToolManifestEntry {
        name: "cancel-command",
        groups: &["execute"],
    },
    ToolManifestEntry {
        name: "get-current-session",
        groups: &["list", "read"],
    },
    ToolManifestEntry {
        name: "rename-session",
        groups: &["rename"],
    },
    ToolManifestEntry {
        name: "rename-window",
        groups: &["rename"],
    },
    ToolManifestEntry {
        name: "rename-pane",
        groups: &["rename"],
    },
    ToolManifestEntry {
        name: "move-window",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "select-window",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "select-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "resize-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "zoom-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "select-layout",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "join-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "break-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "swap-pane",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "set-synchronize-panes",
        groups: &["move"],
    },
    ToolManifestEntry {
        name: "send-keys",
        groups: &["interactive", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-hex",
        groups: &["interactive", "raw-input"],
    },
    ToolManifestEntry {
        name: "paste-text",
        groups: &["interactive", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-cancel",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-eof",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-escape",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-enter",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-tab",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-backspace",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-up",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-down",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-left",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-right",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-page-up",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-page-down",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-home",
        groups: &["special-keys", "raw-input"],
    },
    ToolManifestEntry {
        name: "send-end",
        groups: &["special-keys", "raw-input"],
    },
];

fn is_known_tool(name: &str) -> bool {
    TOOL_MANIFEST.iter().any(|tool| tool.name == name)
}

fn is_known_group(name: &str) -> bool {
    name == "all" || TOOL_MANIFEST.iter().any(|tool| tool.groups.contains(&name))
}

fn expand_tool_filter_item(item: &str, tools: &mut BTreeSet<String>) -> Result<()> {
    let normalized = item.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Ok(());
    }

    if let Some(group) = normalized.strip_prefix('@') {
        if !is_known_group(group) {
            return Err(Error::Config {
                message: format!("unknown tool group '@{group}' in tool filter"),
            });
        }
        for tool in TOOL_MANIFEST {
            if group == "all" || tool.groups.contains(&group) {
                tools.insert(tool.name.to_string());
            }
        }
        return Ok(());
    }

    if !is_known_tool(&normalized) {
        return Err(Error::Config {
            message: format!("unknown tool '{normalized}' in tool filter"),
        });
    }
    tools.insert(normalized);
    Ok(())
}

fn compile_tool_filter(filter: &ToolFilter) -> Result<CompiledToolFilter> {
    let mut tools = BTreeSet::new();
    for item in &filter.items {
        expand_tool_filter_item(item, &mut tools)?;
    }
    Ok(CompiledToolFilter {
        mode: filter.mode,
        tools,
    })
}

fn parse_tool_filter_items(items: &str) -> Vec<String> {
    items
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn tool_filter_from_env() -> Result<Option<ToolFilter>> {
    let value = match std::env::var(TOOLS_ENV_VAR) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(Error::Config {
                message: format!("{TOOLS_ENV_VAR} must be valid UTF-8"),
            });
        }
    };

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let (mode, items) = match trimmed.split_once(':') {
        Some((mode, items)) if mode.eq_ignore_ascii_case("allow") => (ToolFilterMode::Allow, items),
        Some((mode, items)) if mode.eq_ignore_ascii_case("deny") => (ToolFilterMode::Deny, items),
        Some((mode, _)) => {
            return Err(Error::Config {
                message: format!(
                    "invalid {TOOLS_ENV_VAR} mode '{mode}', expected 'allow:' or 'deny:'"
                ),
            });
        }
        None => (ToolFilterMode::Deny, trimmed),
    };

    Ok(Some(ToolFilter {
        mode,
        items: parse_tool_filter_items(items),
    }))
}

/// Mode for applying regex-based command filters.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CommandFilterMode {
    /// Do not apply any command filtering.
    #[default]
    Off,
    /// Require a match for every statement. No patterns means nothing passes.
    Allowlist,
    /// Reject the whole input if any statement matches any pattern.
    Denylist,
}

/// `[shell]` section: live dialect selection for tracked commands.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ShellConfig {
    /// TOML `type` takes precedence over `--shell-type` (default `auto`).
    /// The CLI validates `auto`, `bash`, `zsh` or `fish` after TOML parsing.
    #[serde(rename = "type")]
    pub shell_type: Option<String>,
}

/// `[ssh]` section: optional remote tmux control via OpenSSH.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// Trusted SSH options followed by the destination, parsed by
    /// [`crate::tmux::parse_ssh_args`]. The CLI prefers `--ssh` over this
    /// setting, then falls back to `TMUX_MCP_SSH` and finally local tmux.
    #[serde(default)]
    pub remote: Option<String>,
}

/// `[search]` section: when paste-buffer scans spill from memory to temp files.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchConfig {
    /// Stream `show-buffer` through a local temp file when the size hint
    /// exceeds this many bytes (default 262,144). An absent hint counts as zero.
    #[serde(default = "default_streaming_threshold_bytes")]
    pub streaming_threshold_bytes: u64,
}

fn default_streaming_threshold_bytes() -> u64 {
    262_144
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            streaming_threshold_bytes: default_streaming_threshold_bytes(),
        }
    }
}

/// `[security.command_filter]` checks tracked commands, interactive text and
/// buffer set/append content. It does not track the pane's current input line.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CommandFilter {
    /// With filtering off (the default), no pattern restricts execution.
    #[serde(default)]
    pub mode: CommandFilterMode,
    /// Rust regexes, empty by default. Even `off` requires valid patterns.
    #[serde(default)]
    pub patterns: Vec<String>,
}

/// `[security]` section of config.toml: capability flags, target allowlists, filters.
///
/// `enabled` and every `allow_*` switch default to true. With enforcement
/// enabled, omitted socket, session and pane lists impose no
/// restriction. An omitted buffer path list instead selects a temporary directory.
/// An explicit empty list denies every target of that kind. A tool must pass
/// both its capability flag and the tool filter.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// False bypasses `check_*` decisions and path containment checks, not
    /// policy compilation, target lookup or filesystem operations by callers.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Gates `execute-command`, `get-command-result`, and `cancel-command`.
    #[serde(default = "default_true")]
    pub allow_execute_command: bool,
    /// Gates interactive and special-key injection tools (`send-keys`, `paste-text`, …).
    #[serde(default = "default_true")]
    pub allow_send_keys: bool,
    /// Gates `kill-session` / `kill-window` / `kill-pane` / `detach-client`.
    #[serde(default = "default_true")]
    pub allow_kill: bool,
    /// Gates `create-session` and `create-window`.
    #[serde(default = "default_true")]
    pub allow_create: bool,
    /// Gates `split-pane`.
    #[serde(default = "default_true")]
    pub allow_split: bool,
    /// Gates `rename-session` / `rename-window` / `rename-pane`.
    #[serde(default = "default_true")]
    pub allow_rename: bool,
    /// Gates focus/layout tools (`select-*`, `resize-pane`, `join-pane`, …).
    #[serde(default = "default_true")]
    pub allow_move: bool,
    /// Gates pane capture, inspection and buffer operations except `list-buffers`.
    #[serde(default = "default_true")]
    pub allow_capture: bool,
    /// Gates inventory tools (`list-*`, `find-session`, `socket-for-path`, …).
    #[serde(default = "default_true")]
    pub allow_list: bool,
    /// Exact effective socket paths, including any resolved process default.
    #[serde(default)]
    pub allowed_sockets: Option<Vec<String>>,
    /// Match by session id or session name when present.
    #[serde(default)]
    pub allowed_sessions: Option<Vec<String>>,
    /// Exact pane id allowlist (`%N`); `None` unrestricted, `Some([])` denies all.
    #[serde(default)]
    pub allowed_panes: Option<Vec<String>>,
    /// Buffer file roots on the tmux host. Defaults to a subdirectory of the
    /// local temporary directory or of `/tmp` for SSH.
    #[serde(default)]
    pub allowed_buffer_paths: Option<Vec<String>>,
    /// Per-statement text policy, off by default.
    #[serde(default)]
    pub command_filter: CommandFilter,
    /// Additional name/group restrictions. Defaults to denying nothing.
    #[serde(default)]
    pub tools: ToolFilter,
}

fn default_true() -> bool {
    true
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_execute_command: true,
            allow_send_keys: true,
            allow_kill: true,
            allow_create: true,
            allow_split: true,
            allow_rename: true,
            allow_move: true,
            allow_capture: true,
            allow_list: true,
            allowed_sockets: None,
            allowed_sessions: None,
            allowed_panes: None,
            allowed_buffer_paths: None,
            command_filter: CommandFilter::default(),
            tools: ToolFilter::default(),
        }
    }
}

/// Full config.toml schema (shell, ssh, security, tracking, search sections).
///
/// Unknown keys are rejected so typos fail closed at load time rather than
/// silently disabling policy or tracking budgets.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Default shell dialect for tracked-command wrappers.
    #[serde(default)]
    pub shell: ShellConfig,
    /// Remote tmux connection settings, unset by default.
    #[serde(default)]
    pub ssh: SshConfig,
    /// Capability flags, allowlists, and command/tool filters.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Capture, retention, and side-channel deadline budgets.
    #[serde(default)]
    pub tracking: TrackingConfig,
    /// When paste-buffer search spills large buffers to temp files.
    #[serde(default)]
    pub search: SearchConfig,
}

impl ConfigFile {
    /// Parse TOML and validate tracking limits, reporting retired settings together.
    ///
    /// This does not load environment overrides or compile the policy. Use
    /// [`SecurityPolicy::from_config_with_env`] for the CLI's tool selection.
    ///
    /// # Errors
    /// Returns [`Error::Config`] for malformed TOML, unknown or retired keys,
    /// invalid field types, retention below five minutes or `max_entries`
    /// outside `1..=1000`.
    pub fn parse(contents: &str) -> Result<Self> {
        let table: toml::Table = toml::from_str(contents).map_err(|e| Error::Config {
            message: e.to_string(),
        })?;
        let retired = [
            (
                "security",
                "allow_raw_mode",
                "use allow_send_keys for interactive input",
            ),
            (
                "tracking",
                "capture_backoff_factor",
                "remove this unused setting",
            ),
            (
                "tracking",
                "completed_max_entries",
                "use max_entries for all records",
            ),
        ]
        .into_iter()
        .filter(|(section, key, _)| table.get(*section).and_then(|v| v.get(*key)).is_some())
        .map(|(section, key, help)| format!("{section}.{key}: {help}"))
        .collect::<Vec<_>>();
        if !retired.is_empty() {
            return Err(Error::Config {
                message: retired.join("; "),
            });
        }
        let config: Self = table
            .try_into()
            .map_err(|e: toml::de::Error| Error::Config {
                message: e.to_string(),
            })?;
        if config.tracking.completed_retention_minutes < 5
            || !(1..=1000).contains(&config.tracking.max_entries)
        {
            return Err(Error::Config {
                message:
                    "tracking requires completed_retention_minutes >= 5 and max_entries in 1..=1000"
                        .into(),
            });
        }
        Ok(config)
    }
}

/// Compiled runtime enforcer for tool, target, path, and command policy checks.
///
/// The default uses [`SecurityConfig`] defaults without environment overrides.
/// All `check_*` methods return [`Error::PolicyDenied`] on rejection and
/// succeed unconditionally when enforcement is disabled. The `resolve_*`
/// methods return the original path unchanged when enforcement is disabled.
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    config: SecurityConfig,
    compiled_patterns: Vec<Regex>,
    tool_filter: CompiledToolFilter,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::from_config(SecurityConfig::default()).expect("default security policy")
    }
}

impl SecurityPolicy {
    /// Compile tool groups and command patterns without consulting the environment.
    ///
    /// # Errors
    /// Returns [`Error::Config`] for invalid regexes or unknown tools or
    /// groups, even when enforcement is disabled.
    ///
    /// # Examples
    ///
    /// ```
    /// use tmux_mcp_rs::security::{ConfigFile, SecurityPolicy};
    /// let config = ConfigFile::parse("[security.tools]\nmode = 'allow'\nitems = ['@read']")?;
    /// let policy = SecurityPolicy::from_config(config.security)?;
    /// assert!(policy.check_tool("list-panes").is_ok());
    /// assert!(policy.check_tool("execute-command").is_err());
    /// # Ok::<(), tmux_mcp_rs::errors::Error>(())
    /// ```
    pub fn from_config(config: SecurityConfig) -> Result<Self> {
        Self::compile(config)
    }

    /// Compile a policy, replacing only the tool filter when `TMUX_MCP_TOOLS`
    /// is nonblank. A comma-separated list without a mode defaults to `deny:`.
    ///
    /// # Errors
    /// Returns [`Error::Config`] for non-UTF-8 values, prefixes other than
    /// `allow:` or `deny:` (ASCII case-insensitive), or failures compiling
    /// the resulting policy as in [`Self::from_config`].
    pub fn from_config_with_env(mut config: SecurityConfig) -> Result<Self> {
        if let Some(filter) = tool_filter_from_env()? {
            config.tools = filter;
        }
        Self::compile(config)
    }

    /// Apply `TMUX_MCP_TOOLS` to the default policy. Invalid overrides return
    /// [`Error::Config`] as in [`Self::from_config_with_env`].
    pub fn default_with_env() -> Result<Self> {
        Self::from_config_with_env(SecurityConfig::default())
    }

    /// Read a TOML file and compile its security section with `TMUX_MCP_TOOLS`.
    /// Use [`ConfigFile::parse`] instead when validating startup tracking limits.
    ///
    /// # Errors
    /// Returns [`Error::Config`] if reading UTF-8, deserializing the full
    /// configuration or compiling the effective policy fails.
    #[allow(dead_code)] // Library API; the binary already parsed the entire config.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::Config {
            message: format!("failed to read config file: {e}"),
        })?;

        let config_file: ConfigFile = toml::from_str(&content).map_err(|e| Error::Config {
            message: format!("failed to parse config file: {e}"),
        })?;

        Self::from_config_with_env(config_file.security)
    }

    fn compile(config: SecurityConfig) -> Result<Self> {
        let compiled_patterns = config
            .command_filter
            .patterns
            .iter()
            .map(|p| Regex::new(p))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Config {
                message: format!("invalid regex pattern: {e}"),
            })?;
        let tool_filter = compile_tool_filter(&config.tools)?;

        Ok(Self {
            config,
            compiled_patterns,
            tool_filter,
        })
    }

    /// Check a canonical tool name against both the capability flag and name
    /// filter. Unknown names are denied under enforcement. This neither checks
    /// build features nor authorizes the tool's arguments or target.
    pub fn check_tool(&self, tool_name: &str) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        let allowed = match tool_name {
            "execute-command" | "get-command-result" | "cancel-command" => {
                self.config.allow_execute_command
            }
            "send-keys" | "send-hex" | "paste-text" | "send-cancel" | "send-eof"
            | "send-escape" | "send-enter" | "send-tab" | "send-backspace" | "send-up"
            | "send-down" | "send-left" | "send-right" | "send-page-up" | "send-page-down"
            | "send-home" | "send-end" => self.config.allow_send_keys,
            "kill-session" | "kill-window" | "kill-pane" | "detach-client" => {
                self.config.allow_kill
            }
            "create-session" | "create-window" => self.config.allow_create,
            "split-pane" => self.config.allow_split,
            "rename-session" | "rename-window" | "rename-pane" => self.config.allow_rename,
            "move-window"
            | "select-window"
            | "select-pane"
            | "resize-pane"
            | "zoom-pane"
            | "select-layout"
            | "join-pane"
            | "break-pane"
            | "swap-pane"
            | "set-synchronize-panes" => self.config.allow_move,
            "inspect-pane" | "capture-pane" | "show-buffer" | "save-buffer" | "load-buffer"
            | "delete-buffer" | "set-buffer" | "append-buffer" | "rename-buffer"
            | "search-buffer" | "subsearch-buffer" => self.config.allow_capture,
            "socket-for-path"
            | "list-sessions"
            | "list-windows"
            | "list-panes"
            | "find-session"
            | "get-current-session"
            | "list-clients"
            | "list-buffers" => self.config.allow_list,
            _ => false,
        };

        if !allowed {
            return Err(Error::PolicyDenied {
                message: format!("tool '{tool_name}' is not allowed by security policy"),
            });
        }

        if !self.check_tool_filter(tool_name) {
            return Err(Error::PolicyDenied {
                message: format!("tool '{tool_name}' is not allowed by configured tool filter"),
            });
        }

        Ok(())
    }

    fn check_tool_filter(&self, tool_name: &str) -> bool {
        match self.tool_filter.mode {
            ToolFilterMode::Deny => !self.tool_filter.tools.contains(tool_name),
            ToolFilterMode::Allow => self.tool_filter.tools.contains(tool_name),
        }
    }

    fn check_command_line(&self, command: &str) -> Result<()> {
        match self.config.command_filter.mode {
            CommandFilterMode::Off => Ok(()),
            CommandFilterMode::Allowlist => {
                let matches = self.compiled_patterns.iter().any(|re| re.is_match(command));
                if matches {
                    Ok(())
                } else {
                    Err(Error::PolicyDenied {
                        message: format!("command '{command}' is not in the allowlist"),
                    })
                }
            }
            CommandFilterMode::Denylist => {
                let matches = self.compiled_patterns.iter().any(|re| re.is_match(command));
                if matches {
                    Err(Error::PolicyDenied {
                        message: format!("command '{command}' is in the denylist"),
                    })
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Apply the configured regex policy to each recognized shell statement.
    ///
    /// With filtering enabled, a pipeline or substitution must pass for every
    /// component. Patterns match substrings unless anchored. This is a text
    /// filter, not a shell interpreter or an execution sandbox.
    ///
    /// # Errors
    /// Active filters return [`Error::PolicyDenied`] for recognized ANSI-C
    /// quoting, shell `-c` wrappers or rejected statements. A regex denial
    /// includes the statement text; treat the error as sensitive.
    pub fn check_command(&self, command: &str) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        if matches!(self.config.command_filter.mode, CommandFilterMode::Off) {
            return Ok(());
        }

        reject_unsupported_shell_filter_syntax(command)?;

        let mut statements = Vec::new();
        collect_shell_statements(command, &mut statements);

        if statements.is_empty() {
            // Even blank or separator-only input must satisfy an active allowlist.
            return self.check_command_line(command.trim());
        }

        for statement in &statements {
            self.check_command_line(statement)?;
        }
        Ok(())
    }

    /// Check the effective socket path by exact spelling. Resolve defaults first:
    /// `None` cannot satisfy an enabled socket allowlist.
    pub fn check_socket(&self, socket: Option<&str>) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        match &self.config.allowed_sockets {
            None => Ok(()),
            Some(allowed) => match socket {
                None => Err(Error::PolicyDenied {
                    message: "effective socket is not in allowed sockets list".to_string(),
                }),
                Some(socket) => {
                    if allowed.iter().any(|s| s == socket) {
                        Ok(())
                    } else {
                        Err(Error::PolicyDenied {
                            message: format!("socket '{socket}' is not in allowed sockets list"),
                        })
                    }
                }
            },
        }
    }

    /// Compare one literal session ID or name without resolving aliases.
    /// Use [`Self::check_session_identity`] when both are known.
    pub fn check_session(&self, session: &str) -> Result<()> {
        self.check_session_identity(session, None)
    }

    /// Accept a matching ID or current name. Supply the name from a live lookup
    /// when authorizing by name; this method never resolves or refreshes it.
    pub fn check_session_identity(
        &self,
        session_id: &str,
        session_name: Option<&str>,
    ) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        match &self.config.allowed_sessions {
            None => Ok(()),
            Some(allowed) => {
                if allowed
                    .iter()
                    .any(|s| s == session_id || session_name.is_some_and(|name| s == name))
                {
                    Ok(())
                } else {
                    let target = format!("session '{session_id}'");
                    let detail = session_name
                        .map(|name| format!(" (name '{name}')"))
                        .unwrap_or_default();
                    Err(Error::PolicyDenied {
                        message: format!("{target} is not in allowed sessions list{detail}"),
                    })
                }
            }
        }
    }

    /// Match the exact pane ID. Check the socket and owning session separately;
    /// different tmux servers can assign the same ID.
    pub fn check_pane(&self, pane_id: &str) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        match &self.config.allowed_panes {
            None => Ok(()),
            Some(allowed) => {
                if allowed.iter().any(|p| p == pane_id) {
                    Ok(())
                } else {
                    Err(Error::PolicyDenied {
                        message: format!("pane '{pane_id}' is not in allowed panes list"),
                    })
                }
            }
        }
    }

    /// Whether a session list was supplied, even if empty or enforcement is off.
    pub fn has_session_allowlist(&self) -> bool {
        self.config.allowed_sessions.is_some()
    }

    /// Whether a pane list was supplied, even if empty or enforcement is off.
    pub fn has_pane_allowlist(&self) -> bool {
        self.config.allowed_panes.is_some()
    }

    /// Validate a local buffer *source* path (must already exist) and return the
    /// canonical path to pass to tmux.
    ///
    /// By default, resolve relative to [`default_buffer_dir`]. Explicit roots
    /// constrain the result without rebasing relative paths onto those roots.
    ///
    /// # Errors
    /// Returns [`Error::PolicyDenied`] for `..`, absolute paths under the
    /// default policy or failure to canonicalize within an allowed root.
    pub fn resolve_local_buffer_path(&self, path: &str) -> Result<String> {
        if !self.config.enabled {
            return Ok(path.to_string());
        }

        let path_obj = Path::new(path);
        if path_has_parent_traversal(path_obj) {
            return Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' contains parent directory traversal ('..')"),
            });
        }

        match &self.config.allowed_buffer_paths {
            None => {
                if path_obj.is_absolute() {
                    return Err(Error::PolicyDenied {
                        message: format!(
                            "buffer path '{path}' must be relative when no allowed_buffer_paths are configured"
                        ),
                    });
                }

                let default_dir = default_buffer_dir();
                let candidate = default_dir.join(path_obj);
                canonical_buffer_path_under_dirs(path, &candidate, &[default_dir])
            }
            Some(allowed_dirs) => {
                let allowed_dirs = allowed_dirs.iter().map(PathBuf::from).collect::<Vec<_>>();
                canonical_buffer_path_under_dirs(path, path_obj, &allowed_dirs)
            }
        }
    }

    /// Validate a local buffer *destination* path (may not exist yet) and return
    /// the path to pass to tmux, creating the default sandbox dir when needed.
    /// This does not create the file or reserve the path against later changes.
    ///
    /// # Errors
    /// Returns [`Error::PolicyDenied`] for invalid paths as in
    /// [`Self::resolve_local_buffer_path`], missing filenames or failure to
    /// create the default root. A new file needs an existing, allowed parent.
    pub fn resolve_local_buffer_destination_path(&self, path: &str) -> Result<String> {
        if !self.config.enabled {
            return Ok(path.to_string());
        }

        let path_obj = Path::new(path);
        if path_has_parent_traversal(path_obj) {
            return Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' contains parent directory traversal ('..')"),
            });
        }

        match &self.config.allowed_buffer_paths {
            None => {
                if path_obj.is_absolute() {
                    return Err(Error::PolicyDenied {
                        message: format!(
                            "buffer path '{path}' must be relative when no allowed_buffer_paths are configured"
                        ),
                    });
                }

                let default_dir = default_buffer_dir();
                std::fs::create_dir_all(&default_dir).map_err(|e| Error::PolicyDenied {
                    message: format!("default buffer path is not accessible: {e}"),
                })?;
                let candidate = default_dir.join(path_obj);
                writable_buffer_path_under_dirs(path, &candidate, &[default_dir])
            }
            Some(allowed_dirs) => {
                let allowed_dirs = allowed_dirs.iter().map(PathBuf::from).collect::<Vec<_>>();
                writable_buffer_path_under_dirs(path, path_obj, &allowed_dirs)
            }
        }
    }

    /// Check an existing remote file against canonical roots on the same host.
    /// The caller must resolve both the candidate and the roots over SSH;
    /// this method only compares the supplied paths.
    ///
    /// # Errors
    /// Returns [`Error::PolicyDenied`] for `..` in the original path, an
    /// absolute path under the default policy or no matching canonical root.
    pub fn resolve_remote_buffer_path(
        &self,
        path: &str,
        canonical_path: &str,
        canonical_allowed_dirs: &[String],
    ) -> Result<String> {
        if !self.config.enabled {
            return Ok(path.to_string());
        }

        let path_obj = Path::new(path);
        if path_has_parent_traversal(path_obj) {
            return Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' contains parent directory traversal ('..')"),
            });
        }

        if self.config.allowed_buffer_paths.is_none() && path_obj.is_absolute() {
            return Err(Error::PolicyDenied {
                message: format!(
                    "buffer path '{path}' must be relative when no allowed_buffer_paths are configured"
                ),
            });
        }

        let allowed = canonical_allowed_dirs
            .iter()
            .any(|dir| remote_path_is_under_allowed_dir(canonical_path, dir));

        if allowed {
            Ok(canonical_path.to_string())
        } else {
            Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' is not under allowed buffer paths"),
            })
        }
    }

    /// Roots to canonicalize on the remote host, even if enforcement is off.
    /// Only an omitted list selects [`default_remote_buffer_dir`].
    pub fn remote_buffer_allowlist_candidates(&self) -> Vec<String> {
        match &self.config.allowed_buffer_paths {
            Some(paths) => paths.clone(),
            None => vec![default_remote_buffer_dir()],
        }
    }

    /// True when policy is on and buffer IO defaults to the temp sandbox directory.
    pub fn uses_default_buffer_dir(&self) -> bool {
        self.config.enabled && self.config.allowed_buffer_paths.is_none()
    }

    /// Anchor relative paths under the default remote root before SSH realpath.
    /// Explicit roots or disabled enforcement leave the spelling unchanged.
    /// This candidate is not authorization to read or write.
    ///
    /// # Errors
    /// With enforcement on, returns [`Error::PolicyDenied`] for `..` or an
    /// absolute path when using the default root.
    pub fn remote_buffer_path_candidate(&self, path: &str) -> Result<String> {
        if !self.config.enabled {
            return Ok(path.to_string());
        }

        let path_obj = Path::new(path);
        if path_has_parent_traversal(path_obj) {
            return Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' contains parent directory traversal ('..')"),
            });
        }

        if self.config.allowed_buffer_paths.is_some() {
            return Ok(path.to_string());
        }

        if path_obj.is_absolute() {
            return Err(Error::PolicyDenied {
                message: format!(
                    "buffer path '{path}' must be relative when no allowed_buffer_paths are configured"
                ),
            });
        }

        Ok(format!(
            "{}/{}",
            default_remote_buffer_dir().trim_end_matches('/'),
            path
        ))
    }

    /// Split a remote save candidate so its parent can be resolved separately.
    ///
    /// # Errors
    /// Propagates [`Self::remote_buffer_path_candidate`] errors and returns
    /// [`Error::PolicyDenied`] if the candidate lacks a filename or nonempty
    /// parent, even when enforcement is off.
    pub fn remote_buffer_destination_path_candidate(&self, path: &str) -> Result<(String, String)> {
        let candidate = self.remote_buffer_path_candidate(path)?;
        let candidate_path = Path::new(&candidate);
        let filename = candidate_path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| Error::PolicyDenied {
                message: format!("buffer path '{path}' must include a file name"),
            })?
            .to_string();
        let parent = candidate_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| Error::PolicyDenied {
                message: format!("buffer path '{path}' must include a parent directory"),
            })?
            .to_string_lossy()
            .into_owned();

        Ok((parent, filename))
    }

    /// Authorize a new remote file after ruling out a dangling symlink. Check
    /// existing files with [`Self::resolve_remote_buffer_path`]. Use the basename
    /// from [`Self::remote_buffer_destination_path_candidate`] unchanged and
    /// canonicalize its parent and the allowed roots on the remote host.
    ///
    /// # Errors
    /// Returns [`Error::PolicyDenied`] for the same path restrictions as
    /// [`Self::resolve_remote_buffer_path`], testing containment of the parent
    /// only. The supplied filename is trusted, not revalidated here.
    pub fn resolve_remote_buffer_destination_path(
        &self,
        path: &str,
        canonical_parent: &str,
        filename: &str,
        canonical_allowed_dirs: &[String],
    ) -> Result<String> {
        if !self.config.enabled {
            return Ok(path.to_string());
        }

        let path_obj = Path::new(path);
        if path_has_parent_traversal(path_obj) {
            return Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' contains parent directory traversal ('..')"),
            });
        }

        if self.config.allowed_buffer_paths.is_none() && path_obj.is_absolute() {
            return Err(Error::PolicyDenied {
                message: format!(
                    "buffer path '{path}' must be relative when no allowed_buffer_paths are configured"
                ),
            });
        }

        let allowed = canonical_allowed_dirs
            .iter()
            .any(|dir| remote_path_is_under_allowed_dir(canonical_parent, dir));

        if allowed {
            Ok(format!(
                "{}/{}",
                canonical_parent.trim_end_matches('/'),
                filename
            ))
        } else {
            Err(Error::PolicyDenied {
                message: format!("buffer path '{path}' is not under allowed buffer paths"),
            })
        }
    }
}

/// Local default sandbox directory for buffer save/load when no allowlist is set.
pub fn default_buffer_dir() -> PathBuf {
    std::env::temp_dir().join(DEFAULT_BUFFER_DIR_NAME)
}

/// Remote default sandbox directory for buffer paths under SSH (`/tmp/...`).
pub fn default_remote_buffer_dir() -> String {
    format!("/tmp/{DEFAULT_BUFFER_DIR_NAME}")
}

fn path_has_parent_traversal(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
}

fn canonical_buffer_path_under_dirs<P: AsRef<Path>>(
    original_path: &str,
    candidate: P,
    allowed_dirs: &[PathBuf],
) -> Result<String> {
    let canonical_path =
        std::fs::canonicalize(candidate.as_ref()).map_err(|e| Error::PolicyDenied {
            message: format!("buffer path '{original_path}' is not accessible: {e}"),
        })?;

    let allowed = allowed_dirs
        .iter()
        .any(|dir| path_is_under_allowed_dir(dir, &canonical_path));

    if allowed {
        Ok(canonical_path.to_string_lossy().into_owned())
    } else {
        Err(Error::PolicyDenied {
            message: format!("buffer path '{original_path}' is not under allowed buffer paths"),
        })
    }
}

fn writable_buffer_path_under_dirs<P: AsRef<Path>>(
    original_path: &str,
    candidate: P,
    allowed_dirs: &[PathBuf],
) -> Result<String> {
    let candidate = candidate.as_ref();
    if candidate.as_os_str().is_empty() || candidate.file_name().is_none() {
        return Err(Error::PolicyDenied {
            message: format!("buffer path '{original_path}' must include a file name"),
        });
    }

    // Inspect the entry without following links so even a dangling symlink
    // goes through full canonicalization rather than the new-file path.
    if std::fs::symlink_metadata(candidate).is_ok() {
        return canonical_buffer_path_under_dirs(original_path, candidate, allowed_dirs);
    }

    let parent = candidate.parent().unwrap_or_else(|| Path::new("."));
    let canonical_parent = std::fs::canonicalize(parent).map_err(|e| Error::PolicyDenied {
        message: format!("buffer path '{original_path}' parent is not accessible: {e}"),
    })?;

    let allowed = allowed_dirs
        .iter()
        .any(|dir| path_is_under_allowed_dir(dir, &canonical_parent));

    if allowed {
        Ok(canonical_parent
            .join(candidate.file_name().expect("checked file name"))
            .to_string_lossy()
            .into_owned())
    } else {
        Err(Error::PolicyDenied {
            message: format!("buffer path '{original_path}' is not under allowed buffer paths"),
        })
    }
}

fn path_is_under_allowed_dir(dir_path: &Path, canonical_path: &Path) -> bool {
    let canonical_dir = match std::fs::canonicalize(dir_path) {
        Ok(path) => path,
        Err(_) => return false,
    };

    canonical_path.starts_with(&canonical_dir)
}

fn remote_path_is_under_allowed_dir(canonical_path: &str, canonical_dir: &str) -> bool {
    if canonical_path == canonical_dir {
        return true;
    }

    // Require a component boundary: a sibling with the same prefix is outside.
    let dir = canonical_dir.trim_end_matches('/');
    canonical_path
        .strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn reject_unsupported_shell_filter_syntax(command: &str) -> Result<()> {
    if has_ansi_c_quote(command) {
        return Err(Error::PolicyDenied {
            message: "command filter rejects ANSI-C quoted strings ($'...')".to_string(),
        });
    }

    if has_shell_c_wrapper(command) {
        return Err(Error::PolicyDenied {
            message: "command filter rejects shell -c wrappers".to_string(),
        });
    }

    Ok(())
}

fn has_ansi_c_quote(input: &str) -> bool {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        match chars[i] {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '\\' if !in_single => {
                i += 1;
            }
            '$' if !in_single && !in_double && i + 1 < chars.len() && chars[i + 1] == '\'' => {
                return true;
            }
            _ => {}
        }
        i += 1;
    }

    false
}

fn has_shell_c_wrapper(command: &str) -> bool {
    let mut statements = Vec::new();
    collect_shell_statements(command, &mut statements);
    if statements.is_empty() {
        statements.push(command.trim().to_string());
    }

    statements.iter().any(|statement| {
        let Ok(args) = shell_words::split(statement) else {
            return false;
        };
        let Some(shell_idx) = shell_command_index(&args) else {
            return false;
        };
        shell_args_include_c_option(&args[shell_idx + 1..])
    })
}

fn shell_command_index(args: &[String]) -> Option<usize> {
    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        if is_shell_command(arg) {
            return Some(idx);
        }

        match command_basename(arg) {
            "env" => {
                idx += 1;
                while idx < args.len() {
                    let arg = &args[idx];
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if arg.contains('=') {
                        idx += 1;
                        continue;
                    }
                    if !arg.starts_with('-') {
                        break;
                    }
                    idx += env_option_arity(arg) + 1;
                }
            }
            "command" => {
                idx += 1;
                while idx < args.len() {
                    let arg = &args[idx];
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if !arg.starts_with('-') {
                        break;
                    }
                    idx += 1;
                }
            }
            _ => return None,
        }
    }
    None
}

fn env_option_arity(arg: &str) -> usize {
    match arg {
        "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string" => 1,
        _ => 0,
    }
}

fn shell_args_include_c_option(args: &[String]) -> bool {
    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--" {
            return false;
        }
        if !arg.starts_with('-') {
            return false;
        }
        if arg.chars().skip(1).any(|ch| ch == 'c') {
            return true;
        }
        idx += shell_option_arity(arg) + 1;
    }
    false
}

fn shell_option_arity(arg: &str) -> usize {
    match arg {
        "-O" | "+O" | "-o" | "+o" => 1,
        _ => 0,
    }
}

fn is_shell_command(command: &str) -> bool {
    matches!(
        command_basename(command),
        "sh" | "bash" | "zsh" | "fish" | "dash" | "ksh"
    )
}

fn command_basename(command: &str) -> &str {
    command.rsplit('/').next().unwrap_or(command)
}

fn flush_statement(current: &mut String, out: &mut Vec<String>) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_string());
    }
    current.clear();
}

fn find_matching_paren(chars: &[char], start: usize) -> usize {
    let mut depth = 1usize;
    let mut j = start;
    let mut in_single = false;
    let mut in_double = false;

    while j < chars.len() {
        match chars[j] {
            '\'' if !in_double => {
                in_single = !in_single;
            }
            '"' if !in_single => {
                in_double = !in_double;
            }
            '\\' if !in_single => {
                j += 2;
                continue;
            }
            '(' if !in_single && !in_double => {
                depth += 1;
            }
            ')' if !in_single && !in_double => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        j += 1;
    }

    j
}

fn find_matching_brace(chars: &[char], start: usize) -> usize {
    let mut depth = 1usize;
    let mut j = start;
    let mut in_single = false;
    let mut in_double = false;

    while j < chars.len() {
        match chars[j] {
            '\'' if !in_double => {
                in_single = !in_single;
            }
            '"' if !in_single => {
                in_double = !in_double;
            }
            '\\' if !in_single => {
                j += 2;
                continue;
            }
            '{' if !in_single && !in_double => {
                depth += 1;
            }
            '}' if !in_single && !in_double => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        j += 1;
    }

    j
}

fn is_shell_group_open_brace(chars: &[char], index: usize) -> bool {
    if index > 0 && chars[index - 1] == '$' {
        return false;
    }

    let mut j = index;
    while j > 0 {
        j -= 1;
        if chars[j].is_whitespace() {
            continue;
        }
        return matches!(chars[j], ';' | '|' | '&' | '(' | ')');
    }

    true
}

/// Extract candidate statements for text filtering without evaluating shell
/// expansions. Nested commands are checked separately, not interpolated into
/// the enclosing statement.
///
/// Separators are unquoted `;`, `|`, shell-control `&`, and newlines. Escapes
/// (`\;`) keep the next character literal so they are not treated as separators.
/// Single quotes are fully literal (no split/substitution). Inside double quotes,
/// separators do not split but command substitutions still run. Nested `$(...)`,
/// backticks, unquoted `<(...)`/`>(...)`, subshells, and brace groups are
/// extracted recursively; matching uses quote-aware paren/brace walkers so a
/// quoted closer cannot end the group early.
fn collect_shell_statements(input: &str, out: &mut Vec<String>) {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let c = chars[i];

        if in_single {
            if c == '\'' {
                in_single = false;
            }
            current.push(c);
            i += 1;
            continue;
        }

        match c {
            '\'' if !in_double => {
                in_single = true;
                current.push(c);
                i += 1;
            }
            '"' => {
                in_double = !in_double;
                current.push(c);
                i += 1;
            }
            '\\' => {
                current.push(c);
                if i + 1 < chars.len() {
                    current.push(chars[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            '`' => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j] != '`' {
                    if chars[j] == '\\' {
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                let inner: String = chars[start..j.min(chars.len())].iter().collect();
                collect_shell_statements(&inner, out);
                i = j + 1;
            }
            '$' if i + 1 < chars.len() && chars[i + 1] == '(' => {
                let start = i + 2;
                let j = find_matching_paren(&chars, start);
                let inner: String = chars[start..j.min(chars.len())].iter().collect();
                collect_shell_statements(&inner, out);
                i = j + 1;
            }
            '<' | '>' if !in_double && i + 1 < chars.len() && chars[i + 1] == '(' => {
                let start = i + 2;
                let j = find_matching_paren(&chars, start);
                let inner: String = chars[start..j.min(chars.len())].iter().collect();
                collect_shell_statements(&inner, out);
                i = j + 1;
            }
            '(' if !in_double => {
                let start = i + 1;
                let j = find_matching_paren(&chars, start);
                let inner: String = chars[start..j.min(chars.len())].iter().collect();
                collect_shell_statements(&inner, out);
                i = j + 1;
            }
            '{' if !in_double && is_shell_group_open_brace(&chars, i) => {
                let start = i + 1;
                let j = find_matching_brace(&chars, start);
                let inner: String = chars[start..j.min(chars.len())].iter().collect();
                collect_shell_statements(&inner, out);
                i = j + 1;
            }
            ';' | '|' | '\n' | '\r' if !in_double => {
                flush_statement(&mut current, out);
                i += 1;
            }
            '&' if !in_double && is_shell_control_ampersand(&chars, i) => {
                flush_statement(&mut current, out);
                i += 1;
            }
            _ => {
                current.push(c);
                i += 1;
            }
        }
    }

    flush_statement(&mut current, out);
}

fn is_shell_control_ampersand(chars: &[char], index: usize) -> bool {
    let prev = index.checked_sub(1).and_then(|idx| chars.get(idx)).copied();
    let next = chars.get(index + 1).copied();

    !matches!(prev, Some('>')) && !matches!(next, Some('>'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_default_policy_allows_all() {
        let policy = SecurityPolicy::default();
        assert!(policy.check_tool("execute-command").is_ok());
        assert!(policy.check_tool("send-keys").is_ok());
        assert!(policy.check_tool("kill-session").is_ok());
        assert!(policy.check_command("rm -rf /").is_ok());
        assert!(policy.check_session("any-session").is_ok());
        assert!(policy.check_pane("%99").is_ok());
    }

    #[test]
    fn config_rejects_unknown_fields() {
        let cases = [
            (
                "misspelled security allowlist key",
                r#"
                    [security]
                    allowed_session = ["work"]
                "#,
            ),
            (
                "misspelled nested command filter key",
                r#"
                    [security.command_filter]
                    moed = "denylist"
                "#,
            ),
            (
                "misspelled root security table",
                r#"
                    [secrity]
                    allowed_sessions = ["work"]
                "#,
            ),
        ];

        for (name, config) in cases {
            let err = toml::from_str::<ConfigFile>(config)
                .expect_err(&format!("{name} should fail to parse"));
            assert!(
                err.to_string().contains("unknown field"),
                "{name} should reject an unknown field, got: {err}"
            );
        }
    }

    #[test]
    fn test_tool_denial() {
        let config = SecurityConfig {
            enabled: true,
            allow_kill: false,
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("kill-session").is_err());
        assert!(policy.check_tool("kill-window").is_err());
        assert!(policy.check_tool("kill-pane").is_err());
        assert!(policy.check_tool("execute-command").is_ok());
    }

    #[test]
    fn test_command_allowlist() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^git ".to_string(), "^ls".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("git status").is_ok());
        assert!(policy.check_command("ls -la").is_ok());
        assert!(policy.check_command("rm -rf /").is_err());
    }

    #[test]
    fn test_command_denylist() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string(), "^sudo".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("git status").is_ok());
        assert!(policy.check_command("rm -rf /").is_err());
        assert!(policy.check_command("sudo apt install").is_err());
    }

    #[test]
    fn test_command_filter_checks_each_non_empty_line() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("echo ok\nrm -rf /").is_err());
        assert!(policy.check_command("echo ok\r\nrm -rf /").is_err());
        assert!(policy.check_command("echo ok\n\nprintf done").is_ok());
    }

    #[test]
    fn test_command_allowlist_checks_each_non_empty_line() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^echo ".to_string(), "^printf ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("echo ok\nprintf done").is_ok());
        assert!(policy.check_command("echo ok\nrm -rf /").is_err());
    }

    #[test]
    fn test_command_allowlist_preserves_parameter_expansions() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^echo ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("echo ${HOME}").is_ok());
        assert!(policy.check_command("echo ${HOME:-/tmp}").is_ok());
        assert!(policy
            .check_command("echo ${HOME/path/replacement}")
            .is_ok());
    }

    #[test]
    fn test_command_filter_blocks_chained_statements() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("true; rm -rf /").is_err());
        assert!(policy.check_command("true | rm -rf /").is_err());
        assert!(policy.check_command("true && rm -rf /").is_err());
        assert!(policy.check_command("true & rm -rf /").is_err());
        assert!(policy.check_command("echo $(rm -rf /)").is_err());
        assert!(policy.check_command("echo `rm -rf /`").is_err());
        assert!(policy.check_command("true; echo ok").is_ok());
        assert!(policy.check_command("(rm -rf /)").is_err());
        assert!(policy.check_command("{ rm -rf /; }").is_err());
        assert!(policy.check_command("true; (rm -rf /)").is_err());
    }

    #[test]
    fn test_command_filter_rejects_shell_c_wrappers() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("bash -c 'rm -rf /'").is_err());
        assert!(policy
            .check_command("bash -O extglob -c 'rm -rf /'")
            .is_err());
        assert!(policy.check_command("command bash -c 'rm -rf /'").is_err());
        assert!(policy
            .check_command("env FOO=bar command bash -c 'rm -rf /'")
            .is_err());
        assert!(policy.check_command("bash ./script.sh").is_ok());
    }

    #[test]
    fn test_command_filter_blocks_subshell_and_brace_group_statements() {
        let deny_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let deny_policy = SecurityPolicy::from_config(deny_config).expect("compile policy");

        assert!(deny_policy.check_command("(rm -rf /)").is_err());
        assert!(deny_policy.check_command("( rm -rf / )").is_err());
        assert!(deny_policy.check_command("{ rm -rf /; }").is_err());
        assert!(deny_policy.check_command("true; (rm -rf /)").is_err());
        assert!(deny_policy.check_command("echo ok; { rm -rf /; }").is_err());
        assert!(deny_policy.check_command("echo \"(rm -rf /)\"").is_ok());
        assert!(deny_policy.check_command("echo '{ rm -rf /; }'").is_ok());
        assert!(deny_policy.check_command("(echo ok)").is_ok());

        let allow_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^echo ".to_string()],
            },
            ..Default::default()
        };
        let allow_policy = SecurityPolicy::from_config(allow_config).expect("compile policy");

        assert!(allow_policy.check_command("(echo ok)").is_ok());
        assert!(allow_policy.check_command("(rm -rf /)").is_err());
    }

    #[test]
    fn test_command_filter_blocks_process_substitution_statements() {
        let deny_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let deny_policy = SecurityPolicy::from_config(deny_config).expect("compile policy");

        assert!(deny_policy.check_command("cat <(rm -rf /)").is_err());
        assert!(deny_policy.check_command("cat >(rm -rf /)").is_err());
        assert!(deny_policy.check_command("cat <(printf ok)").is_ok());
        assert!(deny_policy.check_command("echo \"<(rm -rf /)\"").is_ok());

        let allow_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^cat".to_string(), "^printf ".to_string()],
            },
            ..Default::default()
        };
        let allow_policy = SecurityPolicy::from_config(allow_config).expect("compile policy");

        assert!(allow_policy.check_command("cat <(printf ok)").is_ok());
        assert!(allow_policy.check_command("cat <(rm -rf /)").is_err());
    }

    #[test]
    fn test_command_allowlist_blocks_chained_statements() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^git ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("git status").is_ok());
        assert!(policy.check_command("git status; git log").is_ok());
        assert!(policy.check_command("git status; rm -rf /").is_err());
        assert!(policy.check_command("git status && curl evil").is_err());
    }

    #[test]
    fn test_command_allowlist_keeps_redirection_ampersands_in_statement() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^git ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("git status 2>&1").is_ok());
        assert!(policy.check_command("git status >& log.txt").is_ok());
        assert!(policy.check_command("git status &> log.txt").is_ok());
        assert!(policy.check_command("git status & curl evil").is_err());
        assert!(policy.check_command("git status && curl evil").is_err());
    }

    #[test]
    fn test_command_allowlist_allows_escaped_spaces_and_separators() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^cd ".to_string(), "^echo ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command(r"cd foo\ bar").is_ok());
        assert!(policy.check_command(r"echo ok\; still echo").is_ok());
        assert!(policy.check_command(r"echo ok; rm -rf /").is_err());
    }

    #[test]
    fn test_command_filter_respects_single_quotes() {
        let config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_command("echo 'true; rm -rf /'").is_ok());
        assert!(policy.check_command("echo '$(rm -rf /)'").is_ok());
    }

    #[test]
    fn test_command_filter_treats_single_quote_inside_double_quotes_as_literal() {
        let deny_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec!["^rm ".to_string()],
            },
            ..Default::default()
        };
        let deny_policy = SecurityPolicy::from_config(deny_config).expect("compile policy");

        assert!(deny_policy.check_command("echo \"'\"; rm -rf /").is_err());
        assert!(deny_policy.check_command("echo \"'\"; printf ok").is_ok());

        let allow_config = SecurityConfig {
            enabled: true,
            command_filter: CommandFilter {
                mode: CommandFilterMode::Allowlist,
                patterns: vec!["^echo ".to_string(), "^printf ".to_string()],
            },
            ..Default::default()
        };
        let allow_policy = SecurityPolicy::from_config(allow_config).expect("compile policy");

        assert!(allow_policy.check_command("echo \"'\"; printf ok").is_ok());
        assert!(allow_policy.check_command("echo \"'\"; rm -rf /").is_err());
    }

    #[test]
    fn test_session_restriction() {
        let config = SecurityConfig {
            enabled: true,
            allowed_sessions: Some(vec!["work".to_string(), "dev".to_string()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_session("work").is_ok());
        assert!(policy.check_session("dev").is_ok());
        assert!(policy.check_session("personal").is_err());
    }

    #[test]
    fn test_pane_restriction() {
        let config = SecurityConfig {
            enabled: true,
            allowed_panes: Some(vec!["%1".to_string(), "%2".to_string()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_pane("%1").is_ok());
        assert!(policy.check_pane("%2").is_ok());
        assert!(policy.check_pane("%99").is_err());
    }

    #[test]
    fn test_socket_restriction() {
        let config = SecurityConfig {
            enabled: true,
            allowed_sockets: Some(vec!["/tmp/allowed.sock".to_string()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_socket(Some("/tmp/allowed.sock")).is_ok());
        assert!(policy.check_socket(Some("/tmp/other.sock")).is_err());
        assert!(policy.check_socket(None).is_err());
    }

    #[test]
    fn test_disabled_security_allows_all() {
        let config = SecurityConfig {
            enabled: false,
            allow_kill: false,
            allowed_sessions: Some(vec!["only-this".to_string()]),
            command_filter: CommandFilter {
                mode: CommandFilterMode::Denylist,
                patterns: vec![".*".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("kill-session").is_ok());
        assert!(policy.check_command("anything").is_ok());
        assert!(policy.check_session("other-session").is_ok());
        assert!(policy.check_pane("%9").is_ok());
        assert!(policy.check_socket(Some("/tmp/ignored.sock")).is_ok());
    }

    #[test]
    fn test_check_tool_denies_unknown() {
        let policy = SecurityPolicy::default();
        assert!(policy.check_tool("unknown-tool").is_err());
    }

    #[test]
    fn test_tool_filter_denies_exact_tools() {
        let config = SecurityConfig {
            tools: ToolFilter {
                mode: ToolFilterMode::Deny,
                items: vec!["kill-session".to_string(), "paste-text".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("kill-session").is_err());
        assert!(policy.check_tool("paste-text").is_err());
        assert!(policy.check_tool("execute-command").is_ok());
    }

    #[test]
    fn test_tool_filter_allows_only_list_group() {
        let config = SecurityConfig {
            tools: ToolFilter {
                mode: ToolFilterMode::Allow,
                items: vec!["@list".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("list-sessions").is_ok());
        assert!(policy.check_tool("find-session").is_ok());
        assert!(policy.check_tool("capture-pane").is_err());
        assert!(policy.check_tool("execute-command").is_err());
    }

    #[test]
    fn test_tool_filter_group_denies_raw_input() {
        let config = SecurityConfig {
            tools: ToolFilter {
                mode: ToolFilterMode::Deny,
                items: vec!["@raw-input".to_string()],
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("send-keys").is_err());
        assert!(policy.check_tool("send-enter").is_err());
        assert!(policy.check_tool("execute-command").is_ok());
    }

    #[test]
    fn test_tool_filter_rejects_unknown_items() {
        let config = SecurityConfig {
            tools: ToolFilter {
                mode: ToolFilterMode::Deny,
                items: vec!["missing-tool".to_string()],
            },
            ..Default::default()
        };

        let err = SecurityPolicy::from_config(config).unwrap_err();
        assert!(matches!(
            err,
            Error::Config { message } if message.contains("unknown tool 'missing-tool'")
        ));
    }

    #[test]
    fn test_tool_filter_rejects_unknown_groups() {
        let config = SecurityConfig {
            tools: ToolFilter {
                mode: ToolFilterMode::Deny,
                items: vec!["@missing".to_string()],
            },
            ..Default::default()
        };

        let err = SecurityPolicy::from_config(config).unwrap_err();
        assert!(matches!(
            err,
            Error::Config { message } if message.contains("unknown tool group '@missing'")
        ));
    }

    #[test]
    fn test_disabled_security_ignores_tool_filter() {
        let config = SecurityConfig {
            enabled: false,
            tools: ToolFilter {
                mode: ToolFilterMode::Allow,
                items: Vec::new(),
            },
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert!(policy.check_tool("execute-command").is_ok());
        assert!(policy.check_tool("send-keys").is_ok());
    }

    #[test]
    fn test_load_missing_file_returns_error() {
        let dir = TempDir::new().expect("temp dir");
        let missing = dir.path().join("missing.toml");

        let err = SecurityPolicy::load(&missing).unwrap_err();
        assert!(matches!(
            err,
            Error::Config { message } if message.contains("failed to read config file")
        ));
    }

    #[test]
    fn test_load_invalid_toml_returns_error() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "not = [valid").expect("write invalid toml");

        let err = SecurityPolicy::load(&path).unwrap_err();
        assert!(matches!(
            err,
            Error::Config { message } if message.contains("failed to parse config file")
        ));
    }

    #[test]
    fn test_check_buffer_path_rejects_absolute_path_by_default() {
        let policy = SecurityPolicy::default();

        let err = policy.resolve_local_buffer_path("/etc/passwd").unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("/etc/passwd")
                && message.contains("must be relative")
        ));
    }

    #[test]
    fn test_check_buffer_path_resolves_default_relative_path_under_safe_dir() {
        let policy = SecurityPolicy::default();
        let default_dir = default_buffer_dir();
        std::fs::create_dir_all(&default_dir).expect("create default buffer dir");
        let fixture = default_dir.join(format!("tmux-mcp-test-{}-fixture.txt", std::process::id()));
        std::fs::write(&fixture, "fixture").expect("write fixture");

        let resolved = policy
            .resolve_local_buffer_path(fixture.file_name().unwrap().to_string_lossy().as_ref())
            .expect("resolve default buffer path");
        assert_eq!(resolved, fixture.canonicalize().unwrap().to_string_lossy());

        std::fs::remove_file(fixture).expect("remove fixture");
    }

    #[test]
    fn test_check_buffer_path_rejects_default_relative_path_outside_safe_dir() {
        let dir = TempDir::new().expect("temp dir");
        let nested = dir.path().join("etc");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        std::fs::write(nested.join("passwd"), "not real passwd").expect("write fixture");

        let policy = SecurityPolicy::default();
        let err = policy.resolve_local_buffer_path("etc/passwd").unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("etc/passwd")
        ));
    }

    #[test]
    fn test_check_buffer_path_rejects_parent_traversal() {
        let policy = SecurityPolicy::default();

        let err = policy
            .resolve_local_buffer_path("tests/fixtures/../old-man-and-the-sea.txt")
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("parent directory traversal")
        ));
    }

    #[test]
    fn test_check_buffer_path_honors_allowed_buffer_paths() {
        let dir = TempDir::new().expect("temp dir");
        let allowed_dir = dir.path().join("allowed");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        let fixture = allowed_dir.join("fixture.txt");
        std::fs::write(&fixture, "fixture").expect("write fixture");

        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec![allowed_dir.to_string_lossy().into_owned()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let resolved = policy
            .resolve_local_buffer_path(fixture.to_string_lossy().as_ref())
            .expect("resolve allowed path");
        assert_eq!(resolved, fixture.canonicalize().unwrap().to_string_lossy());

        let err = policy.resolve_local_buffer_path("/etc/passwd").unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[test]
    fn test_resolve_local_buffer_destination_allows_fresh_default_file() {
        let policy = SecurityPolicy::default();
        let path = format!("tmux-mcp-test-{}-fresh-save.txt", std::process::id());
        let destination = default_buffer_dir().join(&path);
        let _ = std::fs::remove_file(&destination);

        let resolved = policy
            .resolve_local_buffer_destination_path(&path)
            .expect("resolve fresh default destination");

        assert_eq!(
            resolved,
            default_buffer_dir()
                .canonicalize()
                .unwrap()
                .join(&path)
                .to_string_lossy()
        );
        assert!(!destination.exists());
    }

    #[test]
    fn test_resolve_local_buffer_destination_allows_fresh_allowed_file() {
        let dir = TempDir::new().expect("temp dir");
        let allowed_dir = dir.path().join("allowed");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        let destination = allowed_dir.join("fresh.txt");

        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec![allowed_dir.to_string_lossy().into_owned()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let resolved = policy
            .resolve_local_buffer_destination_path(destination.to_string_lossy().as_ref())
            .expect("resolve fresh allowed destination");

        assert_eq!(
            resolved,
            allowed_dir
                .canonicalize()
                .unwrap()
                .join("fresh.txt")
                .to_string_lossy()
        );
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_check_buffer_path_rejects_allowed_symlink_escape() {
        let dir = TempDir::new().expect("temp dir");
        let allowed_dir = dir.path().join("allowed");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&outside_file, "secret").expect("write outside file");
        let link = allowed_dir.join("link.txt");
        std::os::unix::fs::symlink(&outside_file, &link).expect("create symlink");

        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec![allowed_dir.to_string_lossy().into_owned()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let err = policy
            .resolve_local_buffer_path(link.to_string_lossy().as_ref())
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_local_buffer_destination_rejects_existing_symlink_escape() {
        let dir = TempDir::new().expect("temp dir");
        let allowed_dir = dir.path().join("allowed");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&outside_file, "secret").expect("write outside file");
        let link = allowed_dir.join("save-link.txt");
        std::os::unix::fs::symlink(&outside_file, &link).expect("create symlink");

        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec![allowed_dir.to_string_lossy().into_owned()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let err = policy
            .resolve_local_buffer_destination_path(link.to_string_lossy().as_ref())
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_local_buffer_destination_rejects_broken_symlink() {
        let dir = TempDir::new().expect("temp dir");
        let allowed_dir = dir.path().join("allowed");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        let missing_outside_file = outside_dir.join("missing.txt");
        let link = allowed_dir.join("broken-link.txt");
        std::os::unix::fs::symlink(&missing_outside_file, &link).expect("create symlink");

        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec![allowed_dir.to_string_lossy().into_owned()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let err = policy
            .resolve_local_buffer_destination_path(link.to_string_lossy().as_ref())
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not accessible")
        ));
    }

    #[test]
    fn test_remote_buffer_path_uses_remote_canonical_allowlist() {
        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec!["/remote/allowed".to_string()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let resolved = policy
            .resolve_remote_buffer_path(
                "/remote/allowed/file.txt",
                "/remote/allowed/file.txt",
                &["/remote/allowed".to_string()],
            )
            .expect("resolve remote path");
        assert_eq!(resolved, "/remote/allowed/file.txt");
    }

    #[test]
    fn test_remote_buffer_path_rejects_remote_symlink_escape() {
        let config = SecurityConfig {
            enabled: true,
            allowed_buffer_paths: Some(vec!["/remote/allowed".to_string()]),
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        let err = policy
            .resolve_remote_buffer_path(
                "/remote/allowed/link.txt",
                "/remote/secret.txt",
                &["/remote/allowed".to_string()],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[test]
    fn test_remote_default_buffer_path_is_anchored_to_safe_dir() {
        let policy = SecurityPolicy::default();
        assert_eq!(
            policy.remote_buffer_path_candidate("fixture.txt").unwrap(),
            "/tmp/tmux-mcp-buffers/fixture.txt"
        );

        let resolved = policy
            .resolve_remote_buffer_path(
                "fixture.txt",
                "/tmp/tmux-mcp-buffers/fixture.txt",
                &["/tmp/tmux-mcp-buffers".to_string()],
            )
            .expect("resolve remote default path");
        assert_eq!(resolved, "/tmp/tmux-mcp-buffers/fixture.txt");

        let err = policy
            .resolve_remote_buffer_path(
                "fixture.txt",
                "/home/user/.ssh/id_rsa",
                &["/tmp/tmux-mcp-buffers".to_string()],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[test]
    fn test_remote_default_buffer_path_rejects_unsafe_input_before_canonicalization() {
        let policy = SecurityPolicy::default();

        let absolute = policy
            .remote_buffer_path_candidate("/etc/passwd")
            .unwrap_err();
        assert!(matches!(
            absolute,
            Error::PolicyDenied { message } if message.contains("must be relative")
        ));

        let traversal = policy
            .remote_buffer_path_candidate("../secret")
            .unwrap_err();
        assert!(matches!(
            traversal,
            Error::PolicyDenied { message } if message.contains("parent directory traversal")
        ));
    }

    #[test]
    fn test_remote_buffer_destination_allows_fresh_default_file() {
        let policy = SecurityPolicy::default();
        let (parent, filename) = policy
            .remote_buffer_destination_path_candidate("fresh.txt")
            .expect("remote destination candidate");
        assert_eq!(parent, "/tmp/tmux-mcp-buffers");
        assert_eq!(filename, "fresh.txt");

        let resolved = policy
            .resolve_remote_buffer_destination_path(
                "fresh.txt",
                "/tmp/tmux-mcp-buffers",
                "fresh.txt",
                &["/tmp/tmux-mcp-buffers".to_string()],
            )
            .expect("resolve remote destination");
        assert_eq!(resolved, "/tmp/tmux-mcp-buffers/fresh.txt");
    }

    #[test]
    fn test_remote_buffer_destination_rejects_parent_outside_allowlist() {
        let policy = SecurityPolicy::default();

        let err = policy
            .resolve_remote_buffer_destination_path(
                "fresh.txt",
                "/home/user",
                "fresh.txt",
                &["/tmp/tmux-mcp-buffers".to_string()],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            Error::PolicyDenied { message } if message.contains("not under allowed buffer paths")
        ));
    }

    #[test]
    fn test_disabled_security_allows_absolute_buffer_path() {
        let config = SecurityConfig {
            enabled: false,
            ..Default::default()
        };
        let policy = SecurityPolicy::from_config(config).expect("compile policy");

        assert_eq!(
            policy.resolve_local_buffer_path("/etc/passwd").unwrap(),
            "/etc/passwd"
        );
    }
}
