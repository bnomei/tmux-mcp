//! The stdio MCP adapter builds one tool router for discovery and dispatch.
//!
//! Feature flags and policy determine which routes exist. Handlers and the
//! command tracker authorize individual targets at call time. Resources,
//! prompts and Native Tasks have separate entry points in `protocol`, so
//! they must check the underlying tool permissions too.

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(feature = "interactive")]
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock as Content, Resource, ResourceContents, ResourceTemplate,
    ServerCapabilities,
};
use rmcp::schemars::JsonSchema;
use rmcp::serde::{Deserialize, Serialize};
use rmcp::serde_json;
use rmcp::service::{RequestContext, RoleServer};
use rmcp::tool;
use rmcp::tool_router;
use rmcp::ErrorData as McpError;
mod buffers;
mod guides;
#[cfg(any(feature = "interactive", feature = "special-keys"))]
mod input;
mod inspector;
mod protocol;
mod results;
mod tasks;
mod topology;

struct Annotated;

struct RawResource {
    uri: String,
    name: String,
    title: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    size: Option<u64>,
    icons: Option<Vec<rmcp::model::Icon>>,
    meta: Option<rmcp::model::MetaObject>,
}

struct RawResourceTemplate {
    uri_template: String,
    name: String,
    title: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    icons: Option<Vec<rmcp::model::Icon>>,
}

trait IntoAnnotated {
    type Output;

    fn into_annotated(self) -> Self::Output;
}

impl IntoAnnotated for RawResource {
    type Output = Resource;

    fn into_annotated(self) -> Self::Output {
        let mut resource = Resource::new(self.uri, self.name);
        if let Some(title) = self.title {
            resource = resource.with_title(title);
        }
        if let Some(description) = self.description {
            resource = resource.with_description(description);
        }
        if let Some(mime_type) = self.mime_type {
            resource = resource.with_mime_type(mime_type);
        }
        if let Some(size) = self.size {
            resource = resource.with_size(size);
        }
        if let Some(icons) = self.icons {
            resource = resource.with_icons(icons);
        }
        if let Some(meta) = self.meta {
            resource = resource.with_meta(meta);
        }
        resource
    }
}

impl IntoAnnotated for RawResourceTemplate {
    type Output = ResourceTemplate;

    fn into_annotated(self) -> Self::Output {
        let mut template = ResourceTemplate::new(self.uri_template, self.name);
        if let Some(title) = self.title {
            template = template.with_title(title);
        }
        if let Some(description) = self.description {
            template = template.with_description(description);
        }
        if let Some(mime_type) = self.mime_type {
            template = template.with_mime_type(mime_type);
        }
        if let Some(icons) = self.icons {
            template = template.with_icons(icons);
        }
        template
    }
}

impl Annotated {
    // This mirrors rmcp's compatibility constructor and intentionally returns
    // the concrete annotated resource/template type instead of `Annotated`.
    #[allow(clippy::new_ret_no_self)]
    fn new<T: IntoAnnotated>(value: T, _annotations: Option<()>) -> T::Output {
        value.into_annotated()
    }
}

use crate::commands::CommandTracker;
use crate::security::{SearchConfig, SecurityPolicy};
use crate::tmux;
use crate::types::{
    BufferInfo, BufferSearchOutput, ClientInfo, CommandStatus, Pane, SearchMode, Session, Window,
};

/// Adapter for one stdio client. Handler clones share the command tracker,
/// security policy and topology notifications with the service owner.
#[derive(Clone)]
pub struct TmuxMcpServer {
    pub(super) tracker: Arc<CommandTracker>,
    policy: Arc<SecurityPolicy>,
    search: SearchConfig,
    router: ToolRouter<Self>,
    topology: Arc<protocol::TopologyEvents>,
}

/// Tool capabilities required to expose each MCP resource family.
///
/// Keep this matrix as the single authorization source for resource templates,
/// concrete resource listings, and direct resource reads. Concrete catalog
/// discovery may require additional list capabilities to enumerate target IDs,
/// but it must never weaken these per-resource requirements.
#[derive(Clone, Copy, Debug)]
enum ResourceCapability {
    Pane,
    Window,
    SessionTree,
    Clients,
}

impl ResourceCapability {
    const fn required_tools(self) -> &'static [&'static str] {
        match self {
            Self::Pane => &["capture-pane"],
            Self::Window => &["list-windows"],
            Self::SessionTree => &["list-sessions", "list-windows", "list-panes"],
            Self::Clients => &["list-clients"],
        }
    }

    fn check(self, policy: &SecurityPolicy) -> Result<(), crate::errors::Error> {
        for tool_name in self.required_tools() {
            policy.check_tool(tool_name)?;
        }
        Ok(())
    }
}

/// Serialize a successful tool payload as MCP structured content.
fn structured_output<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => CallToolResult::structured(json),
        Err(e) => CallToolResult::error(vec![Content::text(format!(
            "Error serializing output: {e}"
        ))]),
    }
}

/// Serialize a structured error payload (for example failed command snapshots).
fn structured_error_output<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => CallToolResult::structured_error(json),
        Err(e) => CallToolResult::error(vec![Content::text(format!(
            "Error serializing output: {e}"
        ))]),
    }
}

macro_rules! read_resource_result {
    (contents: $contents:expr $(,)?) => {
        rmcp::model::ReadResourceResult::new($contents)
    };
}

#[cfg(test)]
macro_rules! read_resource_request {
    (uri: $uri:expr, meta: $meta:expr $(,)?) => {{
        let uri: String = $uri;
        let mut request = ReadResourceRequestParams::new(uri);
        request.meta = $meta;
        request
    }};
}

/// Shared optional socket override for inventory tools that need no other target.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SocketInput {
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

/// Pane-targeted tools (`kill-pane`, `select-pane`, `zoom-pane`, …).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PaneIdInput {
    /// Pane target id (typically `%N`); unique only within one tmux server/socket.
    #[serde(rename = "paneId")]
    pub pane_id: String,
    /// Per-call tmux socket path. Prefer a unique per-agent socket for isolation.
    pub socket: Option<String>,
}

impl TmuxMcpServer {
    /// Build a server with default search streaming thresholds.
    #[allow(dead_code)]
    pub fn new(tracker: CommandTracker, policy: SecurityPolicy) -> Self {
        Self::new_with_search(tracker, policy, SearchConfig::default())
    }

    /// Build a server, merge feature-gated tool routers, and drop routes denied by policy.
    pub fn new_with_search(
        tracker: CommandTracker,
        policy: SecurityPolicy,
        search: SearchConfig,
    ) -> Self {
        let mut router = Self::topology_tool_router();
        router.merge(Self::buffer_tool_router());
        router.merge(Self::command_tool_router());
        if Self::inspector_visible(&policy) {
            router.merge(Self::inspector_tool_router());
        }
        #[cfg(feature = "interactive")]
        router.merge(Self::interactive_tool_router());
        #[cfg(feature = "special-keys")]
        router.merge(Self::special_keys_tool_router());
        Self::apply_tool_policy(&mut router, &policy);
        // Both tools can return a command snapshot. Execution also advertises
        // Native Tasks, whose results must remain retrievable under this policy.
        if !router.has_route("get-command-result") {
            router.remove_route("execute-command");
            router.remove_route("cancel-command");
        }
        results::decorate(&mut router);
        Self {
            tracker: Arc::new(tracker.with_policy(policy.clone())),
            policy: Arc::new(policy),
            search,
            router,
            topology: Arc::new(protocol::TopologyEvents::new()),
        }
    }

    /// Drop routes that fail capability flags or the tool filter so clients never
    /// discover denied tools in `tools/list`.
    fn apply_tool_policy(router: &mut ToolRouter<Self>, policy: &SecurityPolicy) {
        for tool_name in router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.into_owned())
            .collect::<Vec<_>>()
        {
            if policy.check_tool(&tool_name).is_err() {
                router.remove_route(&tool_name);
            }
        }
    }

    fn resource_template(
        uri_template: &str,
        name: &str,
        description: &str,
        mime_type: &str,
    ) -> ResourceTemplate {
        Annotated::new(
            RawResourceTemplate {
                uri_template: uri_template.into(),
                name: name.into(),
                title: None,
                description: Some(description.into()),
                mime_type: Some(mime_type.into()),
                icons: None,
            },
            None,
        )
    }

    fn check_resource_capability(
        &self,
        capability: ResourceCapability,
    ) -> Result<(), crate::errors::Error> {
        capability.check(&self.policy)
    }

    fn policy_filtered_resource_templates(&self) -> Vec<ResourceTemplate> {
        let socket = tmux::resolve_socket(None);
        if self.policy.check_socket(socket.as_deref()).is_err() {
            return Vec::new();
        }

        let mut templates = Vec::new();
        templates.push(Self::resource_template(
            "tmux://server/info",
            "Tmux Server Info",
            "Default socket and SSH context for selecting the right tmux target.",
            "application/json",
        ));

        if self
            .check_resource_capability(ResourceCapability::Pane)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}",
                "Tmux Pane Content",
                "Capture pane content for state checks or log monitoring; use when polling output without sending input.",
                "text/plain",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/info",
                "Tmux Pane Info",
                "Detailed metadata for a pane (cwd, command, size). Use to decide where to run commands or how to resize/layout.",
                "application/json",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/tail/{lines}",
                "Tmux Pane Tail",
                "Tail N lines from a pane for lightweight log polling without full scrollback.",
                "text/plain",
            ));
            templates.push(Self::resource_template(
                "tmux://pane/{paneId}/tail/{lines}/ansi",
                "Tmux Pane Tail (ANSI)",
                "Tail N lines with ANSI colors when formatting or highlighting matters.",
                "text/plain",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::Window)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://window/{windowId}/info",
                "Tmux Window Info",
                "Window metadata (layout, active pane, size). Use to normalize layouts or decide where to focus.",
                "application/json",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::SessionTree)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://session/{sessionId}/tree",
                "Tmux Session Tree",
                "Snapshot of session, windows, and panes for planning multi-pane workflows.",
                "application/json",
            ));
        }

        if self
            .check_resource_capability(ResourceCapability::Clients)
            .is_ok()
        {
            templates.push(Self::resource_template(
                "tmux://clients",
                "Tmux Clients",
                "List of tmux clients to detect observers before detaching or resizing.",
                "application/json",
            ));
        }

        templates
    }

    // For both panes and windows, Ok(None) means no session restriction,
    // not a missing target. With an allowlist, metadata reads can reuse the
    // authorized snapshot and lookup failures deny access.
    async fn enforce_session_for_pane(
        &self,
        pane_id: &str,
        socket: Option<&str>,
    ) -> Result<Option<crate::types::PaneInfo>, crate::errors::Error> {
        if !self.policy.has_session_allowlist() {
            return Ok(None);
        }
        let info = tmux::pane_info(pane_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve session for pane '{pane_id}'"),
            }
        })?;
        self.enforce_session_target(&info.session_id, socket)
            .await?;
        Ok(Some(info))
    }

    async fn enforce_session_for_window(
        &self,
        window_id: &str,
        socket: Option<&str>,
    ) -> Result<Option<crate::types::WindowInfo>, crate::errors::Error> {
        if !self.policy.has_session_allowlist() {
            return Ok(None);
        }
        let info = tmux::window_info(window_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve session for window '{window_id}'"),
            }
        })?;
        self.enforce_session_target(&info.session_id, socket)
            .await?;
        Ok(Some(info))
    }

    // An allowed name can refer to a session that has yet to be created.
    // Only a nonmatching target needs a live lookup to try its other identity.
    async fn enforce_session_target(
        &self,
        target: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_session_allowlist() || self.policy.check_session(target).is_ok() {
            return Ok(());
        }

        let sessions =
            tmux::list_sessions(socket)
                .await
                .map_err(|_| crate::errors::Error::PolicyDenied {
                    message: format!("unable to resolve session '{target}'"),
                })?;
        if let Some(session) = sessions
            .iter()
            .find(|session| session.id == target || session.name == target)
        {
            return self
                .policy
                .check_session_identity(&session.id, Some(&session.name));
        }

        self.policy.check_session(target)
    }

    async fn enforce_allowed_panes_for_window(
        &self,
        window_id: &str,
        socket: Option<&str>,
    ) -> Result<(), crate::errors::Error> {
        if !self.policy.has_pane_allowlist() {
            return Ok(());
        }

        let panes = tmux::list_panes(window_id, socket).await.map_err(|_| {
            crate::errors::Error::PolicyDenied {
                message: format!("unable to resolve panes for window '{window_id}'"),
            }
        })?;

        for pane in panes {
            if self.policy.check_pane(&pane.id).is_err() {
                return Err(crate::errors::Error::PolicyDenied {
                    message: format!(
                        "window '{window_id}' contains panes outside allowed panes list"
                    ),
                });
            }
        }
        Ok(())
    }

    async fn filter_allowed_clients(
        &self,
        clients: Vec<ClientInfo>,
        socket: Option<&str>,
    ) -> Vec<ClientInfo> {
        if !self.policy.has_session_allowlist() {
            return clients;
        }

        let mut allowed = Vec::new();
        for client in clients {
            if self
                .enforce_session_target(&client.session_name, socket)
                .await
                .is_ok()
            {
                allowed.push(client);
            }
        }
        allowed
    }
}

mod resources;
#[cfg(test)]
mod tests;
