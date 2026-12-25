use super::*;
use crate::types::{SessionTree, WindowTree};
use rmcp::model::{CacheScope, ListResourcesResult, PaginatedRequestParams};
use std::collections::BTreeMap;

fn page(
    mut resources: Vec<Resource>,
    request: Option<PaginatedRequestParams>,
) -> Result<ListResourcesResult, McpError> {
    resources.sort_by(|a, b| a.uri.cmp(&b.uri));
    // Windows linked into multiple sessions expose the same window and pane URIs.
    resources.dedup_by(|a, b| a.uri == b.uri);
    if let Some(cursor) = request.and_then(|r| r.cursor) {
        let key = cursor
            .strip_prefix("after:")
            .ok_or_else(|| McpError::invalid_params("Invalid resource cursor", None))?;
        resources.retain(|r| r.uri.as_str() > key);
    }
    let next = (resources.len() > 100).then(|| format!("after:{}", resources[99].uri));
    resources.truncate(100);
    let mut result = ListResourcesResult::with_all_items(resources)
        .with_ttl_ms(0)
        .with_cache_scope(CacheScope::Private);
    result.next_cursor = next;
    Ok(result)
}

impl TmuxMcpServer {
    pub(super) async fn resource_page(
        &self,
        request: Option<PaginatedRequestParams>,
    ) -> Result<ListResourcesResult, McpError> {
        page(self.resource_catalog(None).await?, request)
    }

    pub(super) async fn resource_catalog(
        &self,
        mut trees: Option<&mut BTreeMap<String, SessionTree>>,
    ) -> Result<Vec<Resource>, McpError> {
        let mut resources = self.guide_resources();
        resources.extend(self.inspector_resource());

        let socket = tmux::resolve_socket(None);
        if self.policy.check_socket(socket.as_deref()).is_ok() {
            resources.push(Annotated::new(
                RawResource {
                    uri: "tmux://server/info".into(),
                    name: "Tmux Server Info".into(),
                    title: None,
                    description: Some(
                        "Default socket and SSH context for routing tool calls without env vars."
                            .into(),
                    ),
                    mime_type: Some("application/json".into()),
                    size: None,
                    icons: None,
                    meta: None,
                },
                None,
            ));
        }

        if let Err(_e) = self.policy.check_socket(socket.as_deref()) {
            return Ok(resources);
        }

        let can_discover_sessions = self.policy.check_tool("list-sessions").is_ok();
        let can_discover_windows =
            can_discover_sessions && self.policy.check_tool("list-windows").is_ok();
        let can_discover_panes =
            can_discover_windows && self.policy.check_tool("list-panes").is_ok();
        let can_publish_panes = can_discover_panes
            && self
                .check_resource_capability(ResourceCapability::Pane)
                .is_ok();
        let can_publish_windows = can_discover_windows
            && self
                .check_resource_capability(ResourceCapability::Window)
                .is_ok();
        let can_publish_session_trees = can_discover_panes
            && self
                .check_resource_capability(ResourceCapability::SessionTree)
                .is_ok();

        if can_publish_panes || can_publish_windows || can_publish_session_trees {
            // r[impl tmux.resources.changes]
            // Only subscription snapshots need an empty baseline before the first
            // session and after the last. Keep static URIs and fail on other errors.
            let empty_server = |message: &str| {
                message == "no sessions"
                    || socket.as_deref().is_some_and(|path| {
                        message == format!("no server running on {path}")
                            || message
                                == format!("error connecting to {path} (No such file or directory)")
                    })
            };
            let sessions = match tmux::list_sessions(socket.as_deref()).await {
                Ok(sessions) => sessions,
                Err(crate::errors::Error::Tmux { message })
                    if trees.is_some() && empty_server(&message) =>
                {
                    Vec::new()
                }
                Err(e) => {
                    return Err(McpError::internal_error(
                        format!("Error listing tmux sessions: {e}"),
                        None,
                    ));
                }
            };
            for session in sessions {
                if self
                    .policy
                    .check_session_identity(&session.id, Some(&session.name))
                    .is_err()
                {
                    continue;
                }
                let mut session_has_visible_window = false;
                let mut visible_windows = Vec::new();
                let windows = tmux::list_windows(&session.id, socket.as_deref())
                    .await
                    .map_err(|e| {
                        McpError::internal_error(
                            format!("Error listing tmux windows for session {}: {e}", session.id),
                            None,
                        )
                    })?;
                for window in windows {
                    let inspect_panes = can_discover_panes || self.policy.has_pane_allowlist();
                    let (window_has_allowed_panes, all_window_panes_allowed) = if inspect_panes {
                        let panes = tmux::list_panes(&window.id, socket.as_deref())
                            .await
                            .map_err(|e| {
                                McpError::internal_error(
                                    format!(
                                        "Error listing tmux panes for window {}: {e}",
                                        window.id
                                    ),
                                    None,
                                )
                            })?;
                        let all_allowed = panes
                            .iter()
                            .all(|pane| self.policy.check_pane(&pane.id).is_ok());
                        if trees.is_some() && all_allowed && !panes.is_empty() {
                            visible_windows.push(WindowTree {
                                window: window.clone(),
                                panes: panes.clone(),
                            });
                        }
                        let mut any_allowed = false;
                        for pane in panes {
                            if self.policy.check_pane(&pane.id).is_err() {
                                continue;
                            }
                            any_allowed = true;
                            if can_publish_panes {
                                resources.push(Annotated::new(
                                    RawResource {
                                        uri: format!("tmux://pane/{}", pane.id),
                                        name: format!(
                                            "Pane: {} - {} - {}",
                                            session.name, pane.id, pane.title
                                        ),
                                        title: None,
                                        description: Some(format!(
                                            "Pane output for state checks or log monitoring in session {} (pane {}).",
                                            session.name, pane.id
                                        )),
                                        mime_type: Some("text/plain".into()),
                                        size: None,
                                        icons: None,
                                        meta: None,
                                    },
                                    None,
                                ));
                                resources.push(Annotated::new(
                                    RawResource {
                                        uri: format!("tmux://pane/{}/info", pane.id),
                                        name: format!(
                                            "Pane Info: {} - {} - {}",
                                            session.name, pane.id, pane.title
                                        ),
                                        title: None,
                                        description: Some(format!(
                                            "Pane metadata (cwd, command, size) to pick execution targets or layout changes in session {} (pane {}).",
                                            session.name, pane.id
                                        )),
                                        mime_type: Some("application/json".into()),
                                        size: None,
                                        icons: None,
                                        meta: None,
                                    },
                                    None,
                                ));
                            }
                        }
                        (any_allowed, all_allowed)
                    } else {
                        // A tmux window always owns at least one pane. Without a pane
                        // allowlist, no pane IDs need to be discovered to publish its
                        // independently authorized window-info resource.
                        (true, true)
                    };

                    if window_has_allowed_panes && all_window_panes_allowed {
                        session_has_visible_window = true;
                    }

                    if can_publish_windows && window_has_allowed_panes && all_window_panes_allowed {
                        resources.push(Annotated::new(
                            RawResource {
                                uri: format!("tmux://window/{}/info", window.id),
                                name: format!("Window Info: {} - {}", session.name, window.name),
                                title: None,
                                description: Some(format!(
                                    "Window metadata (layout, active pane, size) to decide focus or normalize layout in session {} (window {}).",
                                    session.name, window.name
                                )),
                                mime_type: Some("application/json".into()),
                                size: None,
                                icons: None,
                                meta: None,
                            },
                            None,
                        ));
                    }
                }
                if can_publish_session_trees && session_has_visible_window {
                    resources.push(Annotated::new(
                        RawResource {
                            uri: format!("tmux://session/{}/tree", session.id),
                            name: format!("Session Tree: {}", session.name),
                            title: None,
                            description: Some(format!(
                                "Session snapshot to plan multi-pane workflows and choose targets in {}.",
                                session.name
                            )),
                            mime_type: Some("application/json".into()),
                            size: None,
                            icons: None,
                            meta: None,
                        },
                        None,
                    ));
                    if let Some(trees) = trees.as_deref_mut() {
                        trees.insert(
                            session.id.clone(),
                            SessionTree {
                                session,
                                windows: visible_windows,
                            },
                        );
                    }
                }
            }
        }

        if self
            .check_resource_capability(ResourceCapability::Clients)
            .is_ok()
        {
            resources.push(Annotated::new(
                RawResource {
                    uri: "tmux://clients".into(),
                    name: "Tmux Clients".into(),
                    title: None,
                    description: Some(
                        "Clients list to detect observers before detaching or resizing.".into(),
                    ),
                    mime_type: Some("application/json".into()),
                    size: None,
                    icons: None,
                    meta: None,
                },
                None,
            ));
        }

        Ok(resources)
    }

    pub(super) async fn read_live_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
    ) -> Result<rmcp::model::ReadResourceResult, McpError> {
        let uri = request.uri.as_str();

        if uri == "tmux://server/info" {
            let socket = tmux::resolve_socket(None);
            if let Err(e) = self.policy.check_socket(socket.as_deref()) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            let info = serde_json::json!({
                "default_socket": socket,
                "ssh": std::env::var("TMUX_MCP_SSH").ok().filter(|value| !value.is_empty()),
            });
            Ok(read_resource_result! {
                contents: vec![ResourceContents::text(
                    serde_json::to_string_pretty(&info).unwrap_or_default(),
                    uri,
                )],
            })
        } else if let Some(rest) = uri.strip_prefix("tmux://pane/") {
            let socket = tmux::resolve_socket(None);
            if let Err(e) = self.policy.check_socket(socket.as_deref()) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            let parts: Vec<&str> = rest.split('/').collect();
            let pane_id = parts.first().copied().unwrap_or_default();
            if pane_id.is_empty() {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text("Invalid pane resource URI", uri)],
                });
            }
            if let Err(e) = self.check_resource_capability(ResourceCapability::Pane) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            if let Err(e) = self.policy.check_pane(pane_id) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            if let Err(e) = self
                .enforce_session_for_pane(pane_id, socket.as_deref())
                .await
            {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            match parts.as_slice() {
                [pane_id] => match tmux::capture_pane(
                    pane_id,
                    Some(200),
                    false,
                    None,
                    None,
                    false,
                    socket.as_deref(),
                )
                .await
                {
                    Ok(content) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(content, uri)],
                    }),
                    Err(e) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                    }),
                },
                [pane_id, "info"] => match tmux::pane_info(pane_id, socket.as_deref()).await {
                    Ok(info) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(
                            serde_json::to_string_pretty(&info).unwrap_or_default(),
                            uri,
                        )],
                    }),
                    Err(e) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                    }),
                },
                [pane_id, "tail", lines] => {
                    let parsed = lines.parse::<u32>();
                    if let Ok(lines_val) = parsed {
                        match tmux::capture_pane(
                            pane_id,
                            Some(lines_val),
                            false,
                            None,
                            None,
                            false,
                            socket.as_deref(),
                        )
                        .await
                        {
                            Ok(content) => Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(content, uri)],
                            }),
                            Err(e) => Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                            }),
                        }
                    } else {
                        Ok(read_resource_result! {
                            contents: vec![ResourceContents::text(
                                "Invalid pane tail resource URI",
                                uri,
                            )],
                        })
                    }
                }
                [pane_id, "tail", lines, "ansi"] => {
                    let parsed = lines.parse::<u32>();
                    if let Ok(lines_val) = parsed {
                        match tmux::capture_pane(
                            pane_id,
                            Some(lines_val),
                            true,
                            None,
                            None,
                            false,
                            socket.as_deref(),
                        )
                        .await
                        {
                            Ok(content) => Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(content, uri)],
                            }),
                            Err(e) => Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                            }),
                        }
                    } else {
                        Ok(read_resource_result! {
                            contents: vec![ResourceContents::text(
                                "Invalid pane tail resource URI",
                                uri,
                            )],
                        })
                    }
                }
                _ => Ok(read_resource_result! {
                    contents: vec![ResourceContents::text("Invalid pane resource URI", uri)],
                }),
            }
        } else if let Some(rest) = uri.strip_prefix("tmux://window/") {
            if let Some(window_id) = rest.strip_suffix("/info") {
                let socket = tmux::resolve_socket(None);
                if let Err(e) = self.policy.check_socket(socket.as_deref()) {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                if let Err(e) = self.check_resource_capability(ResourceCapability::Window) {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                if let Err(e) = self
                    .enforce_session_for_window(window_id, socket.as_deref())
                    .await
                {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                if let Err(e) = self
                    .enforce_allowed_panes_for_window(window_id, socket.as_deref())
                    .await
                {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                match tmux::window_info(window_id, socket.as_deref()).await {
                    Ok(info) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(
                            serde_json::to_string_pretty(&info).unwrap_or_default(),
                            uri,
                        )],
                    }),
                    Err(e) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                    }),
                }
            } else {
                Ok(read_resource_result! {
                    contents: vec![ResourceContents::text("Invalid window resource URI", uri)],
                })
            }
        } else if let Some(rest) = uri.strip_prefix("tmux://session/") {
            if let Some(session_id) = rest.strip_suffix("/tree") {
                let socket = tmux::resolve_socket(None);
                if let Err(e) = self.policy.check_socket(socket.as_deref()) {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                if let Err(e) = self.check_resource_capability(ResourceCapability::SessionTree) {
                    return Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                    });
                }
                match tmux::list_sessions(socket.as_deref()).await {
                    Ok(sessions) => {
                        let session = sessions
                            .iter()
                            .find(|s| s.id == session_id)
                            .or_else(|| sessions.iter().find(|s| s.name == session_id));
                        let authorized = match session {
                            Some(s) => self.policy.check_session_identity(&s.id, Some(&s.name)),
                            None => self.policy.check_session(session_id),
                        };
                        if let Err(e) = authorized {
                            return Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                            });
                        }
                        if let Some(session) = session {
                            let mut windows_tree = Vec::new();
                            let windows =
                                match tmux::list_windows(&session.id, socket.as_deref()).await {
                                    Ok(windows) => windows,
                                    Err(e) => {
                                        return Ok(read_resource_result! {
                                            contents: vec![ResourceContents::text(
                                                format!("Error: {e}"),
                                                uri,
                                            )],
                                        });
                                    }
                                };
                            for window in windows {
                                let panes =
                                    match tmux::list_panes(&window.id, socket.as_deref()).await {
                                        Ok(panes) => panes,
                                        Err(e) => {
                                            return Ok(read_resource_result! {
                                                contents: vec![ResourceContents::text(
                                                    format!("Error: {e}"),
                                                    uri,
                                                )],
                                            });
                                        }
                                    };
                                if panes.is_empty()
                                    || panes
                                        .iter()
                                        .any(|pane| self.policy.check_pane(&pane.id).is_err())
                                {
                                    continue;
                                }
                                windows_tree.push(crate::types::WindowTree { window, panes });
                            }
                            let tree = crate::types::SessionTree {
                                session: session.clone(),
                                windows: windows_tree,
                            };
                            Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(
                                    serde_json::to_string_pretty(&tree).unwrap_or_default(),
                                    uri,
                                )],
                            })
                        } else {
                            Ok(read_resource_result! {
                                contents: vec![ResourceContents::text(
                                    format!("Session not found: {session_id}"),
                                    uri,
                                )],
                            })
                        }
                    }
                    Err(e) => Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                    }),
                }
            } else {
                Ok(read_resource_result! {
                    contents: vec![ResourceContents::text("Invalid session resource URI", uri)],
                })
            }
        } else if uri == "tmux://clients" {
            let socket = tmux::resolve_socket(None);
            if let Err(e) = self.policy.check_socket(socket.as_deref()) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            if let Err(e) = self.check_resource_capability(ResourceCapability::Clients) {
                return Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Access denied: {e}"), uri)],
                });
            }
            match tmux::list_clients(socket.as_deref()).await {
                Ok(clients) => {
                    let clients = self
                        .filter_allowed_clients(clients, socket.as_deref())
                        .await;
                    Ok(read_resource_result! {
                        contents: vec![ResourceContents::text(
                            serde_json::to_string_pretty(&clients).unwrap_or_default(),
                            uri,
                        )],
                    })
                }
                Err(e) => Ok(read_resource_result! {
                    contents: vec![ResourceContents::text(format!("Error: {e}"), uri)],
                }),
            }
        } else {
            Ok(read_resource_result! {
                contents: vec![ResourceContents::text("Unknown resource", uri)],
            })
        }
    }
}
