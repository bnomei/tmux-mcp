//! Bind tracked commands and input leases to a specific tmux server and pane
//! lifetime. Authorization covers every session linked to the target window.
use super::*;

/// Lane identity follows the server-reported socket and process lifetimes.
/// Session links and foreground programs can change without creating a new lane.
#[derive(Clone, Debug)]
pub(crate) struct PaneKey {
    // Preserve the caller's authorized route, but aliases share the same lane.
    pub(super) socket: Option<String>,
    pub(super) pane: String,
    server_socket: String,
    server_pid: u32,
    server_started_at: u64,
    pane_pid: u32,
}

impl PaneKey {
    /// Display label shared by panes and socket aliases, without exposing the route.
    pub(crate) fn server_id(&self) -> String {
        use std::hash::{BuildHasher, RandomState};
        static HASH: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
        let server = (&self.server_socket, self.server_pid, self.server_started_at);
        format!("{:08x}", HASH.hash_one(server) as u32)
    }

    /// Per-process comparison token, never an authorization credential.
    pub(crate) fn inspection_id(&self) -> String {
        use std::hash::{BuildHasher, RandomState};
        static HASH: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
        format!("{:016x}", HASH.hash_one(self))
    }

    fn identity(&self) -> (&str, u32, u64, &str, u32) {
        (
            &self.server_socket,
            self.server_pid,
            self.server_started_at,
            &self.pane,
            self.pane_pid,
        )
    }
}

impl PartialEq for PaneKey {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for PaneKey {}

impl std::hash::Hash for PaneKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct SessionIdentity {
    id: String,
    name: String,
}

pub(super) struct Target {
    pub key: PaneKey,
    pub sessions: Vec<SessionIdentity>,
    pub foreground: String,
    pub blocked: bool,
}

/// Fold linked-window rows into one target. Only a nonempty inventory that
/// passes the row checks can establish absence (`Ok(None)`).
fn parse_target(rows: &str, pane: &str, socket: Option<&str>) -> Result<Option<Target>> {
    let malformed = || invalid("cannot verify pane identity");
    let mut target: Option<Target> = None;
    if rows.trim().is_empty() {
        return Err(malformed());
    }
    for row in rows.lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [pid, started, shell_pid, id, mode, sync, session, program, name, _window, path] =
            fields.as_slice()
        else {
            return Err(malformed());
        };
        if path.is_empty() || !id.starts_with('%') || id[1..].parse::<u32>().is_err() {
            return Err(malformed());
        }
        if *id != pane {
            continue;
        }
        let key = PaneKey {
            socket: socket.map(str::to_owned),
            server_socket: (*path).into(),
            pane: pane.into(),
            server_pid: pid.parse().map_err(|_| malformed())?,
            server_started_at: started.parse().map_err(|_| malformed())?,
            pane_pid: shell_pid.parse().map_err(|_| malformed())?,
        };
        if key.server_pid == 0
            || key.server_started_at == 0
            || key.pane_pid == 0
            || session.is_empty()
            || name.is_empty()
        {
            return Err(malformed());
        }
        let item = target.get_or_insert_with(|| Target {
            key: key.clone(),
            sessions: vec![],
            foreground: (*program).into(),
            blocked: false,
        });
        if item.key != key || item.foreground != *program {
            return Err(malformed());
        }
        item.blocked |= *mode != "0" || *sync != "0";
        item.sessions.push(SessionIdentity {
            id: (*session).into(),
            name: (*name).into(),
        });
    }
    Ok(target)
}

impl CommandTracker {
    async fn inventory(&self, socket: Option<&str>) -> Result<String> {
        let format = "#{pid}\t#{start_time}\t#{pane_pid}\t#{pane_id}\t#{?pane_in_mode,1,0}\t#{pane_synchronized}\t#{session_id}\t#{pane_current_command}\t#{session_name}\t#{window_id}\t#{socket_path}";
        timeout(
            Duration::from_secs(5),
            tmux::execute_tmux_with_socket(&["list-panes", "-a", "-F", format], socket),
        )
        .await
        .map_err(|_| invalid("pane lookup timed out"))?
    }

    pub(super) async fn lookup(&self, pane: &str, socket: Option<&str>) -> Result<Option<Target>> {
        parse_target(&self.inventory(socket).await?, pane, socket)
    }

    pub(super) fn check_target(&self, tool: &str, pane: &str, socket: Option<&str>) -> Result<()> {
        if let Some(p) = &self.policy {
            p.check_tool(tool)?;
            p.check_socket(socket)?;
            p.check_pane(pane)?;
        }
        Ok(())
    }

    pub(super) fn check_sessions(&self, sessions: &[SessionIdentity]) -> Result<()> {
        if let Some(p) = &self.policy {
            for session in sessions {
                p.check_session_identity(&session.id, Some(&session.name))?;
            }
        }
        Ok(())
    }

    pub(crate) async fn inspection_target(
        &self,
        pane: &str,
        socket: Option<&str>,
    ) -> Result<PaneKey> {
        let resolved = self.socket(socket);
        let socket = resolved.as_deref();
        self.check_target("inspect-pane", pane, socket)?;
        let target = self
            .lookup(pane, socket)
            .await?
            .ok_or_else(|| invalid("pane gone"))?;
        self.check_sessions(&target.sessions)?;
        Ok(target.key)
    }

    /// Read the owner then FIFO waiters for a session-checked inspector target.
    /// The blocked flag can remain true after the owner's record expires.
    pub(crate) fn active_queue(&self, key: &PaneKey) -> Result<(bool, Vec<CommandRecord>)> {
        self.check_target("get-command-result", &key.pane, key.socket.as_deref())?;
        let reg = self.lock();
        let Some(lane) = reg.lanes.get(key) else {
            return Ok((false, Vec::new()));
        };
        let active = match lane.owner {
            Owner::Active(id) | Owner::Unconfirmed(id) => Some(id),
            Owner::Idle => None,
        };
        let records = active
            .into_iter()
            .chain(lane.queue.iter().copied())
            .filter_map(|id| reg.records.get(&id))
            .map(|r| r.view.clone())
            .collect();
        Ok((matches!(lane.owner, Owner::Unconfirmed(_)), records))
    }

    /// Check an MCP follow-up against the recorded route. With a session allowlist,
    /// only verified absence or replacement permits using the last authorized
    /// sessions. A failed lookup must not grant historical access.
    // r[impl tmux.policy.scope]
    pub(crate) async fn authorize_command(&self, id: &str, tool: &str) -> Result<()> {
        let id: CommandId = id.parse()?;
        let (key, sessions, destroyed) = {
            let reg = self.lock();
            let record = reg.records.get(&id).ok_or_else(missing)?;
            (
                record.key.clone(),
                record.sessions.clone(),
                record.pane_destroyed,
            )
        };
        self.check_target(tool, &key.pane, key.socket.as_deref())?;
        if !self
            .policy
            .as_ref()
            .is_some_and(|p| p.has_session_allowlist())
        {
            return Ok(());
        }
        if destroyed {
            return self.check_sessions(&sessions);
        }
        match self.lookup(&key.pane, key.socket.as_deref()).await? {
            Some(t) if t.key == key => {
                self.check_sessions(&t.sessions)?;
                self.lock()
                    .records
                    .get_mut(&id)
                    .ok_or_else(missing)?
                    .sessions = t.sessions;
                Ok(())
            }
            // A successful complete inventory proves absence or replacement.
            _ => self.check_sessions(&sessions),
        }
    }

    /// Check the live target outside the registry lock, then verify the worker
    /// still owns the lane before saving the authorized sessions for follow-ups.
    pub(super) async fn preflight(
        &self,
        id: CommandId,
        key: &PaneKey,
        tool: &str,
    ) -> Result<String> {
        self.check_target(tool, &key.pane, key.socket.as_deref())?;
        let t = self
            .lookup(&key.pane, key.socket.as_deref())
            .await?
            .filter(|t| t.key == *key && !t.blocked)
            .ok_or_else(|| invalid("pane replaced, in copy mode or synchronized"))?;
        self.check_sessions(&t.sessions)?;
        let mut reg = self.lock();
        if !reg
            .lanes
            .get(key)
            .is_some_and(|lane| lane.owner == Owner::Active(id))
        {
            return Err(missing());
        }
        reg.records.get_mut(&id).ok_or_else(missing)?.sessions = t.sessions;
        Ok(t.foreground)
    }

    /// Compare both inventories in one tmux command queue. After the last kill,
    /// list-sessions succeeds with zero rows even on 3.0; a new client cannot
    /// distinguish that case from a connection failure. Linked panes survive.
    // r[impl tmux.command.uncertainty]
    pub(crate) async fn kill_target(
        &self,
        command: &str,
        target: &str,
        socket: Option<&str>,
    ) -> Result<()> {
        let rows = tmux::execute_tmux_with_socket(
            &[
                "list-panes",
                "-a",
                "-F",
                "#{pid}\t#{start_time}\t#{pane_pid}\t#{pane_id}\t#{socket_path}",
                ";",
                command,
                "-t",
                target,
                ";",
                "list-sessions",
                "-F",
                "live #{W:#{P:#{pane_id} }}",
            ],
            socket,
        )
        .await?;
        let mut removed = HashMap::new();
        for row in rows.lines() {
            if let Some(live) = row.strip_prefix("live ") {
                for pane in live.split_whitespace() {
                    removed.remove(pane);
                }
                continue;
            }
            let fields: Vec<_> = row.splitn(5, '\t').collect();
            let &[pid, start, shell, pane, path] = fields.as_slice() else {
                return Ok(());
            };
            let (Ok(server_pid), Ok(server_started_at), Ok(pane_pid)) =
                (pid.parse(), start.parse(), shell.parse())
            else {
                return Ok(());
            };
            removed.insert(
                pane,
                PaneKey {
                    socket: None,
                    pane: pane.into(),
                    server_socket: path.into(),
                    server_pid,
                    server_started_at,
                    pane_pid,
                },
            );
        }
        let mut reg = self.lock();
        for record in reg.records.values_mut() {
            if removed.get(record.key.pane.as_str()) == Some(&record.key) {
                record.pane_destroyed = true;
            }
        }
        for key in removed.into_values() {
            let Some(lane) = reg.lanes.remove(&key) else {
                continue;
            };
            if let Some(recovery) = lane.recovery {
                recovery.abort();
            }
            if let Owner::Active(id) = lane.owner {
                if let Some(r) = reg.records.get_mut(&id) {
                    if let Some(h) = r.worker.take() {
                        h.abort()
                    }
                    if !r.view.execution.status.is_terminal() {
                        r.tracking_error();
                    }
                }
            }
            for id in lane.queue {
                reg.records
                    .get_mut(&id)
                    .unwrap()
                    .finish(CommandStatus::TrackingError, Some("not_sent"));
            }
        }
        Ok(())
    }

    /// One inventory per check, including linked sessions, even over SSH.
    // r[impl tmux.input.recipients]
    #[cfg(any(feature = "interactive", feature = "special-keys"))]
    async fn input_recipients(&self, pane: &str, socket: Option<&str>) -> Result<Recipients> {
        if let Some(p) = &self.policy {
            p.check_socket(socket)?;
            p.check_pane(pane)?;
        }
        let rows = self.inventory(socket).await?;
        let mut panes = std::collections::BTreeMap::new();
        for row in rows.lines() {
            let fields: Vec<_> = row.split('\t').collect();
            let [_, _, _, id, _, sync @ ("0" | "1"), _, _, _, window, _] = fields.as_slice() else {
                return Err(invalid("cannot verify synchronized panes"));
            };
            let scope = (*window, *sync == "1");
            if window
                .strip_prefix('@')
                .and_then(|n| n.parse::<u32>().ok())
                .is_none()
                || panes.insert(*id, scope).is_some_and(|old| old != scope)
            {
                return Err(invalid("inconsistent input window"));
            }
        }
        let &(window, synchronized) = panes.get(pane).ok_or_else(missing)?;
        let mut recipients = Recipients {
            window: window.into(),
            synchronized,
            members: vec![],
        };
        for (id, scope) in panes {
            if id != pane && !(synchronized && scope == (window, true)) {
                continue;
            }
            if let Some(p) = &self.policy {
                p.check_pane(id)?;
            }
            let mut target = parse_target(&rows, id, socket)?
                .ok_or_else(|| invalid("missing input recipient"))?;
            self.check_sessions(&target.sessions)?;
            // Inventory order is not membership. Compare sorted links within
            // each pane and iterate panes in key order for the next recheck.
            target.sessions.sort_unstable();
            recipients.members.push((target.key, target.sessions));
        }
        Ok(recipients)
    }

    #[cfg(any(feature = "interactive", feature = "special-keys"))]
    pub(crate) async fn interactive_input(
        &self,
        pane: &str,
        socket: Option<&str>,
    ) -> Result<InteractiveInput> {
        let socket = self.socket(socket);
        let recipients = self.input_recipients(pane, socket.as_deref()).await?;
        let keys = recipients
            .members
            .iter()
            .map(|(key, _)| key.clone())
            .collect();
        let lease = self.reserve_input(keys, false)?;
        Ok(InteractiveInput {
            pane: pane.into(),
            socket,
            recipients,
            lease,
        })
    }

    #[cfg(test)]
    pub(crate) async fn lease_input(
        &self,
        panes: &[String],
        socket: Option<&str>,
    ) -> Result<InputLease> {
        let socket = self.socket(socket);
        let mut keys = Vec::new();
        for pane in panes {
            keys.push(
                self.lookup(pane, socket.as_deref())
                    .await?
                    .ok_or_else(missing)?
                    .key,
            );
        }
        self.reserve_input(keys, false)
    }

    /// Reserve every recipient or none. A lease blocks new launches, not a
    /// running job that may itself need input. Dropping it resumes dispatch.
    pub(super) fn reserve_input(&self, keys: Vec<PaneKey>, interrupt: bool) -> Result<InputLease> {
        let mut reg = self.lock();
        if reg.stopped {
            return Err(invalid("command tracker shut down"));
        }
        for key in &keys {
            if let Some(lane) = reg.lanes.get(key) {
                if lane.leased
                    || matches!(lane.owner,Owner::Active(id) if matches!(reg.records[&id].state,State::Launching { .. }))
                {
                    return Err(invalid("pane busy launching or receiving input"));
                }
            } else if interrupt {
                return Err(missing());
            }
        }
        for key in &keys {
            reg.lanes.entry(key.clone()).or_default().leased = true;
        }
        Ok(InputLease {
            tracker: self.clone(),
            keys,
        })
    }
}

#[cfg(any(feature = "interactive", feature = "special-keys"))]
#[derive(PartialEq, Eq)]
struct Recipients {
    window: String,
    synchronized: bool,
    members: Vec<(PaneKey, Vec<SessionIdentity>)>,
}

#[cfg(any(feature = "interactive", feature = "special-keys"))]
pub(crate) struct InteractiveInput {
    pane: String,
    socket: Option<String>,
    recipients: Recipients,
    lease: InputLease,
}

#[cfg(any(feature = "interactive", feature = "special-keys"))]
impl InteractiveInput {
    /// Revalidate before each send: a local lease cannot freeze tmux window
    /// membership, synchronization or session links.
    pub(crate) async fn recheck(&self) -> Result<()> {
        let tracker = &self.lease.tracker;
        let live = tracker
            .input_recipients(&self.pane, self.socket.as_deref())
            .await?;
        let reg = tracker.lock();
        if live != self.recipients
            || reg.stopped
            || !self
                .lease
                .keys
                .iter()
                .all(|key| reg.lanes.get(key).is_some_and(|lane| lane.leased))
        {
            return Err(invalid("input recipients changed"));
        }
        Ok(())
    }
}

pub(crate) struct InputLease {
    tracker: CommandTracker,
    keys: Vec<PaneKey>,
}

impl Drop for InputLease {
    fn drop(&mut self) {
        let mut reg = self.tracker.lock();
        for key in &self.keys {
            if let Some(lane) = reg.lanes.get_mut(key) {
                lane.leased = false;
                self.tracker.advance(&mut reg, key);
            }
        }
    }
}
