//! One worker owns dispatch, exit proof and interrupt requests for a tracked
//! command. An ambiguous send reserves the pane even after the result expires.
use super::*;
use tokio::time::sleep;

impl CommandTracker {
    // Claim and spawn under the same lock as admission and queued cancellation.
    // r[impl tmux.command.admission]
    pub(super) fn advance(&self, reg: &mut Registry, key: &PaneKey) {
        if reg.stopped {
            return;
        }
        let Some(lane) = reg.lanes.get_mut(key) else {
            return;
        };
        if lane.owner != Owner::Idle || lane.leased {
            return;
        }
        let Some(id) = lane.queue.pop_front() else {
            reg.lanes.remove(key);
            return;
        };
        lane.owner = Owner::Active(id);
        let r = reg.records.get_mut(&id).unwrap();
        let State::Queued(delay) = r.state else {
            unreachable!()
        };
        r.running(State::Launching { attempted: false });
        let tracker = self.clone();
        // The preceding owner may have reached this lane through a socket alias.
        let key = r.key.clone();
        let command = std::mem::take(&mut r.view.execution.command);
        let task = tokio::spawn(async move { tracker.run(id, key, command, delay).await });
        r.worker = Some(task.abort_handle());
        let tracker = self.clone();
        tokio::spawn(async move {
            if task.await.is_err() {
                tracker.fail(id);
            }
        });
    }

    /// Return whether this worker must continue looking for late exit proof.
    fn fail(&self, id: CommandId) -> bool {
        let mut reg = self.lock();
        let Some(r) = reg.records.get_mut(&id) else {
            return false;
        };
        match r.state {
            State::Terminal => return false,
            State::Collecting { .. } => {
                r.publish(None);
                return false;
            }
            _ => (),
        }
        let key = r.key.clone();
        let uncertain = r.tracking_error();
        let worker = r.worker.take();
        let Some(lane) = reg.lanes.get_mut(&key) else {
            return false;
        };
        if lane.owner != Owner::Active(id) {
            return false;
        }
        if uncertain {
            lane.owner = Owner::Unconfirmed(id);
            lane.recovery = worker;
            // Partial input may still be sitting at the prompt. Fail the
            // backlog now; late proof permits new work, not a delayed replay.
            for waiting in std::mem::take(&mut lane.queue) {
                reg.records
                    .get_mut(&waiting)
                    .unwrap()
                    .finish(CommandStatus::TrackingError, Some("not_sent"));
            }
        } else {
            lane.owner = Owner::Idle;
            self.advance(&mut reg, &key);
        }
        uncertain
    }

    async fn run(&self, id: CommandId, key: PaneKey, command: String, delay: Option<u64>) {
        let Ok(initial) = self.preflight(id, &key, "execute-command").await else {
            self.fail(id);
            return;
        };
        // r[impl tmux.shell.selection]
        let Some(shell) = shell::dialect(&initial)
            .filter(|shell| self.shell == ShellType::Unknown || self.shell == *shell)
        else {
            self.fail(id);
            return;
        };
        let secret = Uuid::new_v4().simple().to_string();
        let socket = key.socket.as_deref();
        let wrapped = shell::wrap(&command, id, &secret, shell, socket);
        drop(command);
        let dispatch = self.dispatch(id, &key, &wrapped, delay, &initial).await;
        drop(wrapped);
        if dispatch.is_err() {
            if self.fail(id) {
                self.recover(id, &key, &secret).await;
            }
            return;
        }
        let (tx, mut requests) = mpsc::channel(1);
        {
            let mut reg = self.lock();
            let Some(r) = reg.records.get_mut(&id) else {
                return;
            };
            if !matches!(r.state, State::Launching { attempted: true }) {
                return;
            }
            r.running(State::Executing(tx));
        }
        let proof = self.proof(&key, &secret);
        tokio::pin!(proof);
        let overdue = sleep(Duration::from_secs(self.tracking.tracking_deadline_seconds));
        tokio::pin!(overdue);
        let mut marked = false;
        let mut interrupted = false;
        let code = loop {
            // Prefer a ready exit both here and during the foreground check:
            // the pane may already be accepting input for a different job.
            tokio::select! {
                biased;
                result = &mut proof => break result,
                _ = &mut overdue, if !marked => {
                    marked = true;
                    let mut reg = self.lock();
                    if let Some(r) = reg.records.get_mut(&id).filter(|r|!r.view.execution.status.is_terminal()) {
                        r.view.overdue = true;
                        r.changed();
                    }
                }
                Some(reply) = requests.recv(), if !requests.is_closed() => {
                    let check = tokio::select! {
                        biased;
                        result = &mut proof => {drop(reply);break result},
                        result = self.interrupt_guard(id,&key,&initial) => result,
                    };
                    let lease = match check {
                        Ok(lease) => lease,
                        Err(e) => {let _ = reply.send(Err(e)); continue;}
                    };
                    let sent = tmux::send_keys(&key.pane,"C-c",false,socket).await;
                    drop(lease);
                    // A lost SSH acknowledgement is not permission to retry,
                    // nor proof that a later exit 130 was caused by us.
                    interrupted = sent.is_ok();
                    requests.close();
                    let mut reg = self.lock();
                    let Some(r) = reg.records.get_mut(&id).filter(|r|matches!(r.state,State::Executing(_))) else {return};
                    r.view.execution.reason = Some(if interrupted {
                        "interrupt requested; waiting for foreground job to finish"
                    } else {
                        "interrupt delivery unknown; waiting for foreground job to finish"
                    }.into());
                    r.running(State::InterruptPending);
                    let _ = reply.send(Ok(r.view.execution.clone()));
                    while let Ok(other) = requests.try_recv() {let _ = other.send(Ok(r.view.execution.clone()));}
                }
            }
        };
        let Some(code) = code else {
            self.fail(id);
            self.release_uncertain(id, &key);
            return;
        };
        {
            let mut reg = self.lock();
            let Some(lane) = reg
                .lanes
                .get_mut(&key)
                .filter(|lane| lane.owner == Owner::Active(id))
            else {
                return;
            };
            // Exit proof frees the pane before capture. A slow or failed read
            // can cost us output, but cannot delay the next command.
            lane.owner = Owner::Idle;
            let r = reg.records.get_mut(&id).unwrap();
            r.view.execution.reason = None;
            r.running(State::Collecting { code, interrupted });
            self.advance(&mut reg, &key);
        }
        drop(requests);
        let collect = async {
            self.check_target("capture-pane", &key.pane, socket).ok()?;
            let live = self.lookup(&key.pane, socket).await.ok()??;
            if live.key != key || self.check_sessions(&live.sessions).is_err() {
                return None;
            }
            shell::capture(&key, id, code, &self.tracking).await
        };
        let capture = timeout(Duration::from_millis(500), collect)
            .await
            .ok()
            .flatten();
        if let Some(r) = self.lock().records.get_mut(&id) {
            r.publish(capture)
        }
        let _ = timeout(
            Duration::from_secs(3),
            tmux::delete_exit_code_buffer(&secret, socket),
        )
        .await;
    }

    // Mark the attempt before each send, including the first literal chunk.
    // A later preflight failure cannot prove that earlier input was not typed.
    // r[impl tmux.command.uncertainty]
    fn begin_send(&self, id: CommandId) -> Result<()> {
        let mut reg = self.lock();
        let r = reg.records.get_mut(&id).ok_or_else(missing)?;
        let State::Launching { attempted } = &mut r.state else {
            return Err(missing());
        };
        *attempted = true;
        Ok(())
    }

    async fn dispatch(
        &self,
        id: CommandId,
        key: &PaneKey,
        wrapped: &str,
        delay: Option<u64>,
        initial: &str,
    ) -> Result<()> {
        let socket = key.socket.as_deref();
        let check = || async {
            if self.preflight(id, key, "execute-command").await? != initial {
                return Err(invalid("foreground changed"));
            }
            self.begin_send(id)
        };
        if let Some(ms) = delay.filter(|ms| *ms > 0) {
            for ch in wrapped.chars() {
                tmux::send_keys_checked(&key.pane, &ch.to_string(), true, socket, check).await?;
                sleep(Duration::from_millis(ms)).await;
            }
        } else {
            tmux::send_keys_checked(&key.pane, wrapped, true, socket, check).await?;
        }
        tmux::send_keys_checked(&key.pane, "Enter", false, socket, check).await
    }

    // r[impl tmux.command.cancel]
    async fn interrupt_guard(
        &self,
        id: CommandId,
        key: &PaneKey,
        initial: &str,
    ) -> Result<target::InputLease> {
        let lease = self.reserve_input(vec![key.clone()], true)?;
        let foreground = self.preflight(id, key, "cancel-command").await?;
        if foreground.is_empty()
            || foreground == "tmux"
            || foreground == initial
            || shell::dialect(&foreground).is_some()
        {
            return Err(invalid(
                "no distinct foreground job to interrupt; check command status",
            ));
        }
        Ok(lease)
    }

    // One signal waiter, even across the overdue threshold. Losing it changes
    // only the probing cadence. Neither a timeout nor SSH failure proves exit.
    // r[impl tmux.command.uncertainty]
    async fn proof(&self, key: &PaneKey, secret: &str) -> Option<i32> {
        let signal = tmux::wait_for_exit(secret, key.socket.as_deref());
        tokio::pin!(signal);
        let mut waiting = true;
        let mut backoff = Duration::from_millis(100);
        loop {
            if waiting {
                tokio::select! {
                    result = &mut signal => match result {
                        Some(code) => return Some(code),
                        None => waiting = false,
                    },
                    _ = sleep(Duration::from_secs(30)) => (),
                }
            }
            if let Some(code) = read_exit(key, secret).await {
                return Some(code);
            }
            if self.destroyed(key).await {
                return None;
            }
            if !waiting {
                sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }

    async fn destroyed(&self, key: &PaneKey) -> bool {
        self.lookup(&key.pane, key.socket.as_deref())
            .await
            .is_ok_and(|live| !live.is_some_and(|t| t.key == *key))
    }

    /// Late proof releases the lane without revising a published tracking error.
    async fn recover(&self, id: CommandId, key: &PaneKey, secret: &str) {
        loop {
            sleep(Duration::from_secs(5)).await;
            if !self
                .lock()
                .lanes
                .get(key)
                .is_some_and(|lane| lane.owner == Owner::Unconfirmed(id))
            {
                return;
            }
            if read_exit(key, secret).await.is_some() {
                self.release_uncertain(id, key);
                let _ = tmux::delete_exit_code_buffer(secret, key.socket.as_deref()).await;
                return;
            }
            if self.destroyed(key).await {
                self.release_uncertain(id, key);
                return;
            }
        }
    }

    fn release_uncertain(&self, id: CommandId, key: &PaneKey) {
        let mut reg = self.lock();
        if let Some(lane) = reg
            .lanes
            .get_mut(key)
            .filter(|lane| lane.owner == Owner::Unconfirmed(id))
        {
            lane.recovery = None;
            lane.owner = Owner::Idle;
            self.advance(&mut reg, key);
        }
    }
}

async fn read_exit(key: &PaneKey, secret: &str) -> Option<i32> {
    timeout(
        Duration::from_secs(3),
        tmux::read_exit_code_buffer(secret, key.socket.as_deref()),
    )
    .await
    .ok()?
    .ok()
    .filter(|code| (0..=255).contains(code))
}
