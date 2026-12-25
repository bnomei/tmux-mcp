//! Tie a local tmux or SSH client and its pipes to the calling future.
//! On cancellation, target only the client, never its process group: the
//! tmux server and pane shells may outlive it. Closing SSH does not establish
//! whether the remote command ran.

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::errors::{Error, Result};

static CLIENTS: Semaphore = Semaphore::const_new(8);
const DEADLINE: Duration = Duration::from_secs(30);

struct Client(Option<Child>);

// r[impl tmux.buffer.search]
impl Drop for Client {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take().filter(|child| child.id().is_some()) else {
            return;
        };
        // Send the kill synchronously even if the runtime is shutting down.
        // Tokio's kill_on_drop/orphan queue backs up the explicit reap.
        let _ = child.start_kill();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = timeout(Duration::from_secs(1), child.wait()).await;
            });
        }
    }
}

pub(super) async fn ssh(args: Vec<String>) -> Result<Output> {
    let mut command = Command::new("ssh");
    command.args(args);
    run(command, None, None).await
}

/// The deadline includes waiting for a client slot and transferring data.
/// A nonzero exit is returned for the caller to interpret. With `path`, stdout
/// goes directly to that local file and the returned stdout vector stays empty.
pub(super) async fn run(
    command: Command,
    input: Option<&[u8]>,
    path: Option<&Path>,
) -> Result<Output> {
    timeout(DEADLINE, async {
        let _permit = CLIENTS
            .acquire()
            .await
            .expect("static semaphore never closed");
        collect(command, input, path).await
    })
    .await
    .map_err(|_| Error::Tmux {
        message: "tmux client timed out after 30 seconds; outcome unknown".into(),
    })?
}

/// Keep long-lived signal waits out of the pool so clients that trigger
/// the signals can still acquire slots.
pub(super) async fn wait_for_signal(command: Command) -> Result<Output> {
    collect(command, None, None).await
}

async fn collect(
    mut command: Command,
    input: Option<&[u8]>,
    path: Option<&Path>,
) -> Result<Output> {
    let child = command
        .kill_on_drop(true)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Tmux {
            message: format!("failed to spawn tmux client: {e}"),
        })?;
    let mut client = Client(Some(child));
    let child = client.0.as_mut().expect("just spawned");
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();

    // No detached readers: cancellation drops the pipes and output file. SSH
    // may fill stderr before accepting input, so drain both pipes concurrently.
    let drain = async {
        if let Some(path) = path {
            let mut file = tokio::fs::File::create(path).await?;
            tokio::io::copy(&mut stdout, &mut file).await?;
            file.flush().await?;
        } else {
            stdout.read_to_end(&mut output).await?;
        }
        Ok(())
    };
    let upload = async move {
        let written = match (stdin, input) {
            (Some(mut pipe), Some(bytes)) => pipe.write_all(bytes).await,
            _ => Ok(()),
        };
        // Prefer a nonzero exit and diagnostic to a broken upload pipe.
        Ok(written)
    };
    let (status, (), _, written) = tokio::try_join!(
        child.wait(),
        drain,
        stderr.read_to_end(&mut diagnostics),
        upload
    )
    .map_err(|e| Error::Tmux {
        message: format!("tmux client I/O failed: {e}"),
    })?;
    if status.success() {
        written.map_err(|e| Error::Tmux {
            message: format!("failed to write tmux stdin: {e}"),
        })?;
    }
    Ok(Output {
        status,
        stdout: output,
        stderr: diagnostics,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    // r[verify tmux.buffer.search]
    #[tokio::test]
    async fn test_cancel_stream_reaps_client() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut command = Command::new("sh");
        command.args(["-c", "echo $$; exec sleep 60"]);
        let mut stream = Box::pin(run(command, None, Some(file.path())));
        let pid = tokio::select! {
            result = &mut stream => panic!("stream exited early: {result:?}"),
            pid = timeout(Duration::from_secs(5), async {
                loop {
                    let text = std::fs::read_to_string(file.path()).unwrap();
                    if text.ends_with('\n') {
                        break text.trim().parse::<libc::pid_t>().unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }) => pid.expect("no streaming output"),
        };
        drop(stream);
        timeout(Duration::from_secs(2), async {
            // SAFETY: kill takes scalar arguments only. Signal 0 probes the
            // child's PID without delivering a signal. A zombie still has a PID.
            while unsafe { libc::kill(pid, 0) } == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
        })
        .await
        .expect("cancelled child was not reaped");
    }
}
