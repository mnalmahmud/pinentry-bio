//! Runs normal pinentry and stands between it and `gpg-agent`.
mod agent;
mod assuan;
mod question;
mod session;
cfg_select! {
    windows => {
        mod windows;
        use windows as system;
    }
    _ => {
        mod unix;
        use unix as system;
    }
}

use crate::{
    auth::request::Programs, config::Config, privilege::Privilege, sandbox, secret::Secret,
    store::Store,
};
use agent::Agent;
use anyhow::{Context as _, Result, bail, ensure};
use assuan::LineReader;
use session::Session;
use std::{ffi::OsString, process::Stdio, time::Duration};
use tokio::{
    io::AsyncWriteExt as _,
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

const GREETING_LIMIT: Duration = Duration::from_secs(5);
/// `GPG_ERR_SOURCE_PINENTRY` (5) and `GPG_ERR_NO_PIN_ENTRY` (85).
const NO_PINENTRY: &[u8] = b"ERR 83886165 No pinentry <pinentry-bio>\n";

/// Runs until the agent is done.
pub async fn serve(config: &Config, args: &[OsString], privilege: Privilege) -> Result<()> {
    let (mut output, input, unread) = system::pipes()?;
    let stopped = system::stopped()?;

    // The sandbox hides the other programs, and OpenBSD starts none once the folder is open.
    let programs = Programs::running();
    let mut native = match start(config, args, programs.over_ssh()) {
        Ok(native) => native,
        Err(error) => {
            output.write_all(NO_PINENTRY).await?;
            return Err(error);
        }
    };
    // After starting pinentry, which must not see the folder or our group.
    let store = open_store(config, privilege);
    match sandbox::start(store.as_ref().map(Store::folder), native.child.id()) {
        Ok(on) => tracing::debug!("{on}"),
        Err(error) => tracing::info!("no sandbox: {error:#}"),
    }
    let result = tokio::select! {
        result = async {
            match greeting(&mut native).await {
                Ok(line) => output.write_all(&line).await?,
                Err(error) => {
                    output.write_all(NO_PINENTRY).await?;
                    return Err(error);
                }
            }
            let agent = Agent::new(input, unread);
            Session::new(agent, &mut output, &mut native, config.enabled, store, programs).run().await
        } => result,
        why = stopped => Err(why),
    };
    native.stop().await;
    result
}

/// Without a store everything else still works.
fn open_store(config: &Config, privilege: Privilege) -> Option<Store> {
    if !config.enabled || config.is_broken {
        privilege.with_group(|_| ());
        return None;
    }
    Store::open(privilege)
        .inspect_err(|error| tracing::warn!("nothing will be saved: {error:#}"))
        .ok()
}

fn start(config: &Config, args: &[OsString], over_ssh: bool) -> Result<Native> {
    ensure!(
        std::env::var_os(GUARD).is_none(),
        "`pinentry` in the configuration leads back to pinentry-bio"
    );
    #[cfg(windows)]
    return Native::spawn(&system::find_pinentry(&config.pinentry), args, over_ssh);
    #[cfg(not(windows))]
    Native::spawn(&config.pinentry, args, over_ssh)
}

async fn greeting(native: &mut Native) -> Result<Secret> {
    let line = timeout(GREETING_LIMIT, native.next())
        .await
        .context("normal pinentry did not answer")??;
    match line {
        Some(line) if assuan::is(&line, "OK") => Ok(line),
        _ => bail!("normal pinentry failed to start"),
    }
}

/// Whether normal pinentry works, for `--check`.
pub async fn try_pinentry(config: &Config) -> Result<()> {
    let mut native = start(config, &[], false)?;
    let result = greeting(&mut native).await;
    native.stop().await;
    result.map(|_| ())
}

/// Set for normal pinentry. Seeing it ourselves means we were started as our own
/// pinentry, directly or through a wrapper.
const GUARD: &str = "PINENTRY_BIO_ACTIVE";
const STOP_LIMIT: Duration = Duration::from_secs(1);

pub struct Native {
    child: Child,
    input: ChildStdin,
    output: LineReader<ChildStdout>,
}

impl Native {
    pub fn spawn(program: &str, args: &[OsString], over_ssh: bool) -> Result<Self> {
        let mut command = Command::new(program);
        // Mac apps start gpg-agent with a PATH that lacks these.
        #[cfg(target_os = "macos")]
        command.env("PATH", {
            let mut path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
            path.push(":/opt/homebrew/bin:/usr/local/bin:");
            path.push("/usr/local/MacGPG2/libexec/pinentry-mac.app/Contents/MacOS");
            path
        });
        #[cfg(windows)] // it would open an empty one beside its real one
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        if over_ssh {
            // Lets pinentry-mac ask in the terminal, not in a window on the Mac's own screen.
            command.env("PINENTRY_USER_DATA", "USE_CURSES=1");
        }
        let mut child = command
            .args(args)
            .env(GUARD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("{program} can't be started"))?;
        Ok(Self {
            input: child.stdin.take().context("no stdin")?,
            output: LineReader::new(child.stdout.take().context("no stdout")?),
            child,
        })
    }

    pub async fn next(&mut self) -> Result<Option<Secret>> {
        self.output.next().await
    }

    pub async fn send(&mut self, line: &[u8]) -> Result<()> {
        Ok(self.input.write_all(line).await?)
    }

    pub async fn wait(&mut self) {
        let _ = self.child.wait().await;
    }

    pub async fn stop(mut self) {
        system::ask_to_stop(&self.child);
        if timeout(STOP_LIMIT, self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }
}
