//! Runs normal pinentry and stands between it and `gpg-agent`.
mod assuan;
mod question;
mod session;

use crate::{
    auth::request::Programs, config::Config, privilege::Privilege, sandbox, secret::Secret,
    store::Store,
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use assuan::LineReader;
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use session::Session;
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::AsFd,
    pin::Pin,
    process::Stdio,
    task::{self, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, Interest, ReadBuf, unix::AsyncFd},
    process::{Child, ChildStdin, ChildStdout, Command},
    signal::unix::{SignalKind, signal},
    time::timeout,
};

const GREETING_LIMIT: Duration = Duration::from_secs(5);
/// `GPG_ERR_SOURCE_PINENTRY` (5) and `GPG_ERR_NO_PIN_ENTRY` (85).
const NO_PINENTRY: &[u8] = b"ERR 83886165 No pinentry <pinentry-bio>\n";

/// Runs until the agent is done.
pub async fn serve(config: &Config, args: &[OsString], privilege: Privilege) -> Result<()> {
    // Output first, so it drops last and a shared terminal gets its original flags back.
    let mut output = Pipe::new(io::stdout(), Interest::WRITABLE)?;
    let input = Pipe::new(io::stdin(), Interest::READABLE)?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;

    // OpenBSD starts no more programs once the folder is open.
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
    match sandbox::start(store.as_ref().map(Store::folder)) {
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
            Session::new(input, &mut output, &mut native, config.enabled, store, programs).run().await
        } => result,
        _ = interrupt.recv() => Err(anyhow!("interrupted")),
        _ = terminate.recv() => Err(anyhow!("terminated")),
        _ = hangup.recv() => Err(anyhow!("hung up")),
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
            .with_context(|| format!("cannot start {program}"))?;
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

    /// SIGTERM first, so a terminal pinentry can restore the screen.
    pub async fn stop(mut self) {
        if let Some(pid) = self.child.id().and_then(|id| i32::try_from(id).ok()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
        if timeout(STOP_LIMIT, self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }
}

/// Our unbuffered, cancellable stdin or stdout. Tokio's own keep unwiped copies and block
/// shutdown.
struct Pipe {
    file: AsyncFd<File>,
    flags: OFlag,
}

impl Pipe {
    /// `interest` is the one direction it is used in. Systems can refuse to watch the other
    /// one once the agent has closed its end, even if there is still something to read.
    fn new(stream: impl AsFd, interest: Interest) -> Result<Self> {
        let file = File::from(stream.as_fd().try_clone_to_owned()?);
        let flags = OFlag::from_bits_retain(fcntl(&file, FcntlArg::F_GETFL)?);
        fcntl(&file, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        // SAFETY: the file is owned here, and never closed or replaced while registered.
        let file = unsafe { AsyncFd::register_with_interest(file, interest) }
            .context("stdin and stdout must be pipes or a terminal")?;
        Ok(Self { file, flags })
    }
}

/// The flags belong to the open file, which a shell may share with us.
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = fcntl(self.file.get_ref(), FcntlArg::F_SETFL(self.flags));
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut ready = ready!(self.file.poll_read_ready(cx))?;
            let read = |file: &AsyncFd<File>| file.get_ref().read(buffer.initialize_unfilled());
            if let Ok(result) = ready.try_io(read) {
                return Poll::Ready(result.map(|count| buffer.advance(count)));
            }
        }
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = ready!(self.file.poll_write_ready(cx))?;
            if let Ok(result) = ready.try_io(|file| file.get_ref().write(bytes)) {
                return Poll::Ready(result);
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
