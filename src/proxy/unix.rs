//! Our input and output, and how we are told to stop.
use anyhow::{Context as _, Result, anyhow};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::AsFd,
    pin::Pin,
    task::{self, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf, unix::AsyncFd},
    process::Child,
    signal::unix::{SignalKind, signal},
};

/// Output first, so it drops last and a shared terminal gets its original flags back.
pub fn pipes() -> Result<(Pipe, Pipe)> {
    let output = Pipe::new(io::stdout(), Interest::WRITABLE)?;
    Ok((output, Pipe::new(io::stdin(), Interest::READABLE)?))
}

/// Call it early: only from then on is a signal noticed. Its result waits for one.
pub fn stopped() -> Result<impl Future<Output = anyhow::Error>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => anyhow!("interrupted"),
            _ = terminate.recv() => anyhow!("terminated"),
            _ = hangup.recv() => anyhow!("hung up"),
        }
    })
}

/// So that a terminal pinentry can restore the screen.
pub fn ask_to_stop(child: &Child) {
    #[cfg(target_os = "freebsd")] // the sandbox allows no signals, so `Child::kill` fails later on
    if crate::sandbox::ask_to_stop() {
        return;
    }
    if let Some(pid) = child.id().and_then(|id| i32::try_from(id).ok()) {
        let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
    }
}

/// Our unbuffered, cancellable stdin or stdout. Tokio's own keep unwiped copies and block
/// shutdown.
pub struct Pipe {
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
