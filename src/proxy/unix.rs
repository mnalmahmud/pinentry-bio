//! Our input and output, and how we are told to stop.
use super::session::Unread;
use anyhow::{Context as _, Result, anyhow};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use std::{
    fs::File,
    io::{self, IsTerminal as _, Read as _, Write as _},
    os::{fd::AsFd, unix::fs::FileTypeExt as _},
    pin::Pin,
    task::{self, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf, unix::AsyncFd},
    process::Child,
    signal::unix::{SignalKind, signal},
};

/// Output first, so it drops last and a shared terminal gets its original flags back.
pub fn pipes() -> Result<(Pipe, Pipe, Unread)> {
    let output = Pipe::new(io::stdout(), Interest::WRITABLE)?;
    let unread = Box::pin(unread(watch(&io::stdout(), Interest::WRITABLE)?));
    let input = Pipe::new(io::stdin(), Interest::READABLE)?;
    Ok((output, input, unread))
}

/// Needs a registration of its own, because it uses up the news that there is room to write.
async fn unread(output: Stream) {
    if let Stream::Watched(output) = output {
        while let Ok(mut guard) = output.writable().await {
            if guard.ready().is_write_closed() {
                return;
            }
            guard.clear_ready();
        }
    }
    std::future::pending::<()>().await;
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
    file: Stream,
    flags: OFlag,
}

enum Stream {
    Watched(AsyncFd<File>),
    /// Files and `/dev/null`. They never make us wait. Linux refuses to watch them, and the
    /// BSDs never tell us that there is nothing more to read.
    Direct(File),
}

impl Stream {
    fn file(&self) -> &File {
        match self {
            Self::Watched(file) => file.get_ref(),
            Self::Direct(file) => file,
        }
    }
}

/// `interest` is the one direction it is used in. Systems can refuse to watch the other
/// one once the agent has closed its end, even if there is still something to read.
fn watch(stream: &impl AsFd, interest: Interest) -> Result<Stream> {
    let file = File::from(stream.as_fd().try_clone_to_owned()?);
    let kind = file.metadata()?.file_type();
    if !(kind.is_fifo() || kind.is_socket() || file.is_terminal()) {
        return Ok(Stream::Direct(file));
    }
    // SAFETY: the file is owned here, and never closed or replaced while registered.
    let watched = unsafe { AsyncFd::register_with_interest(file, interest) };
    Ok(Stream::Watched(
        watched.context("cannot watch stdin or stdout")?,
    ))
}

impl Pipe {
    fn new(stream: impl AsFd, interest: Interest) -> Result<Self> {
        let flags = OFlag::from_bits_retain(fcntl(&stream, FcntlArg::F_GETFL)?);
        fcntl(&stream, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        let file = watch(&stream, interest)?;
        Ok(Self { file, flags })
    }
}

/// The flags belong to the open file, which a shell may share with us.
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = fcntl(self.file.file(), FcntlArg::F_SETFL(self.flags));
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let watched = match &self.file {
            Stream::Watched(watched) => watched,
            Stream::Direct(file) => {
                let count = (&*file).read(buffer.initialize_unfilled())?;
                buffer.advance(count);
                return Poll::Ready(Ok(()));
            }
        };
        loop {
            let mut ready = ready!(watched.poll_read_ready(cx))?;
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
        let watched = match &self.file {
            Stream::Watched(watched) => watched,
            Stream::Direct(file) => return Poll::Ready((&*file).write(bytes)),
        };
        loop {
            let mut ready = ready!(watched.poll_write_ready(cx))?;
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
