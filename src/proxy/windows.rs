//! Our input and output, and how we are told to stop.
use super::session::Unread;
use anyhow::{Result, anyhow};
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::windows::io::AsHandle as _,
    path::Path,
    pin::Pin,
    task::{self, Poll, ready},
    thread,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    process::Child,
    sync::{
        mpsc::{Receiver, channel},
        oneshot,
    },
};
use windows_sys::Win32::System::Threading::TerminateProcess;
use zeroize::Zeroizing;

/// Windows cannot tell us that nobody reads our output, so there the end of our input means it.
pub fn pipes() -> Result<(Output, Input, Unread)> {
    // Not `stdin()`, which keeps an unwiped copy.
    let mut stdin = File::from(io::stdin().as_handle().try_clone_to_owned()?);
    let (sender, receiver) = channel(1);
    // Windows cannot wait for the agent's pipe and anything else at once, so a thread does.
    // Ending the program ends it too.
    thread::spawn(move || {
        loop {
            let mut bytes = Zeroizing::new(vec![0; 4096]);
            let count = match stdin.read(&mut bytes) {
                Ok(0) => return,
                Ok(count) => count,
                Err(error) => {
                    let _ = sender.blocking_send(Err(error));
                    return;
                }
            };
            bytes.truncate(count);
            if sender.blocking_send(Ok(bytes)).is_err() {
                return;
            }
        }
    });
    let (open, closed) = oneshot::channel();
    let input = Input {
        receiver,
        left: Zeroizing::default(),
        open: Some(open),
    };
    let unread = async {
        let _ = closed.await;
    };
    Ok((Output, input, Box::pin(unread)))
}

/// Windows has no signals. Whoever wants to stop us closes our input, or ends us.
pub fn stopped() -> Result<impl Future<Output = anyhow::Error>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        interrupt.recv().await;
        anyhow!("interrupted")
    })
}

/// There is no polite way, and its window restores itself.
pub fn ask_to_stop(child: &Child) {
    if let Some(handle) = child.raw_handle() {
        // SAFETY: the handle stays open as long as `child`.
        unsafe { TerminateProcess(handle, 1) };
    }
}

pub struct Input {
    receiver: Receiver<io::Result<Zeroizing<Vec<u8>>>>,
    left: Zeroizing<Vec<u8>>,
    /// Dropped once everything was read.
    open: Option<oneshot::Sender<()>>,
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.left.is_empty() {
            let Some(bytes) = ready!(self.receiver.poll_recv(cx)) else {
                self.open = None;
                return Poll::Ready(Ok(()));
            };
            self.left = bytes?;
        }
        let count = self.left.len().min(buffer.remaining());
        let rest = Zeroizing::new(self.left.split_off(count));
        buffer.put_slice(&self.left);
        self.left = rest;
        Poll::Ready(Ok(()))
    }
}

/// Waits while the agent does not read. It always does, because it wants our answers.
pub struct Output;

impl AsyncWrite for Output {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Not `stdout()`, which keeps an unwiped copy.
        Poll::Ready(raw_output().and_then(|mut output| output.write(bytes)))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn raw_output() -> io::Result<File> {
    Ok(io::stdout().as_handle().try_clone_to_owned()?.into())
}

/// The window that comes with Gpg4win or `GnuPG`. They do not put it where Windows looks.
pub fn find_pinentry(name: &str) -> String {
    const PLACES: [&str; 6] = [
        r"C:\Program Files\Gpg4win\bin\pinentry.exe",
        r"C:\Program Files (x86)\Gpg4win\bin\pinentry.exe",
        r"C:\Program Files\GnuPG\bin\pinentry.exe",
        r"C:\Program Files (x86)\GnuPG\bin\pinentry.exe",
        r"C:\Program Files\GnuPG\bin\pinentry-basic.exe",
        r"C:\Program Files (x86)\GnuPG\bin\pinentry-basic.exe",
    ];
    let known = PLACES.iter().find(|place| Path::new(place).exists());
    match known {
        Some(place) if name == "pinentry" => (*place).into(),
        _ => name.into(),
    }
}
