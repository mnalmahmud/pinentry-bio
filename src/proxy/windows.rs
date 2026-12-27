//! Our input and output, and how we are told to stop.
use super::agent::Unread;
use anyhow::{Result, anyhow};
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::windows::io::{AsHandle as _, AsRawHandle as _},
    path::Path,
    pin::Pin,
    task::{self, Poll, ready},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    process::Child,
    sync::mpsc::{Receiver, channel},
};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_PIPE_CLOSING_STATE, FILE_PIPE_LOCAL_INFORMATION, FilePipeLocalInformation,
        NtQueryInformationFile,
    },
    Win32::System::{IO::IO_STATUS_BLOCK, Threading::TerminateProcess},
};
use zeroize::Zeroizing;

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
    let left = Zeroizing::default();
    let unread = Box::pin(unread(raw_output()?));
    Ok((Output, Input { receiver, left }, unread))
}

/// Windows can only be asked, so this asks from time to time.
async fn unread(output: File) {
    while !is_unread(&output) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Whether the other end of a pipe is closed. Never for a file or a terminal.
fn is_unread(output: &File) -> bool {
    let mut status = IO_STATUS_BLOCK::default();
    let mut pipe = FILE_PIPE_LOCAL_INFORMATION::default();
    let size = u32::try_from(size_of_val(&pipe)).unwrap_or_default();
    // SAFETY: the handle is open, and the call writes at most `size` bytes to `pipe`.
    let result = unsafe {
        NtQueryInformationFile(
            output.as_raw_handle(),
            &raw mut status,
            (&raw mut pipe).cast(),
            size,
            FilePipeLocalInformation,
        )
    };
    result == 0 && pipe.NamedPipeState == FILE_PIPE_CLOSING_STATE
}

/// Windows has no signals. Whoever wants to stop us closes our output, or ends us.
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
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.left.is_empty() {
            let Some(bytes) = ready!(self.receiver.poll_recv(cx)) else {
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
