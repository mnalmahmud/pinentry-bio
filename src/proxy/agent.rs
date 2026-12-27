//! What the agent sends, and whether it is still there.
use super::assuan::LineReader;
use crate::secret::Secret;
use anyhow::{Error, Result, bail};
use std::pin::Pin;
use tokio::io::AsyncRead;

/// Finishes once nobody reads our replies any more.
pub type Unread = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct Agent<R> {
    lines: LineReader<R>,
    unread: Unread,
    /// The next line, once it is here.
    pub line: Option<Secret>,
    /// It sends nothing more. Scripts and `rbw` close our input, and then wait for the reply.
    pub ended: bool,
}

impl<R: AsyncRead + Unpin> Agent<R> {
    pub fn new(input: R, unread: Unread) -> Self {
        Self {
            lines: LineReader::new(input),
            unread,
            line: None,
            ended: false,
        }
    }

    /// Finishes when `line` or `ended` changed. If we owe a reply, it fails once nobody waits
    /// for it. Safe to use in `select!`.
    pub async fn listen(&mut self, owes_reply: bool) -> Result<()> {
        tokio::select! {
            line = self.lines.next(), if self.line.is_none() && !self.ended => {
                self.line = line?;
                self.ended = self.line.is_none();
                Ok(())
            }
            () = &mut self.unread, if owes_reply => bail!("agent disconnected during a request"),
            else => std::future::pending().await,
        }
    }

    /// Finishes only when the agent is gone or sends something unreadable.
    pub async fn gone(&mut self) -> Error {
        loop {
            if let Err(error) = self.listen(true).await {
                return error;
            }
        }
    }
}
