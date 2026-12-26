//! The single controller between the agent and normal pinentry.
use super::{
    Native,
    assuan::{self, LineReader},
    question::{self, Choice},
};
use crate::{
    auth::{
        self,
        request::{Asker, Programs, Request, key_name},
    },
    secret::Secret,
    store::{self, Loaded, Store},
};
use anyhow::{Result, bail};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

const CLOSE_LIMIT: Duration = Duration::from_secs(5);
const APPROVAL_LIMIT: u64 = 60;
/// `GnuPG` ends a third failure like a success, so after two nothing can be trusted.
const MAX_REJECTIONS: u32 = 2;

#[derive(PartialEq)]
enum State {
    Idle,
    /// Normal pinentry owes a reply.
    Busy,
    /// Normal pinentry asked the agent something; the agent's lines answer it.
    Inquiry,
}

/// What the agent has set up for the next prompt.
#[derive(Default)]
struct Prompt {
    caching_allowed: bool,
    key: Option<Vec<u8>>,
    /// Still percent-escaped.
    description: Vec<u8>,
    is_retry: bool,
    is_new_passphrase: bool,
    timeout: u64,
    asker: Asker,
}

impl Prompt {
    fn key_name(&self) -> Option<String> {
        key_name(&assuan::unescape(&self.description)?)
    }
}

/// What we may do for the current key.
#[derive(Default)]
struct Progress {
    tried_saved: bool,
    may_offer: bool,
    rejections: u32,
    /// Typed, and not rejected so far.
    typed: Option<Secret>,
}

pub struct Session<'a, R, W> {
    agent: LineReader<R>,
    reply: W,
    native: &'a mut Native,
    /// Whether pinentry-bio is on. If not, everything passes through.
    enabled: bool,
    store: Option<Store>,
    programs: Programs,
    prompt: Prompt,
    progress: Progress,
    /// One agent line that arrived early. Reading on also reveals a disconnect.
    early: Option<Secret>,
    /// The command normal pinentry is working on.
    command: Option<Secret>,
    /// Passphrase lines seen in reply to `GETPIN`.
    data: Vec<Secret>,
}

impl<'a, R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Session<'a, R, W> {
    pub fn new(
        agent: R,
        reply: W,
        native: &'a mut Native,
        enabled: bool,
        store: Option<Store>,
        programs: Programs,
    ) -> Self {
        Self {
            agent: LineReader::new(agent),
            reply,
            native,
            enabled,
            store,
            programs,
            prompt: Prompt::default(),
            progress: Progress::default(),
            early: None,
            command: None,
            data: Vec::new(),
        }
    }

    /// Runs until `BYE` or a disconnect.
    pub async fn run(mut self) -> Result<()> {
        let mut state = State::Idle;
        loop {
            if state == State::Idle
                && let Some(line) = self.early.take()
            {
                if assuan::is(&line, "BYE") {
                    if self.enabled {
                        self.offer_to_save().await;
                    }
                    self.native.send(&line).await?;
                    self.close().await;
                    return Ok(());
                }
                if self.enabled && self.answer(&line).await? {
                    continue;
                }
                if self.enabled && assuan::is(&line, "SETKEYINFO") {
                    self.native.send(b"SETKEYINFO --clear\n").await?;
                } else {
                    self.native.send(&line).await?;
                }
                if !assuan::is_silent(&line) {
                    self.command = Some(line);
                    state = State::Busy;
                }
                continue;
            }
            tokio::select! {
                line = self.agent.next(), if self.early.is_none() => match line? {
                    Some(line) if state == State::Inquiry => {
                        self.native.send(&line).await?;
                        if assuan::is(&line, "END") || assuan::is(&line, "CAN") {
                            state = State::Busy;
                        }
                    }
                    Some(line) => self.early = Some(line),
                    None if state == State::Idle => return Ok(()),
                    None => bail!("agent disconnected during a request"),
                },
                line = self.native.next() => {
                    let Some(line) = line? else { bail!("normal pinentry exited") };
                    self.reply.write_all(&line).await?;
                    if assuan::is(&line, "OK") || assuan::is(&line, "ERR") {
                        state = State::Idle;
                        self.finished(assuan::is(&line, "OK"));
                    } else if assuan::is(&line, "INQUIRE") {
                        state = State::Inquiry;
                    } else if assuan::is(&line, "D") {
                        self.data.push(line);
                    }
                }
            }
        }
    }

    /// Handles a command without normal pinentry where possible. Returns false if
    /// normal pinentry must handle it.
    async fn answer(&mut self, line: &[u8]) -> Result<bool> {
        if assuan::is(line, "SETERROR") {
            // Counts even if normal pinentry were to refuse the command.
            self.prompt.is_retry = true;
            if self.progress.typed.take().is_some() {
                self.progress.rejections += 1;
            }
        } else if assuan::option_name(line) == Some(b"allow-external-password-cache") {
            self.prompt.caching_allowed = true;
            self.reply.write_all(b"OK\n").await?;
            return Ok(true);
        } else if let Some(owner) = assuan::option_value(line, b"owner") {
            self.prompt.asker = self.programs.asker(owner);
            tracing::debug!("asked by {}", self.prompt.asker);
        } else if assuan::is(line, "CLEARPASSPHRASE") {
            self.clear(assuan::parts(line).1).await;
            self.reply.write_all(b"OK\n").await?;
            return Ok(true);
        } else if assuan::is(line, "GETPIN") {
            return self.answer_with_saved().await;
        }
        Ok(false)
    }

    async fn clear(&mut self, id: &[u8]) {
        if self.prompt.key.as_deref() == Some(id) {
            self.progress.typed = None;
        }
        if let Some(store) = &self.store
            && let Err(error) = store.delete(id).await
        {
            tracing::error!("cannot clear a saved passphrase: {error:#}");
        }
    }

    async fn answer_with_saved(&mut self) -> Result<bool> {
        tracing::debug!(
            "DEBUG getpin: new {} caching {}",
            self.prompt.is_new_passphrase,
            self.prompt.caching_allowed
        );
        self.progress.typed = None;
        self.progress.may_offer &= self.progress.tried_saved;
        if self.prompt.is_new_passphrase || !self.prompt.caching_allowed {
            self.progress.may_offer = false;
            return Ok(false);
        }
        let (Some(store), Some(key)) = (&self.store, &self.prompt.key) else {
            return Ok(false);
        };
        if !store.contains(key) {
            self.progress.may_offer = store.may_save(key);
            tracing::debug!(
                "DEBUG may save: {} {:?}",
                self.progress.may_offer,
                crate::auth::hello::available()
            );
            return Ok(false);
        }
        if self.prompt.is_retry || self.progress.tried_saved {
            return Ok(false);
        }
        if self.programs.over_ssh() {
            tracing::info!("not asking for approval over SSH");
            return Ok(false);
        }
        self.progress.tried_saved = true;

        let limit = Duration::from_secs(match self.prompt.timeout {
            0 => APPROVAL_LIMIT,
            seconds => seconds.min(APPROVAL_LIMIT),
        });
        let request = Request::new(&self.prompt.asker, self.prompt.key_name().as_deref());
        let approve_and_load = async {
            if !auth::approve(&request, limit).await? {
                return Ok(None);
            }
            let loaded = store.load(key, &request, limit).await?;
            if matches!(loaded, Loaded::Passphrase(_)) {
                auth::record(key, &self.prompt.asker)?;
            }
            Ok(Some(loaded))
        };
        let loaded: Result<Option<Loaded>> = tokio::select! {
            loaded = approve_and_load => loaded,
            result = disconnected(&mut self.agent, &mut self.early) => {
                result?;
                bail!("agent disconnected during approval")
            }
        };
        match loaded {
            Ok(Some(Loaded::Passphrase(passphrase))) => {
                let mut reply = Zeroizing::new(Vec::with_capacity(assuan::MAX_LINE * 2));
                reply.extend_from_slice(b"S PASSWORD_FROM_CACHE\nD ");
                assuan::escape_into(&passphrase, &mut reply);
                reply.extend_from_slice(b"\nOK\n");
                self.reply.write_all(&reply).await?;
                return Ok(true);
            }
            Ok(Some(Loaded::Unreadable(error))) => {
                tracing::warn!("cannot read the saved passphrase: {error:#}");
                self.progress.may_offer = store.may_save(key);
            }
            #[cfg(windows)]
            Ok(Some(Loaded::Refused)) => {}
            Ok(None) => {}
            Err(error) => tracing::warn!("cannot use the saved passphrase: {error:#}"),
        }
        Ok(false)
    }

    /// Normal pinentry finished a command. Only now does it take effect for us.
    fn finished(&mut self, ok: bool) {
        let data = std::mem::take(&mut self.data);
        let Some(line) = self.command.take() else {
            return;
        };
        let (command, value) = assuan::parts(&line);
        let command = command.to_ascii_uppercase();
        if command == b"GETPIN" {
            // Pinentry forgets these after every prompt, successful or not.
            self.prompt.is_retry = false;
            self.prompt.is_new_passphrase = false;
            if ok && let [only] = &*data {
                self.progress.typed = assuan::data(only).filter(|typed| store::is_storable(typed));
            }
            return;
        }
        if !ok {
            return;
        }
        match &*command {
            b"SETKEYINFO" => {
                let key = (!value.is_empty() && value != b"--clear").then(|| value.to_vec());
                if key != self.prompt.key {
                    self.prompt.key = key;
                    self.progress = Progress::default();
                }
            }
            b"SETDESC" => self.prompt.description = value.to_vec(),
            b"SETREPEAT" | b"SETGENPIN" | b"SETQUALITYBAR" => self.prompt.is_new_passphrase = true,
            b"SETTIMEOUT" => {
                let seconds = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                self.prompt.timeout = seconds.unwrap_or(0);
            }
            b"RESET" => {
                self.prompt = Prompt {
                    caching_allowed: self.prompt.caching_allowed,
                    timeout: self.prompt.timeout,
                    asker: std::mem::take(&mut self.prompt.asker),
                    ..Prompt::default()
                };
                self.progress = Progress::default();
            }
            _ => {}
        }
    }

    /// The agent accepted the passphrase: it said `BYE` without another `SETERROR`.
    async fn offer_to_save(&mut self) {
        tracing::debug!(
            "DEBUG offer: store {} key {} typed {} may {} rejections {}",
            self.store.is_some(),
            self.prompt.key.is_some(),
            self.progress.typed.is_some(),
            self.progress.may_offer,
            self.progress.rejections
        );
        let (Some(store), Some(key), Some(typed)) =
            (&self.store, &self.prompt.key, self.progress.typed.take())
        else {
            return;
        };
        if !self.progress.may_offer || self.progress.rejections >= MAX_REJECTIONS {
            return;
        }
        let result = match question::ask(self.native, self.prompt.key_name().as_deref()).await {
            Ok(Choice::Save) => {
                let saved = store.save(key, &typed).await;
                if saved.is_err() {
                    let _ = question::tell_not_saved(self.native).await;
                }
                saved
            }
            Ok(Choice::Never) => store.save_never(key).await,
            Ok(Choice::NotNow) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::error!("passphrase not saved: {error:#}");
        }
    }

    /// The agent stops reading after `BYE`, so failed writes to it are expected.
    async fn close(&mut self) {
        let _ = tokio::time::timeout(CLOSE_LIMIT, async {
            while let Ok(Some(line)) = self.native.next().await {
                let _ = self.reply.write_all(&line).await;
            }
            self.native.wait().await;
        })
        .await;
    }
}

/// Finishes only when the agent disconnects or sends something unreadable.
async fn disconnected<R: AsyncRead + Unpin>(
    agent: &mut LineReader<R>,
    early: &mut Option<Secret>,
) -> Result<()> {
    if early.is_none() {
        let Some(line) = agent.next().await? else {
            return Ok(());
        };
        *early = Some(line);
    }
    std::future::pending().await
}
