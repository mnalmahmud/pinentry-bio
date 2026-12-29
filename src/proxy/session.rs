//! The single controller between the agent and normal pinentry.
use super::{
    Native,
    agent::Agent,
    assuan,
    question::{self, Choice},
};
use crate::{
    auth::{
        self,
        request::{Asker, Programs, Request, key_name, origin},
    },
    config::Config,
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
    fn origin(&self) -> Option<String> {
        origin(&assuan::unescape(&self.description)?)
    }

    fn key_name(&self) -> Option<String> {
        key_name(&assuan::unescape(&self.description)?)
    }
}

/// What we may do for the current key.
#[derive(Default)]
struct Progress {
    tried_saved: bool,
    /// The agent got the saved passphrase, and has not rejected it so far.
    returned_saved: bool,
    may_offer: bool,
    rejections: u32,
    /// Typed, and not rejected so far.
    typed: Option<Secret>,
}

pub struct Session<'a, R, W> {
    agent: Agent<R>,
    reply: W,
    native: &'a mut Native,
    /// Whether pinentry-bio is on. If not, everything passes through.
    enabled: bool,
    fingerprint_only: bool,
    store: Option<Store>,
    programs: Programs,
    prompt: Prompt,
    progress: Progress,
    /// The command normal pinentry is working on.
    command: Option<Secret>,
    /// Passphrase lines seen in reply to `GETPIN`.
    data: Vec<Secret>,
}

impl<'a, R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Session<'a, R, W> {
    pub fn new(
        agent: Agent<R>,
        reply: W,
        native: &'a mut Native,
        config: &Config,
        store: Option<Store>,
        programs: Programs,
    ) -> Self {
        let prompt = Prompt {
            asker: programs.asker(b""), // until the agent says who asks, which not all can
            ..Prompt::default()
        };
        Self {
            agent,
            reply,
            native,
            enabled: config.enabled,
            fingerprint_only: config.fingerprint_only,
            store,
            programs,
            prompt,
            progress: Progress::default(),
            command: None,
            data: Vec::new(),
        }
    }

    /// Runs until `BYE` or a disconnect.
    pub async fn run(mut self) -> Result<()> {
        let mut state = State::Idle;
        loop {
            if state != State::Busy
                && let Some(line) = self.agent.line.take()
            {
                if state == State::Inquiry {
                    self.native.send(&line).await?;
                    if assuan::is(&line, "END") || assuan::is(&line, "CAN") {
                        state = State::Busy;
                    }
                    continue;
                }
                if assuan::is(&line, "BYE") {
                    if self.enabled && self.offer_to_save().await {
                        self.offer_to_delete_old().await;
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
            if self.agent.ended && state == State::Idle {
                return Ok(());
            }
            if self.agent.ended && state == State::Inquiry {
                self.native.send(b"CAN\n").await?; // nobody is left to answer
                state = State::Busy;
            }
            tokio::select! {
                heard = self.agent.listen(state != State::Idle) => heard?,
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
            if std::mem::take(&mut self.progress.returned_saved) {
                self.progress.rejections += 1;
                if let Some(key) = self.prompt.key.clone() {
                    tracing::warn!("GnuPG rejected the saved passphrase, so it is deleted");
                    if let Some(store) = &self.store {
                        delete_wrong_old(store, &key).await;
                    }
                    self.clear(&key).await;
                }
            }
            if self.progress.typed.take().is_some() {
                self.progress.rejections += 1;
            }
        } else if assuan::option(line) == Some((b"allow-external-password-cache", b"")) {
            self.prompt.caching_allowed = true;
            self.reply.write_all(b"OK\n").await?;
            return Ok(true);
        } else if let Some((b"owner", owner)) = assuan::option(line) {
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
            && let Err(error) = store.clear(id).await
        {
            tracing::error!("cannot clear a saved passphrase: {error:#}");
        }
    }

    async fn answer_with_saved(&mut self) -> Result<bool> {
        self.progress.typed = None;
        self.progress.may_offer &= self.progress.tried_saved;
        if self.prompt.is_new_passphrase || !self.prompt.caching_allowed {
            self.progress.may_offer = false;
            return Ok(false);
        }
        let (Some(store), Some(key)) = (&self.store, &self.prompt.key) else {
            return Ok(false);
        };
        let is_saved = store.contains(key);
        if !is_saved {
            self.progress.may_offer = store.may_save(key);
        }
        if self.prompt.is_retry
            || self.progress.tried_saved
            || !is_saved && !self.progress.may_offer
        {
            return Ok(false);
        }
        if self.programs.over_ssh() {
            tracing::info!("not asking for approval over SSH");
            return Ok(false);
        }
        if !is_saved {
            let name = self.prompt.key_name();
            let adopted = tokio::select! {
                adopted = adopt(store, key, name.as_deref()) => adopted,
                error = self.agent.gone() => return Err(error),
            };
            match adopted {
                Ok(true) => self.progress.may_offer = false,
                Ok(false) => return Ok(false),
                Err(error) => {
                    tracing::warn!("cannot use what normal pinentry saved: {error:#}");
                    return Ok(false);
                }
            }
        }
        self.progress.tried_saved = true;

        let limit = Duration::from_secs(match self.prompt.timeout {
            0 => APPROVAL_LIMIT,
            seconds => seconds.min(APPROVAL_LIMIT),
        });
        self.prompt.asker.origin = self.prompt.origin();
        let name = self.prompt.key_name();
        let request = Request::new(&self.prompt.asker, name.as_deref());
        let load = async {
            let loaded = store.load(key, &request, limit).await?;
            if matches!(loaded, Loaded::Passphrase(_)) {
                auth::record(key, &self.prompt.asker)?;
            }
            Ok(loaded)
        };
        let loaded: Result<Loaded> = tokio::select! {
            loaded = load => loaded,
            error = self.agent.gone() => return Err(error),
        };
        match loaded {
            Ok(Loaded::Passphrase(passphrase)) => {
                let mut reply = Zeroizing::new(Vec::with_capacity(assuan::MAX_LINE * 2));
                // Without the status `PASSWORD_FROM_CACHE`, with which the agent would give up
                // if it is outdated. So it asks again, and the person can type the new one.
                reply.extend_from_slice(b"D ");
                assuan::escape_into(&passphrase, &mut reply);
                reply.extend_from_slice(b"\nOK\n");
                self.reply.write_all(&reply).await?;
                self.progress.returned_saved = true;
                return Ok(true);
            }
            Ok(Loaded::Unreadable(error)) => {
                tracing::warn!("cannot read the saved passphrase: {error:#}");
                self.progress.may_offer = store.may_save(key);
            }
            Ok(Loaded::Refused) => {}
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

    /// The agent accepted the passphrase: it said `BYE` without another `SETERROR`. Returns
    /// whether it is newly saved, or taken over from normal pinentry.
    async fn offer_to_save(&mut self) -> bool {
        let (Some(store), Some(key)) = (&self.store, &self.prompt.key) else {
            return false;
        };
        let Some(typed) = self.progress.typed.take() else {
            return self.progress.returned_saved && store.is_taken(key);
        };
        if !self.progress.may_offer || self.progress.rejections >= MAX_REJECTIONS {
            return false;
        }
        let name = self.prompt.key_name();
        let result = match question::ask(self.native, name.as_deref(), self.fingerprint_only).await
        {
            Ok(Choice::Save) => {
                let saved = store.save(key, &typed).await;
                if saved.is_err() {
                    let _ = question::tell_not_saved(self.native).await;
                }
                saved.map(|()| Choice::Save)
            }
            Ok(Choice::Never) => store.save_never(key).await.map(|()| Choice::Never),
            other => other,
        };
        match result {
            Ok(Choice::NotNow) => false,
            Ok(choice) => {
                store.remember(key, name.as_deref());
                choice == Choice::Save
            }
            Err(error) => {
                tracing::error!("passphrase not saved: {error:#}");
                false
            }
        }
    }

    /// Normal pinentry's own copy gives less protection, and ours works now.
    async fn offer_to_delete_old(&mut self) {
        let (Some(store), Some(key)) = (&self.store, &self.prompt.key) else {
            return;
        };
        let name = self.prompt.key_name();
        let result = async {
            if store.has_old(key).await? {
                if question::may_delete_old(self.native, name.as_deref()).await? {
                    store.delete_old(key).await?;
                }
                store.forget_taken(key)?;
            }
            anyhow::Ok(())
        };
        if let Err(error) = result.await {
            tracing::warn!("cannot delete what normal pinentry saved: {error:#}");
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

/// Takes over what normal pinentry saved itself, so that it is protected and needs approval as
/// if it had been saved here. `false` if there is nothing.
async fn adopt(store: &Store, key: &[u8], name: Option<&str>) -> Result<bool> {
    let Some(old) = store.load_old(key).await? else {
        return Ok(false);
    };
    store.mark_taken(key)?;
    store.save(key, &old).await?;
    store.remember(key, name);
    Ok(true)
}

/// Otherwise normal pinentry's own copy, which is just as wrong, would be taken over again.
async fn delete_wrong_old(store: &Store, key: &[u8]) {
    if store.is_taken(key)
        && let Err(error) = store.delete_old(key).await
    {
        tracing::warn!("cannot delete what normal pinentry saved: {error:#}");
    }
}
