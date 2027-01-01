//! The single controller between the agent and normal pinentry.
use super::{
    Pinentry,
    agent::Agent,
    assuan,
    question::{self, Choice},
};
use crate::{
    auth::{
        self,
        request::{Request, asker, key_name, origin},
    },
    config::Config,
    secret::Secret,
    store::{self, Loaded, NotApproved, Store},
};
use anyhow::{Result, bail};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

const CLOSE_LIMIT: Duration = Duration::from_secs(5);
const APPROVAL_LIMIT: u64 = 60;
/// `GnuPG` ends a third failure like a success, so after two nothing can be trusted.
const MAX_REJECTIONS: u32 = 2;

struct InFlight {
    /// The command normal pinentry is working on.
    command: Secret,
    /// Passphrase lines seen in reply to `GETPIN`.
    data: Vec<Secret>,
    /// Normal pinentry asked the agent something; the agent's lines answer it.
    inquiry: bool,
}

enum State {
    Idle,
    /// Normal pinentry owes a reply.
    Active(InFlight),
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
    /// What the agent says about the program that asks, if it knows.
    owner: Vec<u8>,
}

impl Prompt {
    fn origin(&self) -> Option<String> {
        origin(&assuan::unescape(&self.description)?)
    }

    fn key_name(&self) -> Option<String> {
        key_name(&assuan::unescape(&self.description)?)
    }
}

/// The passphrase handed to `gpg-agent` on the last `GETPIN`, not rejected so far.
#[derive(Default)]
enum Pending {
    #[default]
    None,
    ReturnedSaved,
    Typed(Secret),
}

/// What we may do for the current key.
#[derive(Default)]
struct Progress {
    tried_saved: bool,
    may_offer: bool,
    rejections: u32,
    pending: Pending,
}

pub struct Session<'a, R, W> {
    agent: Agent<R>,
    reply: W,
    pinentry: &'a mut Pinentry,
    /// Whether pinentry-bio is on. If not, everything passes through.
    enabled: bool,
    fingerprint_only: bool,
    store: Option<Store>,
    over_ssh: bool,
    prompt: Prompt,
    progress: Progress,
}

impl<'a, R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Session<'a, R, W> {
    pub fn new(
        agent: Agent<R>,
        reply: W,
        pinentry: &'a mut Pinentry,
        config: &Config,
        store: Option<Store>,
        over_ssh: bool,
    ) -> Self {
        Self {
            agent,
            reply,
            pinentry,
            enabled: config.enabled,
            fingerprint_only: config.fingerprint_only,
            store,
            over_ssh,
            prompt: Prompt::default(),
            progress: Progress::default(),
        }
    }

    /// Runs until `BYE` or a disconnect.
    pub async fn run(mut self) -> Result<()> {
        let mut state = State::Idle;
        loop {
            let can_send = matches!(
                state,
                State::Idle | State::Active(InFlight { inquiry: true, .. })
            );
            if can_send && let Some(line) = self.agent.line.take() {
                if let State::Active(active) = &mut state {
                    self.pinentry.send(&line).await?;
                    if assuan::is(&line, "END") || assuan::is(&line, "CAN") {
                        active.inquiry = false;
                    }
                    continue;
                }
                if assuan::is(&line, "BYE") {
                    if self.enabled && self.offer_to_save().await {
                        self.offer_to_delete_old().await;
                    }
                    self.pinentry.send(&line).await?;
                    self.close().await;
                    return Ok(());
                }
                if self.enabled && self.answer(&line).await? {
                    continue;
                }
                if self.enabled && assuan::is(&line, "SETKEYINFO") {
                    self.pinentry.send(b"SETKEYINFO --clear\n").await?;
                } else {
                    self.pinentry.send(&line).await?;
                }
                if !assuan::is_silent(&line) {
                    state = State::Active(InFlight {
                        command: line,
                        data: Vec::new(),
                        inquiry: false,
                    });
                }
                continue;
            }
            if self.agent.ended {
                match &mut state {
                    State::Idle => return Ok(()),
                    State::Active(active) if active.inquiry => {
                        self.pinentry.send(b"CAN\n").await?; // nobody is left to answer
                        active.inquiry = false;
                    }
                    State::Active(_) => {}
                }
            }
            tokio::select! {
                heard = self.agent.listen(!matches!(state, State::Idle)) => heard?,
                line = self.pinentry.next() => {
                    let Some(line) = line? else { bail!("normal pinentry exited") };
                    self.reply.write_all(&line).await?;
                    if assuan::is(&line, "OK") || assuan::is(&line, "ERR") {
                        if let State::Active(active) = std::mem::replace(&mut state, State::Idle) {
                            self.finished(&active, assuan::is(&line, "OK"));
                        }
                    } else if let State::Active(active) = &mut state {
                        if assuan::is(&line, "INQUIRE") {
                            active.inquiry = true;
                        } else if assuan::is(&line, "D") && assuan::is(&active.command, "GETPIN") {
                            active.data.push(line);
                        }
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
            match std::mem::take(&mut self.progress.pending) {
                Pending::ReturnedSaved => {
                    self.progress.rejections += 1;
                    if let Some(key) = self.prompt.key.clone() {
                        crate::log!(
                            Warn,
                            "GnuPG rejected the saved passphrase, so it is deleted"
                        );
                        if let Some(store) = &self.store {
                            delete_wrong_old(store, &key).await;
                        }
                        self.clear(&key).await;
                    }
                }
                Pending::Typed(_) => self.progress.rejections += 1,
                // Too long to save. `GnuPG` can then allow fewer tries than usual.
                Pending::None => self.progress.rejections = MAX_REJECTIONS,
            }
        } else if assuan::option(line) == Some((b"allow-external-password-cache", b"")) {
            self.prompt.caching_allowed = true;
            self.reply.write_all(b"OK\n").await?;
            return Ok(true);
        } else if let Some((b"owner", owner)) = assuan::option(line) {
            self.prompt.owner = owner.to_vec();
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
            self.progress.pending = Pending::None;
        }
        if let Some(store) = &self.store
            && let Err(error) = store.clear(id).await
        {
            crate::log!(Error, "cannot clear a saved passphrase: {error:#}");
        }
    }

    async fn answer_with_saved(&mut self) -> Result<bool> {
        self.progress.pending = Pending::None;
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
        if self.over_ssh {
            crate::log!(Info, "not asking for approval over SSH");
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
                    crate::log!(Warn, "cannot use what normal pinentry saved: {error:#}");
                    return Ok(false);
                }
            }
        }
        self.progress.tried_saved = true;

        let limit = Duration::from_secs(match self.prompt.timeout {
            0 => APPROVAL_LIMIT,
            seconds => seconds.min(APPROVAL_LIMIT),
        });
        let mut asker = asker(&self.prompt.owner, key);
        crate::log!(Debug, "asked by {asker}");
        asker.origin = self.prompt.origin();
        let name = self.prompt.key_name();
        let request = Request::new(&asker, name.as_deref());
        let load = async {
            let loaded = store.load(key, &request, limit).await?;
            if matches!(loaded, Loaded::Passphrase(_)) {
                auth::record(key, &asker)?;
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
                crate::secret::keep_out_of_swap(reply.spare_capacity_mut());
                // Without the status `PASSWORD_FROM_CACHE`, with which the agent would give up
                // if it is outdated. So it asks again, and the person can type the new one.
                reply.extend_from_slice(b"D ");
                assuan::escape_into(&passphrase, &mut reply);
                reply.extend_from_slice(b"\nOK\n");
                self.reply.write_all(&reply).await?;
                self.progress.pending = Pending::ReturnedSaved;
                return Ok(true);
            }
            Ok(Loaded::Unreadable(error)) => {
                crate::log!(Warn, "cannot read the saved passphrase: {error:#}");
                self.progress.may_offer = store.may_save(key);
            }
            Ok(Loaded::Refused) => {}
            Err(error) => crate::log!(Warn, "cannot use the saved passphrase: {error:#}"),
        }
        Ok(false)
    }

    /// Normal pinentry finished a command. Only now does it take effect for us.
    fn finished(&mut self, active: &InFlight, ok: bool) {
        let (command, value) = assuan::parts(&active.command);
        let command = command.to_ascii_uppercase();
        if command == b"GETPIN" {
            // Pinentry forgets these after every prompt, successful or not.
            self.prompt.is_retry = false;
            self.prompt.is_new_passphrase = false;
            if ok
                && let [only] = &*active.data
                && let Some(typed) = assuan::data(only).filter(|typed| store::is_storable(typed))
            {
                self.progress.pending = Pending::Typed(typed);
            }
            return;
        }
        if !ok {
            return;
        }
        match &*command {
            b"SETKEYINFO" => {
                // `u/` is for a passphrase without a key, such as that of a file. `GnuPG` hands it
                // on unchecked, so we never learn whether it was right.
                let has_key = !value.is_empty() && value != b"--clear" && !value.starts_with(b"u/");
                let key = has_key.then(|| value.to_vec());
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
                    owner: std::mem::take(&mut self.prompt.owner),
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
        let typed = match std::mem::take(&mut self.progress.pending) {
            Pending::Typed(typed) => typed,
            Pending::ReturnedSaved => return store.is_taken(key),
            Pending::None => return false,
        };
        if !self.progress.may_offer || self.progress.rejections >= MAX_REJECTIONS {
            return false;
        }
        let name = self.prompt.key_name();
        let result =
            match question::ask(self.pinentry, name.as_deref(), self.fingerprint_only).await {
                Ok(Choice::Save) => {
                    let saved = store.save(key, &typed).await;
                    if let Err(error) = &saved
                        && !error.is::<NotApproved>()
                    {
                        let _ = question::tell_not_saved(self.pinentry).await;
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
                crate::log!(Error, "passphrase not saved: {error:#}");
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
                if question::ask_to_delete_old(self.pinentry, name.as_deref()).await? {
                    store.delete_old(key).await?;
                }
                store.forget_taken(key)?;
            }
            anyhow::Ok(())
        };
        if let Err(error) = result.await {
            crate::log!(Warn, "cannot delete what normal pinentry saved: {error:#}");
        }
    }

    /// The agent stops reading after `BYE`, so failed writes to it are expected.
    async fn close(&mut self) {
        let _ = tokio::time::timeout(CLOSE_LIMIT, async {
            while let Ok(Some(line)) = self.pinentry.next().await {
                let _ = self.reply.write_all(&line).await;
            }
            self.pinentry.wait().await;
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
        crate::log!(Warn, "cannot delete what normal pinentry saved: {error:#}");
    }
}
