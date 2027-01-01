//! "Save this passphrase?", asked through the normal pinentry already running.
use super::{Pinentry, assuan};
use anyhow::{Context as _, Result, ensure};
use std::time::Duration;
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(60);
/// For normal pinentry to notice that time is up.
const GRACE: Duration = Duration::from_secs(5);
const CANCELED: u32 = 99;
const NOT_CONFIRMED: u32 = 114;

#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    Save,
    NotNow,
    Never,
}

pub async fn ask(
    pinentry: &mut Pinentry,
    key: Option<&str>,
    fingerprint_only: bool,
) -> Result<Choice> {
    let approval = if cfg!(windows) {
        "Windows Hello: your fingerprint, face or PIN"
    } else if fingerprint_only {
        "your fingerprint"
    } else {
        "your fingerprint or login password"
    };
    let what = passphrase_of(key);
    let text = format!("SETDESC Save {what}?%0ANext time, just use {approval}.\n");
    let text = text.as_bytes();
    if !show(pinentry, text, b"_Save", b"Not _now", Some(b"Ne_ver")).await? {
        show(pinentry, text, b"_Save", b"Not _now", None).await?;
        return match confirm(pinentry).await? {
            Answer::Ok => Ok(Choice::Save),
            Answer::TimedOut => Ok(Choice::NotNow),
            Answer::Cancel | Answer::Third => {
                // Escape and closing the window mean the second button, so it changes nothing.
                let stop = b"SETDESC Stop asking to save this passphrase?\n";
                show(pinentry, stop, b"_Stop asking", b"_Ask again", None).await?;
                Ok(match confirm(pinentry).await? {
                    Answer::Ok => Choice::Never,
                    Answer::Cancel | Answer::Third | Answer::TimedOut => Choice::NotNow,
                })
            }
        };
    }
    Ok(match confirm(pinentry).await? {
        Answer::Ok => Choice::Save,
        Answer::Third => Choice::Never,
        Answer::Cancel | Answer::TimedOut => Choice::NotNow,
    })
}

/// After normal pinentry's own copy came to us. `false` also if nobody answers.
pub async fn ask_to_delete_old(pinentry: &mut Pinentry, key: Option<&str>) -> Result<bool> {
    let what = passphrase_of(key);
    let place = if cfg!(target_os = "macos") {
        "Keychain"
    } else {
        "keyring"
    };
    let text = format!(
        "SETDESC Delete the old copy of {what}?%0AThis window once saved it in your {place}, where \
         other programs may read it. pinentry-bio now keeps its own protected copy.\n"
    );
    show(pinentry, text.as_bytes(), b"_Delete", b"_Keep", None).await?;
    Ok(confirm(pinentry).await? == Answer::Ok)
}

fn passphrase_of(key: Option<&str>) -> String {
    key.map_or_else(
        || "this passphrase".into(),
        |key| format!("the passphrase for {key}").replace('%', "%25"),
    )
}

/// Our own errors go to a log that nobody sees.
pub async fn tell_not_saved(pinentry: &mut Pinentry) -> Result<()> {
    let text =
        b"SETDESC Couldn't save your passphrase.%0ATo find out why, run: pinentry-bio --check\n";
    show(pinentry, text, b"_OK", b"_Cancel", None).await?;
    timeout(LIMIT + GRACE, command(pinentry, b"MESSAGE\n"))
        .await
        .context("no answer")??;
    Ok(())
}

/// Sets up a question. Returns false if a third button was asked for, but there is none.
async fn show(
    pinentry: &mut Pinentry,
    text: &[u8],
    ok: &[u8],
    cancel: &[u8],
    third: Option<&[u8]>,
) -> Result<bool> {
    let flavor = command(pinentry, b"GETINFO flavor\n").await?.1;
    // GNOME's pinentry ignores the third button. So does `pinentry-w32`, which comes with GnuPG
    // and Git for Windows, and it answers "Not now" like others answer the third button.
    let is_w32 = flavor == b"w32";
    if third.is_some() && (is_w32 || flavor.starts_with(b"gnome3")) {
        return Ok(false);
    }
    let button = |command: &[u8], label: &[u8]| {
        let mut line = [command, label, b"\n"].concat();
        // It marks a shortcut key, but these would show it.
        line.retain(|byte| *byte != b'_' || !(is_w32 || cfg!(target_os = "macos")));
        line
    };
    let reset = command(pinentry, b"RESET\n").await?.0 == 0;
    ensure!(reset, "normal pinentry cannot be reset");
    let limit = format!("SETTIMEOUT {}\n", LIMIT.as_secs());
    command(pinentry, limit.as_bytes()).await?;
    command(pinentry, b"SETTITLE pinentry-bio\n").await?;
    let shown = command(pinentry, text).await?.0 == 0;
    ensure!(shown, "normal pinentry refused our question");
    command(pinentry, &button(b"SETOK ", ok)).await?;
    command(pinentry, &button(b"SETCANCEL ", cancel)).await?;
    match third {
        Some(third) => Ok(command(pinentry, &button(b"SETNOTOK ", third)).await?.0 == 0),
        None => Ok(true),
    }
}

#[derive(PartialEq)]
enum Answer {
    Ok,
    Cancel,
    Third,
    TimedOut,
}

async fn confirm(pinentry: &mut Pinentry) -> Result<Answer> {
    let start = Instant::now();
    let code = timeout(LIMIT + GRACE, command(pinentry, b"CONFIRM\n"))
        .await
        .context("no answer")??
        .0;
    // Some pinentries report a timeout like a pressed button.
    let in_time = start.elapsed() < LIMIT.saturating_sub(Duration::from_secs(1));
    Ok(match code & 0xffff {
        0 => Answer::Ok,
        NOT_CONFIRMED if in_time => Answer::Third,
        CANCELED if in_time => Answer::Cancel,
        _ => Answer::TimedOut,
    })
}

/// Sends one command and returns its error code, 0 for `OK`, and any data.
async fn command(pinentry: &mut Pinentry, request: &[u8]) -> Result<(u32, Vec<u8>)> {
    pinentry.send(request).await?;
    let mut data = Vec::new();
    loop {
        let line = pinentry.next().await?.context("normal pinentry exited")?;
        let (word, rest) = assuan::parts(&line);
        match word {
            b"OK" => return Ok((0, data)),
            b"ERR" => {
                let code = rest.split(|b| *b == b' ').next().unwrap_or_default();
                let code = std::str::from_utf8(code).ok().and_then(|c| c.parse().ok());
                return Ok((code.filter(|c| *c != 0).unwrap_or(u32::MAX), data));
            }
            b"D" => data.extend_from_slice(rest),
            b"INQUIRE" => pinentry.send(b"CAN\n").await?,
            _ => {}
        }
    }
}
