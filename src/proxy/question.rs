//! "Save this passphrase?", asked through the normal pinentry already running.
use super::{Pinentry, assuan};
use crate::auth::Rule;
use anyhow::{Context as _, Result, ensure};
use std::time::Duration;
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(60);
/// For normal pinentry to notice that time is up.
const GRACE: Duration = Duration::from_secs(5);
const W32: &[u8] = b"w32";
const CANCELED: u32 = 99;
const NOT_CONFIRMED: u32 = 114;

#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    Save,
    NotNow,
    Never,
}

pub async fn ask(pinentry: &mut Pinentry, key: Option<&str>, rule: Rule) -> Result<Choice> {
    let approval = if cfg!(windows) {
        "Windows Hello: your fingerprint, face or PIN"
    } else if rule == Rule::Finger {
        "your fingerprint"
    } else {
        "your fingerprint or login password"
    };
    let what = passphrase_of(key);
    let text = format!("Save {what}?\nNext time, just use {approval}.");
    show(pinentry, &text, b"_Save", b"Not _now").await?;
    if !add_third_button(pinentry, b"Ne_ver").await? {
        return match confirm(pinentry).await? {
            Answer::Ok => Ok(Choice::Save),
            Answer::TimedOut => Ok(Choice::NotNow),
            Answer::Cancel | Answer::Third => {
                // Escape and closing the window mean the second button, so it changes nothing.
                let stop = "Stop asking to save this passphrase?";
                show(pinentry, stop, b"_Stop asking", b"_Ask again").await?;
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
        "Delete the old copy of {what}?\nThis window once saved it in your {place}, where other \
         programs may read it. pinentry-bio now keeps its own protected copy."
    );
    show(pinentry, &text, b"_Delete", b"_Keep").await?;
    Ok(confirm(pinentry).await? == Answer::Ok)
}

fn passphrase_of(key: Option<&str>) -> String {
    key.map_or_else(
        || "this passphrase".into(),
        |key| format!("the passphrase for {key}"),
    )
}

/// Our own errors go to a log that nobody sees.
pub async fn tell_not_saved(pinentry: &mut Pinentry) -> Result<()> {
    let text = "Couldn't save your passphrase.\nTo find out why, run: pinentry-bio --check";
    show(pinentry, text, b"_OK", b"_Cancel").await?;
    timeout(LIMIT + GRACE, command(pinentry, b"MESSAGE\n"))
        .await
        .context("no answer")??;
    Ok(())
}

/// Sets up a question with two buttons.
async fn show(pinentry: &mut Pinentry, text: &str, ok: &[u8], cancel: &[u8]) -> Result<()> {
    let flavor = flavor(pinentry).await?;
    let reset = command(pinentry, b"RESET\n").await?.0 == 0;
    ensure!(reset, "normal pinentry cannot be reset");
    let limit = format!("SETTIMEOUT {}\n", LIMIT.as_secs());
    command(pinentry, limit.as_bytes()).await?;
    command(pinentry, b"SETTITLE pinentry-bio\n").await?;
    let mut line = b"SETDESC ".to_vec();
    assuan::escape_into(text.as_bytes(), &mut line);
    line.push(b'\n');
    let shown = command(pinentry, &line).await?.0 == 0;
    ensure!(shown, "normal pinentry refused our question");
    command(pinentry, &button(&flavor, b"SETOK ", ok)).await?;
    command(pinentry, &button(&flavor, b"SETCANCEL ", cancel)).await?;
    Ok(())
}

/// Returns false if normal pinentry has none.
async fn add_third_button(pinentry: &mut Pinentry, label: &[u8]) -> Result<bool> {
    let flavor = flavor(pinentry).await?;
    // GNOME's pinentry ignores the third button. So does `pinentry-w32`, which comes with GnuPG
    // and Git for Windows, and it answers "Not now" like others answer the third button.
    if flavor == W32 || flavor.starts_with(b"gnome3") {
        return Ok(false);
    }
    let line = button(&flavor, b"SETNOTOK ", label);
    Ok(command(pinentry, &line).await?.0 == 0)
}

async fn flavor(pinentry: &mut Pinentry) -> Result<Vec<u8>> {
    Ok(command(pinentry, b"GETINFO flavor\n").await?.1)
}

/// The command that names a button. `_` marks a shortcut key, but some would show it.
fn button(flavor: &[u8], command: &[u8], label: &[u8]) -> Vec<u8> {
    let mut line = [command, label, b"\n"].concat();
    line.retain(|byte| *byte != b'_' || !(flavor == W32 || cfg!(target_os = "macos")));
    line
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
