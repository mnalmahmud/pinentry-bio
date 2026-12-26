//! "Save this passphrase?", asked through the normal pinentry already running.
use super::{Native, assuan};
use anyhow::{Context as _, Result, bail};
use std::time::Duration;
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(60);
/// For normal pinentry to notice that time is up.
const GRACE: Duration = Duration::from_secs(5);
const APPROVAL: &str = if cfg!(windows) {
    "Windows Hello: your fingerprint, face or PIN"
} else {
    "your fingerprint or login password"
};
const CANCELED: u32 = 99;
const NOT_CONFIRMED: u32 = 114;

#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    Save,
    NotNow,
    Never,
}

pub async fn ask(native: &mut Native, key: Option<&str>) -> Result<Choice> {
    let flavor = command(native, b"GETINFO flavor\n").await?.1;
    let what = key.map_or_else(
        || "this passphrase".into(),
        |key| format!("the passphrase for {key}").replace('%', "%25"),
    );
    let text = format!("SETDESC Save {what}?%0ANext time, you can use {APPROVAL}.\n");
    let text = text.as_bytes();
    // GNOME's pinentry ignores the third button.
    if flavor.starts_with(b"gnome3")
        || !show(native, text, b"_Save", b"Not _now", Some(b"Ne_ver")).await?
    {
        show(native, text, b"_Save", b"_Don't save", None).await?;
        return match confirm(native).await? {
            Answer::Ok => Ok(Choice::Save),
            Answer::TimedOut => Ok(Choice::NotNow),
            Answer::Cancel | Answer::Third => {
                let again = b"SETDESC Ask again next time?\n";
                show(
                    native,
                    again,
                    b"_Never for this key",
                    b"_Ask next time",
                    None,
                )
                .await?;
                Ok(match confirm(native).await? {
                    Answer::Ok => Choice::Never,
                    Answer::Cancel | Answer::Third | Answer::TimedOut => Choice::NotNow,
                })
            }
        };
    }
    Ok(match confirm(native).await? {
        Answer::Ok => Choice::Save,
        Answer::Third => Choice::Never,
        Answer::Cancel | Answer::TimedOut => Choice::NotNow,
    })
}

/// Our own errors go to a log that nobody sees.
pub async fn tell_not_saved(native: &mut Native) -> Result<()> {
    let text = b"SETDESC Your passphrase was not saved.%0ATo see why, run: pinentry-bio --check\n";
    show(native, text, b"_OK", b"_Cancel", None).await?;
    timeout(LIMIT + GRACE, command(native, b"MESSAGE\n"))
        .await
        .context("no answer")??;
    Ok(())
}

/// Sets up a question. Returns false if a third button was asked for but refused.
async fn show(
    native: &mut Native,
    text: &[u8],
    ok: &[u8],
    cancel: &[u8],
    third: Option<&[u8]>,
) -> Result<bool> {
    if command(native, b"RESET\n").await?.0 != 0 {
        bail!("normal pinentry cannot be reset");
    }
    let limit = format!("SETTIMEOUT {}\n", LIMIT.as_secs());
    command(native, limit.as_bytes()).await?;
    command(native, b"SETTITLE Save passphrase\n").await?;
    command(native, text).await?;
    command(native, &button(b"SETOK ", ok)).await?;
    command(native, &button(b"SETCANCEL ", cancel)).await?;
    match third {
        Some(third) => Ok(command(native, &button(b"SETNOTOK ", third)).await?.0 == 0),
        None => Ok(true),
    }
}

/// `_` marks a shortcut key, but pinentry-mac would show it.
fn button(command: &[u8], label: &[u8]) -> Vec<u8> {
    let mut line = [command, label, b"\n"].concat();
    line.retain(|byte| *byte != b'_' || cfg!(not(target_os = "macos")));
    line
}

#[derive(PartialEq)]
enum Answer {
    Ok,
    Cancel,
    Third,
    TimedOut,
}

async fn confirm(native: &mut Native) -> Result<Answer> {
    let start = Instant::now();
    let code = timeout(LIMIT + GRACE, command(native, b"CONFIRM\n"))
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
async fn command(native: &mut Native, request: &[u8]) -> Result<(u32, Vec<u8>)> {
    native.send(request).await?;
    let mut data = Vec::new();
    loop {
        let line = native.next().await?.context("normal pinentry exited")?;
        let (word, rest) = assuan::parts(&line);
        match word {
            b"OK" => return Ok((0, data)),
            b"ERR" => {
                let code = rest.split(|b| *b == b' ').next().unwrap_or_default();
                let code = std::str::from_utf8(code).ok().and_then(|c| c.parse().ok());
                return Ok((code.filter(|c| *c != 0).unwrap_or(u32::MAX), data));
            }
            b"D" => data.extend_from_slice(rest),
            b"INQUIRE" => native.send(b"CAN\n").await?,
            _ => {}
        }
    }
}
