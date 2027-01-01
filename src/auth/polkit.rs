use super::{NotApproved, Rule, fprintd, request::Request, screen::Screen};
use crate::report::{Report, counted};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use std::{collections::HashMap, time::Duration};
use zbus::Variant;

const ACTION: &str = "io.github.mnalmahmud.pinentry-bio.unlock";
const NOT_LISTED: &str = "org.freedesktop.PolicyKit1.Error.NotAuthorized";
const ALLOW_DIALOG: u32 = 1;
const LOCKED: &str = "the screen is locked";

struct Answer {
    approved: bool,
    /// Polkit showed our text, or would.
    may_say_what: bool,
    /// Approval needs a dialog, but none was shown.
    needs_dialog: bool,
}

/// Any error means no, also because the screen is locked.
pub async fn ask(request: &Request<'_>, rule: Rule, limit: Duration) -> Result<()> {
    let asking = async {
        let screen = Screen::find().await;
        ensure!(!screen.is_locked().await, LOCKED);
        tokio::select! {
            () = screen.locked() => bail!(LOCKED),
            answer = ask_unlocked(request, rule, limit) => answer,
        }
    };
    let answer = tokio::time::timeout(limit, asking).await;
    ensure!(answer.unwrap_or(Ok(false))?, NotApproved);
    Ok(())
}

/// Polkit, or the fingerprint reader if Polkit has no dialog program, or if its dialog must not
/// be used because it accepts the password too. `limit` is only shown.
async fn ask_unlocked(request: &Request<'_>, rule: Rule, limit: Duration) -> Result<bool> {
    ensure!(has_display(), "no display to ask on");
    let request = request.to_string();
    let why = if rule == Rule::Finger {
        "only a fingerprint may approve this"
    } else {
        would_ask(&request).await?;
        let answer = authorize(&request, true).await?;
        if !answer.needs_dialog {
            return Ok(answer.approved);
        }
        "Polkit has no dialog program, and the fingerprint reader can't be used"
    };
    fprintd::ask(&request, limit).await.context(why)
}

/// An error if Polkit would decide by itself. If it approved, every program could get the
/// passphrase without anybody noticing.
async fn would_ask(request: &str) -> Result<Answer> {
    let answer = authorize(request, false).await?;
    ensure!(
        !answer.approved,
        "a Polkit rule on this computer approves every use without asking"
    );
    ensure!(
        answer.needs_dialog,
        "a Polkit rule on this computer always refuses"
    );
    Ok(answer)
}

fn has_display() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    set("DISPLAY") || set("WAYLAND_DISPLAY")
}

/// For `--check`. Asks nobody.
pub async fn check(report: &mut Report, fingerprint_only: bool) {
    let (broken, approval) = if fingerprint_only {
        let works = fprintd::can_ask().await;
        let works = works.map(|()| "Only your fingerprint can approve");
        ("`fingerprint_only` can't work", works)
    } else {
        ("Can't ask for your approval", describe(report).await)
    };
    let can_ask = approval.is_ok();
    report.add(broken, approval);
    if !has_display() {
        report.note("No screen here, so you'll type passphrases as usual");
    }
    match fprintd::check().await {
        Ok(0) => report.note("Fingerprint reader found, but you haven't added a finger yet"),
        Ok(count) => {
            let fingers = counted(count, "finger");
            report.works(&format!("Fingerprint reader found, with {fingers} added"));
        }
        Err(error) => {
            crate::log!(Debug, "fingerprint reader: {error:#}");
            if can_ask {
                report.note("No fingerprint reader found");
            }
        }
    }
}

async fn describe(report: &Report) -> Result<&'static str> {
    let answer = tokio::time::timeout(crate::bus::CALL_LIMIT, would_ask("a test"))
        .await
        .context("Polkit did not answer")??;
    if !answer.may_say_what {
        report.note("To see which program wants which key, install pinentry-bio again");
    }
    Ok("Your system can ask for your approval")
}

/// Dropping this future closes our connection, and Polkit then closes its dialog.
async fn authorize(request: &str, allow_dialog: bool) -> Result<Answer> {
    let bus = crate::bus::system().await?;
    let name = bus.unique_name().context("no bus name")?.to_string();
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(name))]),
    );
    let flags = if allow_dialog { ALLOW_DIALOG } else { 0 };
    let ask = async |details: HashMap<&str, &str>| {
        bus.call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(&subject, ACTION, details, flags, ""),
        )
        .await
    };
    // Polkit fills in `$(...)` once, so the request itself can contain it.
    let details = HashMap::from([("polkit.message", "$(request)"), ("request", request)]);
    let mut reply = ask(details).await;
    // Only users that install.sh listed in the policy may set the text.
    let refused =
        matches!(&reply, Err(zbus::Error::MethodError(error, ..)) if error.as_str() == NOT_LISTED);
    if refused {
        reply = ask(HashMap::new()).await;
    }
    let reply = reply.map_err(|error| {
        crate::log!(Debug, "Polkit: {error}");
        anyhow!(
            "Polkit isn't running or pinentry-bio isn't fully installed. Install Polkit, then \
             install pinentry-bio again."
        )
    })?;
    let body = reply.body();
    let (approved, needs_dialog, _): (bool, bool, HashMap<String, String>) = body.deserialize()?;
    Ok(Answer {
        approved,
        may_say_what: !refused,
        needs_dialog,
    })
}
