use super::fprintd;
use crate::commands::Report;
use anyhow::{Context as _, Result, ensure};
use std::{collections::HashMap, time::Duration};
use zbus::Variant;

const ACTION: &str = "io.github.mnalmahmud.pinentry-bio.unlock";
const ALLOW_DIALOG: u32 = 1;

struct Answer {
    approved: bool,
    /// Approval needs a dialog, but none was shown.
    needs_dialog: bool,
}

/// Polkit, or the fingerprint reader if Polkit has no dialog program. `limit` is only shown.
pub async fn ask(limit: Duration) -> Result<bool> {
    ensure!(has_display(), "no display to ask on");
    let answer = authorize(true).await?;
    if !answer.needs_dialog {
        return Ok(answer.approved);
    }
    let verified = fprintd::verify(limit).await;
    verified.context("Polkit has no dialog program, and the fingerprint reader cannot be used")
}

fn has_display() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    set("DISPLAY") || set("WAYLAND_DISPLAY")
}

/// For `--check`. Asks nobody.
pub async fn check(report: &mut Report) {
    report.add("approval", describe().await);
    if !has_display() {
        report.note(
            "approval",
            "there is no display here, and without one your normal pinentry opens",
        );
    }
    match fprintd::describe().await {
        Ok(text) => report.add("fingerprint", Ok(text)),
        Err(error) => report.note(
            "fingerprint",
            &format!(
                "the reader cannot be asked directly ({})",
                error.root_cause()
            ),
        ),
    }
}

async fn describe() -> Result<&'static str> {
    let answer = authorize(false).await?;
    ensure!(
        !answer.approved,
        "a Polkit rule on this computer approves every use without asking"
    );
    ensure!(
        answer.needs_dialog,
        "a Polkit rule on this computer never lets you approve"
    );
    Ok("Polkit will ask you, if your desktop runs its dialog program")
}

/// Dropping this future closes our connection, and Polkit then closes its dialog.
async fn authorize(allow_dialog: bool) -> Result<Answer> {
    let bus = crate::bus::system().await?;
    let name = bus.unique_name().context("no bus name")?.to_string();
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(name))]),
    );
    let details = HashMap::<&str, &str>::new();
    let flags = if allow_dialog { ALLOW_DIALOG } else { 0 };
    let reply = bus
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, ACTION, details, flags, ""),
        )
        .await
        .context("Polkit or its pinentry-bio policy is missing")?;
    let body = reply.body();
    let (approved, needs_dialog, _): (bool, bool, HashMap<String, String>) = body.deserialize()?;
    Ok(Answer {
        approved,
        needs_dialog,
    })
}
