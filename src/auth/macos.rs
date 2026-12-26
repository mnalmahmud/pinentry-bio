//! macOS's own dialog: Touch ID or an Apple Watch, otherwise the account password.
use crate::commands::Report;
use anyhow::{Context as _, Result, anyhow};
use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, ns_string};
use objc2_local_authentication::{LAContext, LAError, LAPolicy};
use std::{
    sync::mpsc::{Sender, channel},
    thread,
    time::Duration,
};
use tokio::sync::oneshot;

type Answer = Result<bool, String>;

/// Closes the dialog when dropped, for example when time is up.
struct Closer(Sender<Answer>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.send(Ok(false));
    }
}

/// `Ok(false)` means denied or cancelled.
pub async fn ask(_: Duration) -> Result<bool> {
    let (sender, first) = channel();
    let (done, answer) = oneshot::channel();
    let _closer = Closer(sender.clone());
    // One thread owns the dialog, because Apple does not say that it may move.
    thread::spawn(move || {
        // SAFETY: nothing is required of us here.
        let dialog = unsafe { LAContext::new() };
        let reply = RcBlock::new(move |approved: Bool, error: *mut NSError| {
            // SAFETY: null, or an error that lives until we return.
            let _ = sender.send(match unsafe { error.as_ref() } {
                _ if approved.as_bool() => Ok(true),
                Some(error) if !is_refusal(error) => Err(error.localizedDescription().to_string()),
                _ => Ok(false),
            });
        });
        // SAFETY: `dialog` stays until there is an answer, and the block may run on any
        // thread, because a `Sender` may.
        unsafe {
            dialog.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthentication,
                ns_string!("return a saved GnuPG passphrase"),
                &reply,
            );
        }
        if let Ok(received) = first.recv() {
            let _ = done.send(received);
        }
        // SAFETY: allowed at any time, also after an answer.
        unsafe { dialog.invalidate() };
    });
    let answer = answer.await.context("macOS gave no answer")?;
    answer.map_err(|why| anyhow!("macOS cannot ask for approval: {why}"))
}

fn is_refusal(error: &NSError) -> bool {
    [
        LAError::AuthenticationFailed,
        LAError::UserCancel,
        LAError::UserFallback,
        LAError::SystemCancel,
        LAError::AppCancel,
    ]
    .contains(&LAError(error.code()))
}

/// For `--check`. Asks nobody.
#[allow(clippy::unused_async, reason = "as on other systems")]
pub async fn check(report: &mut Report) {
    report.add("approval", describe());
}

fn describe() -> Result<&'static str> {
    // SAFETY: nothing is required of us here.
    let context = unsafe { LAContext::new() };
    // SAFETY: as above.
    let can = |policy| unsafe { context.canEvaluatePolicy_error(policy) };
    can(LAPolicy::DeviceOwnerAuthentication)
        .map_err(|error| anyhow!("macOS cannot ask you: {}", error.localizedDescription()))?;
    Ok(
        if can(LAPolicy::DeviceOwnerAuthenticationWithBiometrics).is_ok() {
            "macOS will ask for Touch ID or your account password"
        } else {
            "macOS will ask for your account password"
        },
    )
}
