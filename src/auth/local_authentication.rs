//! macOS's own dialog: Touch ID or the account password. The Mac's security chip shows it, and
//! only then opens an entry. So as with Windows Hello, whatever is saved stays closed without
//! approval, whoever has it. `local_authentication.swift` talks to the chip.
use super::request::over_ssh;
use crate::{report::Report, secret::Secret};
use anyhow::{Result, anyhow, bail};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    time::Duration,
};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn pinentry_bio_seal(
        name: *const c_void,
        name_size: isize,
        text: *const c_void,
        text_size: isize,
        approval: i32,
        quantum: bool,
        out: *mut c_void,
        out_size: isize,
    ) -> isize;
    fn pinentry_bio_open(
        name: *const c_void,
        name_size: isize,
        entry: *const c_void,
        entry_size: isize,
        reason: *const c_char,
        seconds: f64,
        out: *mut c_void,
        out_size: isize,
    ) -> isize;
    fn pinentry_bio_fingers(out: *mut c_void, out_size: isize) -> isize;
    fn pinentry_bio_can_ask(out: *mut c_void, out_size: isize) -> isize;
}

const REFUSED: isize = -1;
const FAILED: isize = -2;

/// More than an entry, a passphrase or the text of an error needs.
const SIZE: isize = 16 * 1024;
/// How an entry starts that a quantum computer should not open either.
const QUANTUM_MARK: u8 = 0xff;

/// Who has to approve before the chip opens an entry. It never forgets that.
#[derive(Clone, Copy)]
#[repr(i32)]
pub enum Rule {
    /// Only for tests and `--check`.
    Nobody = 0,
    AnyWay = 1,
    /// Those added now. Another finger, or one less, and it opens never again.
    Finger = 2,
}

pub enum Answer {
    Opened(Secret),
    Refused,
    /// Damaged, or made by the chip of another Mac.
    Unreadable(anyhow::Error),
}

/// Encrypts it so that only this Mac's chip can open it. Asks nobody. Before macOS 26, `quantum`
/// changes nothing.
pub fn seal(name: &str, passphrase: &[u8], rule: Rule, quantum: bool) -> Result<Vec<u8>> {
    let mut out = buffer();
    // SAFETY: every pointer is valid for the size after it, and only `out` is written to.
    let size = unsafe {
        pinentry_bio_seal(
            name.as_ptr().cast(),
            name.len().cast_signed(),
            passphrase.as_ptr().cast(),
            passphrase.len().cast_signed(),
            rule as i32,
            quantum,
            out.as_mut_ptr().cast(),
            SIZE,
        )
    };
    result(&out, size).map(<[u8]>::to_vec)
}

/// Whether new entries have the second protection, for `--check`. Asks nobody.
pub fn resists_quantum_computers() -> bool {
    seal("", b"test", Rule::Nobody, true).is_ok_and(|entry| entry.first() == Some(&QUANTUM_MARK))
}

/// Asks the person, which blocks this thread. An error means "not now".
pub fn ask_to_open(name: &str, entry: &[u8], reason: &str, limit: Duration) -> Result<Answer> {
    let reason = CString::new(reason)?;
    let mut out = buffer();
    // SAFETY: as above, and `reason` ends with a zero.
    let size = unsafe {
        pinentry_bio_open(
            name.as_ptr().cast(),
            name.len().cast_signed(),
            entry.as_ptr().cast(),
            entry.len().cast_signed(),
            reason.as_ptr(),
            limit.as_secs_f64(),
            out.as_mut_ptr().cast(),
            SIZE,
        )
    };
    match (size, result(&out, size)) {
        (REFUSED, _) => Ok(Answer::Refused),
        (FAILED, Err(error)) => Err(error),
        (_, Err(error)) => Ok(Answer::Unreadable(error)),
        (_, Ok(passphrase)) => Ok(Answer::Opened(Secret::new(passphrase))),
    }
}

/// Which fingers Touch ID knows, in a form that only says whether they changed. Asks nobody.
pub fn fingers() -> Result<Vec<u8>> {
    let mut out = buffer();
    // SAFETY: as above.
    let size = unsafe { pinentry_bio_fingers(out.as_mut_ptr().cast(), SIZE) };
    result(&out, size).map(<[u8]>::to_vec)
}

/// For `--check`. Asks nobody.
#[allow(clippy::unused_async, reason = "as on other systems")]
pub async fn check(report: &mut Report, fingerprint_only: bool) {
    report.add("macOS can't ask you", describe());
    if fingerprint_only {
        let works = fingers().map(|_| "New passphrases will only open with Touch ID");
        report.add("`fingerprint_only` can't work", works);
    }
    if over_ssh() {
        report.note("You're connected over SSH, so you'll type passphrases as usual");
    }
}

fn describe() -> Result<&'static str> {
    let mut out = buffer();
    // SAFETY: as above.
    let answer = unsafe { pinentry_bio_can_ask(out.as_mut_ptr().cast(), SIZE) };
    result(&out, answer)?;
    Ok(if answer == 1 {
        "macOS can ask for Touch ID or your account password"
    } else {
        "macOS can ask for your account password"
    })
}

fn buffer() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(vec![0; SIZE.unsigned_abs()])
}

/// What Swift wrote: that many bytes, or after a negative number why it failed.
pub fn result(out: &[u8], size: isize) -> Result<&[u8]> {
    if let Ok(size) = usize::try_from(size) {
        return out.get(..size).ok_or_else(|| anyhow!("impossible size"));
    }
    bail!("{}", CStr::from_bytes_until_nul(out)?.to_string_lossy())
}
