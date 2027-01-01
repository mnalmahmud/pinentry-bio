//! macOS keeps entries in the login Keychain. It hands an item only to the program that
//! made it, and asks the user before any other program may read it. What is in them is
//! encrypted, and only the Mac's security chip can open it. `keychain.swift` has the calls.
use super::{
    Which, entry_file, in_thread, is_storable,
    old::finger,
    old_copies,
    unix::{Folder, check_private, served_user},
};
use crate::{
    auth::{Outcome, Rule, local_authentication, request::Request},
    key::KeyIdentifier,
    privilege::Privilege,
    report::{CANNOT_SAVE, Report, counted},
    secret::Secret,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use nix::{
    fcntl::{OFlag, open},
    libc,
    sys::stat::Mode,
};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt as _,
    ptr,
    time::Duration,
};
use zeroize::Zeroizing;

/// Also the name that the user sees in Keychain Access.
const SERVICE: &CStr = c"pinentry-bio";
/// Under which pinentry-mac saves passphrases itself.
const OLD_SERVICE: &CStr = c"GnuPG";
/// macOS may ask for the Keychain's password, or about an upgraded program.
const LIMIT: Duration = Duration::from_secs(60);
/// For the chip's dialog to close when time is up.
const GRACE: Duration = Duration::from_secs(5);
/// From Swift: there is no such item.
const MISSING: isize = -4;
/// Enough for the names of 16,000 entries, or for anything about one of them.
const SIZES: (usize, usize) = (1 << 20, 16 * 1024);

unsafe extern "C" {
    fn pinentry_bio_keychain(
        action: i32,
        service: *const c_char,
        name: *const c_char,
        entry: *const c_void,
        entry_size: isize,
        out: *mut c_void,
        out_size: isize,
    ) -> isize;
}

// Not in Swift, which warns that they are old. There is nothing newer for this Keychain.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainGetStatus(keychain: *const c_void, status: *mut u32) -> i32;
    fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
}

#[derive(Clone, Copy)]
#[repr(i32)]
enum Action {
    Names = 0,
    Read = 1,
    Add = 2,
    Delete = 3,
}

pub struct Store {
    /// Only for names, "never" markers and what is known of the fingers.
    pub(super) folder: Folder,
}

impl Store {
    /// macOS keeps entries apart itself and needs no group.
    pub fn open(privilege: Privilege) -> Result<Self> {
        privilege.give_up();
        let user = served_user()?;
        ensure!(
            is_hardened(),
            "pinentry-bio isn't fully installed. Install it again."
        );
        let path = user.home.join("Library/Application Support/pinentry-bio");
        let shown = path.display().to_string();
        let mut builder = DirBuilder::new();
        let made = builder.recursive(true).mode(0o700).create(&path);
        made.with_context(|| format!("it can't create {shown}"))?;
        let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let folder =
            open(&path, flags, Mode::empty()).with_context(|| format!("it can't open {shown}"))?;
        check_private(&folder, &shown)?;
        Ok(Self {
            folder: Folder(folder),
        })
    }

    /// For `--check`.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "as on other systems"
    )]
    pub async fn report(&self, report: &mut Report, rule: Rule) {
        report.add(CANNOT_SAVE, self.describe());
        report.works("Only this Mac's security chip can open your saved passphrases");
        if local_authentication::resists_quantum_computers() {
            report.works("New ones are also protected from future quantum computers");
        }
        if rule == Rule::Finger
            && let Ok(names) = self.names()
        {
            let entries = names.iter().filter(|name| !name.contains('.'));
            let with_password = entries.filter(|name| !names.contains(&format!("{name}.finger")));
            if let count @ 1.. = with_password.count() {
                report.note(&format!(
                    "Your login password still opens {}, from before `fingerprint_only`. To \
                     change that, use --forget and save again.",
                    counted(count, "saved passphrase")
                ));
            }
        }
        if let Ok(old @ [_, ..]) = items(OLD_SERVICE, None).as_deref() {
            old_copies(report, old.len(), "Keychain");
        }
    }

    fn describe(&self) -> Result<String> {
        let mut state = 0;
        // SAFETY: no Keychain means the default one, and only `state` is written to.
        let status = unsafe { SecKeychainGetStatus(ptr::null(), &raw mut state) };
        ensure!(
            status == 0_i32,
            "there is no login Keychain (error {status})"
        );
        let names = self.names().context("the login Keychain can't be used")?;
        let count = names.iter().filter(|name| !name.contains('.')).count();
        let saved = counted(count, "saved passphrase");
        Ok(format!("Your login Keychain works, with {saved}"))
    }

    /// Asks nobody, even when the Keychain is locked.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub fn contains(&self, id: &KeyIdentifier) -> bool {
        items(SERVICE, Some(&entry_file(id))).is_ok_and(|names| !names.is_empty())
    }

    /// This is what asks the person, by the rule that the chip knows. An error means "not now": the entry may still be fine.
    pub async fn load(
        &self,
        id: &KeyIdentifier,
        request: &Request<'_>,
        _: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        let name = entry_file(id);
        // The chip would refuse, but not say that this is why.
        if let Ok(before) = self.folder.read(&finger(id))
            && local_authentication::fingers()? != **before
        {
            return Ok(Outcome::Unreadable(anyhow!("your fingerprints changed")));
        }
        // macOS puts "pinentry-bio is trying to" before it.
        let reason = format!(
            "{} for {}{}",
            request.purpose,
            request.asker,
            request.branch_and_message()
        );
        let found = with_dialog({
            let name = name.clone();
            move || keychain(Action::Read, SERVICE, Some(&name), &[])
        });
        let Some(entry) = found.await? else {
            return Ok(Outcome::Unreadable(anyhow!("it is gone from the Keychain")));
        };
        let opened = in_thread(limit + GRACE, move || {
            local_authentication::ask_to_open(&name, &entry, &reason, limit)
        });
        Ok(match opened.await.context("macOS gave no answer")?? {
            Outcome::Secret(text) if !is_storable(&text) => {
                Outcome::Unreadable(anyhow!("it is not a passphrase we saved"))
            }
            outcome @ (Outcome::Secret(_) | Outcome::Unreadable(_)) => outcome,
        })
    }

    /// Whether pinentry-mac saved this key's passphrase itself. Asks nobody.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "as on other systems"
    )]
    pub async fn has_old(&self, id: &KeyIdentifier) -> Result<bool> {
        // pinentry-mac leaves out what the key is used for.
        id.without_usage().map_or(Ok(false), |name| {
            Ok(!items(OLD_SERVICE, Some(name))?.is_empty())
        })
    }

    /// macOS asks the person whether we may read it.
    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        if !self.has_old(id).await? {
            return Ok(None);
        }
        let name = id.without_usage().unwrap_or_default().to_owned();
        with_dialog(move || {
            let found = keychain(Action::Read, OLD_SERVICE, Some(&name), &[])?;
            let found = found.filter(|passphrase| is_storable(passphrase));
            Ok(found.map(|passphrase| Secret::new(&passphrase)))
        })
        .await
    }

    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        let name = id.without_usage().unwrap_or_default().to_owned();
        with_dialog(move || delete(OLD_SERVICE, &name)).await
    }

    pub(super) async fn save_passphrase(
        &self,
        id: &KeyIdentifier,
        passphrase: &[u8],
        rule: Rule,
    ) -> Result<()> {
        ensure!(is_storable(passphrase), "this passphrase cannot be stored");
        let name = entry_file(id);
        let fingers = (rule == Rule::Finger).then(local_authentication::fingers);
        let fingers = fingers.transpose().context("Touch ID can't be used")?;
        let sealed = local_authentication::seal(&name, passphrase, rule, true);
        let entry = sealed.context("the security chip failed")?;
        with_dialog(move || {
            // Never update an item. Another program may have made it, and could then read
            // what we put in it. If one appears in between, adding ours fails.
            delete(SERVICE, &name)?;
            let added = keychain(Action::Add, SERVICE, Some(&name), &entry);
            let added = added.context("the Keychain did not save it")?;
            added.map(drop).context("the Keychain did not save it")
        })
        .await?;
        // Only a hint here: the chip knows its rule. Update after saving so a failed save
        // does not disturb an existing entry's hint.
        if let Some(fingers) = fingers {
            self.folder.write(&finger(id), &fingers)?;
        } else {
            self.folder.remove(&[finger(id)])?;
        }
        Ok(())
    }

    /// Keeps a "never" marker, and never shows a dialog.
    pub async fn delete(&self, id: &KeyIdentifier) -> Result<()> {
        self.folder.remove(&[finger(id)])?;
        let name = entry_file(id);
        with_dialog(move || {
            allow_dialogs(false)?;
            let deleted = delete(SERVICE, &name);
            let allowed = allow_dialogs(true); // whether or not that worked
            deleted.and(allowed)
        })
        .await
    }

    pub fn names(&self) -> Result<Vec<String>> {
        Ok([self.folder.files()?, items(SERVICE, None)?].concat())
    }

    pub async fn forget(&self, which: &Which) -> Result<bool> {
        let (markers, entries): (Vec<_>, Vec<_>) = self
            .files_of(which)?
            .into_iter()
            .partition(|name| name.contains('.'));
        with_dialog(move || entries.iter().try_for_each(|name| delete(SERVICE, name))).await?;
        self.folder.remove(&markers)?;
        Ok(true)
    }
}

/// The names of all entries, or only this one if it exists. Does not read them.
fn items(service: &CStr, only: Option<&str>) -> Result<Vec<String>> {
    let found = keychain(Action::Names, service, only, &[])?;
    let names = found
        .iter()
        .flat_map(|names| names.split(|byte| *byte == 0));
    // We make none without a name.
    Ok(names
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect())
}

fn delete(service: &CStr, name: &str) -> Result<()> {
    keychain(Action::Delete, service, Some(name), &[])
        .context("cannot delete from the Keychain")?;
    Ok(())
}

/// What the Keychain answers, or nothing if there is no such item.
fn keychain(
    action: Action,
    service: &CStr,
    name: Option<&str>,
    entry: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let name = name.map(CString::new).transpose()?;
    let room = if name.is_none() { SIZES.0 } else { SIZES.1 };
    let mut out = Zeroizing::new(vec![0; room]);
    // SAFETY: the texts end with a zero, the other pointers are valid for the size after them,
    // and only `out` is written to.
    let size = unsafe {
        pinentry_bio_keychain(
            action as i32,
            service.as_ptr(),
            name.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
            entry.as_ptr().cast(),
            entry.len().cast_signed(),
            out.as_mut_ptr().cast(),
            room.cast_signed(),
        )
    };
    if size == MISSING {
        return Ok(None);
    }
    let size = local_authentication::result(&out, size)?.len();
    out.truncate(size);
    Ok(Some(out))
}

/// For the whole program.
fn allow_dialogs(allowed: bool) -> Result<()> {
    // SAFETY: it only takes a number.
    let status = unsafe { SecKeychainSetUserInteractionAllowed(allowed.into()) };
    ensure!(status == 0_i32, "the Keychain gave error {status}");
    Ok(())
}

async fn with_dialog<T: Send + 'static>(
    action: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let answer = in_thread(LIMIT, action).await;
    answer.context("nobody answered the Keychain's dialog")?
}

/// By the chip, whoever reads the Keychain.
pub const fn is_protected() -> bool {
    true
}

/// Whether we are signed so that macOS lets no other code and no debugger into us.
fn is_hardened() -> bool {
    const CS_OPS_STATUS: libc::c_uint = 0;
    const CS_VALID: u32 = 0x1;
    const CS_GET_TASK_ALLOW: u32 = 0x4;
    const CS_RUNTIME: u32 = 0x1_0000;
    unsafe extern "C" {
        // From <sys/codesign.h>, in the system library.
        fn csops(
            pid: libc::pid_t,
            operation: libc::c_uint,
            result: *mut c_void,
            size: libc::size_t,
        ) -> libc::c_int;
    }
    let mut flags = 0_u32;
    // SAFETY: this operation writes one u32, which is the size we give.
    let status = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_STATUS,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    status == 0
        && flags & CS_VALID != 0
        && flags & CS_RUNTIME != 0
        && flags & CS_GET_TASK_ALLOW == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NotApproved;

    fn key(text: &str) -> Result<KeyIdentifier> {
        KeyIdentifier::parse(text.as_bytes()).context("no identifier")
    }

    /// Uses the real login Keychain. Our own items cause no dialog.
    #[tokio::test]
    async fn keychain_round_trip() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = Store {
            folder: Folder(std::fs::File::open(folder.path())?.into()),
        };
        let id = format!("test/{}", std::process::id());
        let id = &key(&id)?;
        let asker = crate::auth::request::Asker::default();
        let request = Request::new(&asker, None);
        let load = || store.load(id, &request, Rule::AnyWay, Duration::from_secs(1));
        assert!(!store.contains(id));
        assert!(matches!(load().await?, Outcome::Unreadable(_)));
        store.delete(id).await?;
        for text in [&b"first"[..], b"p\xc3\xa4ss %\n", &[b'x'; 255]] {
            store.save_passphrase(id, text, Rule::Nobody).await?;
            let loaded = load().await?;
            assert!(matches!(loaded, Outcome::Secret(found) if found[..] == *text));
        }
        assert!(store.contains(id) && !store.contains(&key("test/other")?));
        assert_eq!(items(SERVICE, Some(&entry_file(id)))?.len(), 1);
        assert!(store.names()?.contains(&entry_file(id)));
        assert!(
            store
                .save_passphrase(id, &[b'x'; 256], Rule::Nobody)
                .await
                .is_err()
        );
        // As it is really used. Nobody approves here, so the dialog closes after a second.
        store.save_passphrase(id, b"guarded", Rule::AnyWay).await?;
        assert!(load().await.is_err_and(|error| error.is::<NotApproved>()));
        store.delete(id).await?;
        assert!(!store.contains(id));
        Ok(())
    }

    /// With an item like pinentry-mac's, but our own, so that macOS does not ask.
    #[tokio::test]
    async fn finds_what_pinentry_mac_saved() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = Store {
            folder: Folder(std::fs::File::open(folder.path())?.into()),
        };
        let name = format!("test{}", std::process::id());
        let gpg = &key(&format!("n/{name}"))?;
        keychain(Action::Add, OLD_SERVICE, Some(&name), b"right")?;
        let found = store.load_old(gpg).await?;
        assert!(found.is_some_and(|found| found[..] == *b"right"));
        store.delete_old(gpg).await?;
        assert!(!store.has_old(gpg).await?);

        // One that another program made without a name is none of ours.
        let service = c"pinentry-bio-test";
        keychain(Action::Add, service, None, b"x")?;
        let names = items(service, None);
        keychain(Action::Delete, service, None, &[])?;
        assert_eq!(names?, Vec::<String>::new());
        Ok(())
    }

    /// As it is really used. Nobody approves here, so the dialog closes after a second.
    #[test]
    fn the_chip_opens_nothing_without_approval() -> Result<()> {
        let second = Duration::from_secs(1);
        let guarded = local_authentication::seal("name", b"secret", Rule::AnyWay, true)?;
        assert!(!guarded.windows(6).any(|part| part == b"secret"));
        let answer = local_authentication::ask_to_open("name", &guarded, "test", second);
        assert!(answer.is_err_and(|error| error.is::<NotApproved>()));

        let open =
            |name, bytes: &[u8]| local_authentication::ask_to_open(name, bytes, "test", second);
        // The second is how older versions of macOS and pinentry-bio saved.
        for quantum in [true, false] {
            let entry = local_authentication::seal("name", b"secret", Rule::Nobody, quantum)?;
            assert!(
                matches!(open("name", &entry)?, Outcome::Secret(text) if text[..] == *b"secret")
            );
            assert!(matches!(open("other", &entry)?, Outcome::Unreadable(_)));
            for size in 0..entry.len() {
                let part = entry.get(..size).unwrap_or_default();
                assert!(
                    matches!(open("name", part)?, Outcome::Unreadable(_)),
                    "{size}"
                );
            }
        }
        Ok(())
    }
}
