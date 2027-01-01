//! The entry file format: see DEVELOPMENT.md.
use super::{MAX_FILE, MAX_PASSPHRASE, ToSave, hash, is_storable};
use crate::{
    auth::Rule,
    key::KeyIdentifier,
    secret::{Secret, fill_with_random, keep_out_of_swap},
};
use anyhow::{Context as _, Result, bail, ensure};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead as _, Payload},
};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"PBIO";
const VERSION: u8 = 2;
/// In place of a protection and a rule, if there is no passphrase.
const NEVER: u8 = 0;
pub const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 24;
/// The length of the passphrase, the passphrase, then zeros. So nobody can see how long it is.
const PADDED_SIZE: usize = 1 + MAX_PASSPHRASE;
const SEALED_SIZE: usize = NONCE_SIZE + PADDED_SIZE + 16;

/// What guards the key that opens a passphrase. Each system only has some of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Protection {
    /// The file has the key as the TPM sealed it.
    Tpm = 1,
    /// The file has the key, and the keyring the encrypted passphrase.
    Keyring = 2,
    /// The file has both. Only our folder keeps other programs out.
    FolderOnly = 3,
    /// Windows Hello makes the key. The file has what Hello needs for that.
    Hello = 4,
    /// The file has the key as the Mac's security chip encrypted it, and the Keychain the
    /// encrypted passphrase.
    Chip = 5,
}

impl Protection {
    const ALL: [Self; 5] = [
        Self::Tpm,
        Self::Keyring,
        Self::FolderOnly,
        Self::Hello,
        Self::Chip,
    ];

    pub const fn keeps_passphrase_elsewhere(self) -> bool {
        matches!(self, Self::Keyring | Self::Chip)
    }

    fn read(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|known| *known as u8 == byte)
    }
}

/// Whose entry this is. The name stops a new account that inherits an old user ID.
pub struct Owner {
    pub uid: u32,
    pub name: String,
}

/// What encrypts one passphrase. Always of the right size.
pub struct EntryKey(Secret);

impl EntryKey {
    /// On Windows, Hello makes them.
    #[cfg(unix)]
    pub fn new() -> Result<Self> {
        Ok(Self(Secret::random(KEY_SIZE)?))
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == KEY_SIZE, "damaged entry");
        Ok(Self(Secret::new(bytes)))
    }
}

impl std::ops::Deref for EntryKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// The key as the file has it: see `Protection`. Its own type, because nothing encrypts it once
/// more: a passphrase in its place must not compile.
pub struct GuardedKey(Secret);

impl GuardedKey {
    /// For when something else keeps other programs out.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub fn plain(key: &EntryKey) -> Self {
        Self(Secret::new(key))
    }

    /// From the TPM, the Mac's chip, Windows Hello or a file.
    pub fn read(bytes: &[u8]) -> Self {
        Self(Secret::new(bytes))
    }
}

impl std::ops::Deref for GuardedKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// What one file says, checked but not decrypted.
pub struct Entry {
    pub id: KeyIdentifier,
    /// For people. Empty if `GnuPG` gave none.
    pub name: String,
    /// See `ToSave`.
    pub taken: bool,
    /// Nothing if the person chose never to save one.
    pub sealed: Option<Sealed>,
}

pub struct Sealed {
    pub protection: Protection,
    pub rule: Rule,
    pub guarded_key: GuardedKey,
    /// Encrypted. Empty if it is elsewhere.
    pub passphrase: Vec<u8>,
    /// How the file starts. The passphrase only opens together with exactly this.
    header: Secret,
}

impl Entry {
    pub fn to_file(&self, owner: &Owner) -> Result<Zeroizing<Vec<u8>>> {
        let mut file = match &self.sealed {
            Some(sealed) => {
                let mut file = buffer();
                file.extend_from_slice(&sealed.header);
                file
            }
            None => header(owner, &self.id, [NEVER, NEVER], b"")?,
        };
        let passphrase = self.sealed.as_ref().map(|sealed| &*sealed.passphrase);
        add_field(&mut file, passphrase.unwrap_or_default())?;
        add_field(&mut file, self.name.as_bytes())?;
        file.push(self.taken.into());
        Ok(file)
    }

    pub fn from_file(owner: &Owner, file: &[u8]) -> Result<Self> {
        ensure!(file.len() <= MAX_FILE, "entry too large");
        let mut rest = file;
        ensure!(take(&mut rest, MAGIC.len())? == MAGIC, "not an entry");
        ensure!(take(&mut rest, 1)? == [VERSION], "unknown entry version");
        let guard = match take(&mut rest, 2)? {
            [NEVER, NEVER] => None,
            [protection, rule] => Some((
                Protection::read(*protection).context("unknown protection")?,
                match rule {
                    1 => Rule::AnyWay,
                    2 => Rule::Finger,
                    _ => bail!("unknown approval rule"),
                },
            )),
            _ => bail!("damaged entry"),
        };
        ensure!(
            take(&mut rest, 4)? == owner.uid.to_be_bytes()
                && field(&mut rest)? == owner.name.as_bytes(),
            "entry belongs to another account"
        );
        let id = KeyIdentifier::parse(field(&mut rest)?).context("damaged entry")?;
        let guarded_key = field(&mut rest)?;
        let header = file.strip_suffix(rest).context("damaged entry")?;
        let passphrase = field(&mut rest)?;
        let name = str::from_utf8(field(&mut rest)?)?.to_owned();
        let taken = match rest {
            [0] => false,
            [1] => true,
            _ => bail!("damaged entry"),
        };
        let sealed = match guard {
            None => {
                let is_empty = guarded_key.is_empty() && passphrase.is_empty();
                ensure!(is_empty, "damaged entry");
                None
            }
            Some((protection, rule)) => {
                let is_elsewhere = protection.keeps_passphrase_elsewhere();
                let size = if is_elsewhere { 0 } else { SEALED_SIZE };
                ensure!(passphrase.len() == size, "damaged entry");
                Some(Sealed {
                    protection,
                    rule,
                    guarded_key: GuardedKey::read(guarded_key),
                    passphrase: passphrase.to_vec(),
                    header: Secret::new(header),
                })
            }
        };
        Ok(Self {
            id,
            name,
            taken,
            sealed,
        })
    }
}

impl Sealed {
    pub fn new(
        owner: &Owner,
        new: &ToSave<'_>,
        key: &EntryKey,
        protection: Protection,
        guarded_key: GuardedKey,
    ) -> Result<Self> {
        let mut nonce = [0; NONCE_SIZE];
        fill_with_random(&mut nonce)?;
        Self::with_nonce(owner, new, key, protection, guarded_key, &nonce)
    }

    fn with_nonce(
        owner: &Owner,
        new: &ToSave<'_>,
        key: &EntryKey,
        protection: Protection,
        guarded_key: GuardedKey,
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<Self> {
        ensure!(
            is_storable(new.passphrase),
            "this passphrase cannot be stored"
        );
        let mut padded = Zeroizing::new(Vec::with_capacity(PADDED_SIZE));
        keep_out_of_swap(padded.spare_capacity_mut());
        padded.push(u8::try_from(new.passphrase.len())?);
        padded.extend_from_slice(new.passphrase);
        padded.resize(PADDED_SIZE, 0);
        let rule = if new.rule == Rule::Finger { 2 } else { 1 };
        let header = header(owner, new.id, [protection as u8, rule], &guarded_key)?;
        let payload = Payload {
            msg: &padded,
            aad: &header,
        };
        let encrypted = XChaCha20Poly1305::new_from_slice(key)
            .ok()
            .and_then(|cipher| cipher.encrypt(nonce.into(), payload).ok())
            .context("encryption failed")?;
        Ok(Self {
            protection,
            rule: new.rule,
            guarded_key,
            passphrase: [&nonce[..], &encrypted].concat(),
            header: Secret::new(&header),
        })
    }

    /// `passphrase` is ours, or what the keyring or Keychain had.
    pub fn open(&self, key: &EntryKey, mut passphrase: &[u8]) -> Result<Secret> {
        ensure!(passphrase.len() == SEALED_SIZE, "damaged entry");
        let nonce: &XNonce = take(&mut passphrase, NONCE_SIZE)?.try_into()?;
        let payload = Payload {
            msg: passphrase,
            aad: &self.header,
        };
        let padded = XChaCha20Poly1305::new_from_slice(key)
            .ok()
            .context("damaged entry")?
            .decrypt(nonce, payload)
            .map(Zeroizing::new)
            .ok()
            .context("damaged entry")?;
        let (length, rest) = padded.split_first().context("damaged entry")?;
        let text = rest.get(..usize::from(*length)).context("damaged entry")?;
        ensure!(is_storable(text), "damaged entry");
        Ok(Secret::new(text))
    }

    /// Different each time something is saved. An encrypted passphrase elsewhere has it, to tell
    /// which file it belongs to.
    pub fn version(&self) -> String {
        hash(&self.header)
    }
}

/// Whether the encrypted passphrase is not in this file. Without checking anything else, so also
/// of a former account or version.
pub fn is_elsewhere(file: &[u8]) -> bool {
    let protection = file.get(MAGIC.len() + 1);
    protection
        .and_then(|byte| Protection::read(*byte))
        .is_some_and(Protection::keeps_passphrase_elsewhere)
}

/// Full capacity at once: growing would leave an unwiped copy of the key.
fn buffer() -> Zeroizing<Vec<u8>> {
    let mut file = Zeroizing::new(Vec::with_capacity(MAX_FILE));
    keep_out_of_swap(file.spare_capacity_mut());
    file
}

fn header(
    owner: &Owner,
    id: &KeyIdentifier,
    guard: [u8; 2],
    guarded_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = buffer();
    file.extend_from_slice(MAGIC);
    file.push(VERSION);
    file.extend_from_slice(&guard);
    file.extend_from_slice(&owner.uid.to_be_bytes());
    add_field(&mut file, owner.name.as_bytes())?;
    add_field(&mut file, id.as_str().as_bytes())?;
    add_field(&mut file, guarded_key)?;
    Ok(file)
}

pub fn add_field(file: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    // With room for what has a fixed size.
    ensure!(file.len() + field.len() + 8 < MAX_FILE, "entry too large");
    file.extend_from_slice(&u16::try_from(field.len())?.to_be_bytes());
    file.extend_from_slice(field);
    Ok(())
}

pub fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    let (taken, left) = rest.split_at_checked(count).context("entry cut short")?;
    *rest = left;
    Ok(taken)
}

pub fn field<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (length, after) = rest.split_first_chunk().context("entry cut short")?;
    *rest = after;
    take(rest, usize::from(u16::from_be_bytes(*length)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written once. If this fails, the format changed and old entries are unreadable.
    const SAMPLE: &str = "5042494f020301000003e80005616c69636500066e2f41424344002007070707070707070707070707070707070707070707070707070707070707070128090909090909090909090909090909090909090909090909b35292eb0fd95c129c60694f0d5307eb2af3b79a40619de1a68d185cd326535b822a40dbd28bb5540c75bcd708deaa87578b291d3f17b54bfbeab551d085319abd720f93b571d892a95d25001671bf98e7192508b2f1e33a9c049ed3230822ab2e56a53957745b1f2e9af2dfe804aa6e846e516dfec1af6bff81fc33e5f5ef555b642f3b40409a896626c8101552291ce9f8eb4bb73ec35428762b764c3dc76a52927887e8051459ab51d22725d87144895d37756efa64af5e0be913a7e9a17d15e4d4a51031d00b59cec07be05c61b2552d576189600fcc59d5133e32cbc2690c3d38b09a2d14f06f9c25412eb6494a236990926f6aab13a5bb0d6308a75d81b5f732e8fde862c98d09870d422f704a0005416c69636501";
    const NEVER_SAMPLE: &str = "5042494f020000000003e80005616c69636500066e2f4142434400000000000000";

    fn key(text: &str) -> Result<KeyIdentifier> {
        KeyIdentifier::parse(text.as_bytes()).context("no identifier")
    }

    fn sevens() -> Result<EntryKey> {
        EntryKey::read(&[7; KEY_SIZE])
    }

    fn owner() -> Owner {
        Owner {
            uid: 1000,
            name: "alice".into(),
        }
    }

    fn entry(passphrase: &[u8], protection: Protection, rule: Rule) -> Result<Entry> {
        let (id, key) = (key("n/ABCD")?, sevens()?);
        let guarded_key = if protection == Protection::Tpm {
            GuardedKey::read(b"sealed")
        } else {
            GuardedKey::plain(&key)
        };
        let new = ToSave {
            id: &id,
            name: "Alice",
            passphrase,
            rule,
            taken: false,
        };
        let nonce = [9; NONCE_SIZE];
        let sealed = Sealed::with_nonce(&owner(), &new, &key, protection, guarded_key, &nonce)?;
        Ok(Entry {
            id: id.clone(),
            name: new.name.into(),
            taken: true,
            sealed: Some(sealed),
        })
    }

    fn open(owner: &Owner, file: &[u8]) -> Result<Secret> {
        let sealed = Entry::from_file(owner, file)?.sealed.context("never")?;
        sealed.open(&EntryKey::read(&sealed.guarded_key)?, &sealed.passphrase)
    }

    fn hex(bytes: &[u8]) -> Result<String> {
        use std::fmt::Write as _;
        let mut hex = String::new();
        for byte in bytes {
            write!(hex, "{byte:02x}")?;
        }
        Ok(hex)
    }

    #[test]
    fn format_never_changes() -> Result<()> {
        let entry = entry(b" pass%phrase ", Protection::FolderOnly, Rule::AnyWay)?;
        let file = entry.to_file(&owner())?;
        assert_eq!(hex(&file)?, SAMPLE);
        assert_eq!(&*open(&owner(), &file)?, b" pass%phrase ");
        let read = Entry::from_file(&owner(), &file)?;
        assert_eq!(
            (read.id.as_str(), &*read.name, read.taken),
            ("n/ABCD", "Alice", true)
        );

        let never = Entry {
            id: key("n/ABCD")?,
            name: String::new(),
            taken: false,
            sealed: None,
        };
        let empty = never.to_file(&owner())?;
        assert_eq!(hex(&empty)?, NEVER_SAMPLE);
        assert!(Entry::from_file(&owner(), &empty)?.sealed.is_none());
        Ok(())
    }

    #[test]
    fn the_keyrings_half() -> Result<()> {
        let mut entry = entry(b"right", Protection::Keyring, Rule::AnyWay)?;
        let in_keyring = std::mem::take(&mut entry.sealed.as_mut().context("never")?.passphrase);
        let file = entry.to_file(&owner())?;
        assert!(is_elsewhere(&file));
        let sealed = Entry::from_file(&owner(), &file)?.sealed.context("never")?;
        assert_eq!(&*sealed.open(&sevens()?, &in_keyring)?, b"right");
        assert!(sealed.open(&sevens()?, &[]).is_err());
        Ok(())
    }

    #[test]
    fn a_key_that_the_tpm_sealed() -> Result<()> {
        let file = entry(b"right", Protection::Tpm, Rule::Finger)?.to_file(&owner())?;
        assert!(!is_elsewhere(&file));
        let sealed = Entry::from_file(&owner(), &file)?.sealed.context("never")?;
        assert!(*sealed.guarded_key == *b"sealed" && sealed.rule == Rule::Finger);
        assert_eq!(&*sealed.open(&sevens()?, &sealed.passphrase)?, b"right");
        Ok(())
    }

    /// Only the name and the mark at the end can change. They protect nothing.
    #[test]
    fn every_other_change_is_refused() -> Result<()> {
        let good = entry(b"right", Protection::FolderOnly, Rule::Finger)?.to_file(&owner())?;
        for length in 0..good.len() {
            assert!(open(&owner(), &good[..length]).is_err());
        }
        assert!(open(&owner(), &[&**good, b"x"].concat()).is_err());
        let end = good.len() - "Alice".len() - 1;
        for index in 0..end {
            for flip in [1, 2, 3] {
                let mut bad = good.to_vec();
                bad[index] ^= flip;
                assert!(open(&owner(), &bad).is_err(), "byte {index}");
            }
        }
        let mut other = owner();
        other.name = "bob".into();
        assert!(open(&other, &good).is_err());
        Ok(())
    }

    #[test]
    fn limits_hold_and_the_size_says_nothing() -> Result<()> {
        let size = |passphrase: &[u8]| -> Result<usize> {
            let entry = entry(passphrase, Protection::FolderOnly, Rule::AnyWay)?;
            let file = entry.to_file(&owner())?;
            assert_eq!(&*open(&owner(), &file)?, passphrase);
            Ok(file.len())
        };
        assert_eq!(size(b"x")?, size(&[b'x'; 255])?);
        for bad in [&b""[..], &[b'x'; 256], b"a\0b"] {
            assert!(size(bad).is_err());
        }
        let long = key(&"x".repeat(40_000))?;
        let mut new = ToSave {
            id: &long,
            name: "",
            passphrase: b"x",
            rule: Rule::AnyWay,
            taken: false,
        };
        let seal = |it: &ToSave<'_>| {
            Sealed::new(
                &owner(),
                it,
                &sevens()?,
                Protection::Tpm,
                GuardedKey::read(b""),
            )
        };
        assert!(seal(&new).is_err());
        let id = key("n/A")?;
        new.id = &id;
        // Never the same twice, even with one key.
        assert_ne!(seal(&new)?.passphrase, seal(&new)?.passphrase);
        Ok(())
    }
}
