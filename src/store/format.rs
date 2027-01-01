//! The entry file format: see DEVELOPMENT.md.
use crate::{
    key::KeyIdentifier,
    secret::{Secret, fill_with_random, keep_out_of_swap},
    store::{MAX_FILE, is_storable},
};
use anyhow::{Context as _, Result, bail, ensure};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead as _, Payload},
};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"PBIO";
const VERSION: u8 = 1;
pub const KEY_SIZE: usize = 32;
const NONCE_SIZE: usize = 24;

/// Where the encrypted passphrase and its key are. The key is always in the file,
/// sealed by the TPM if there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Storage {
    Tpm = 1,
    Keyring = 2,
    Folder = 3,
    /// Windows Hello has the key. The file keeps what Hello needs to find it.
    #[cfg(windows)]
    Hello = 4,
}

/// Whose entry this is. The name stops a new account that inherits an old user ID.
pub struct Owner {
    pub uid: u32,
    pub name: String,
}

/// A new entry in two parts: the header with the key, and the encrypted passphrase.
pub struct Sealed {
    pub header: Zeroizing<Vec<u8>>,
    pub body: Vec<u8>,
}

/// What encrypts one entry. Always of the right size.
pub struct EntryKey(Secret);

impl EntryKey {
    /// On Windows, Hello makes them.
    #[cfg(any(unix, test))]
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

/// `stored` is what the file keeps of the key: the key itself, or its sealed form.
pub fn seal(
    owner: &Owner,
    id: &KeyIdentifier,
    passphrase: &[u8],
    key: &EntryKey,
    storage: Storage,
    stored: &[u8],
) -> Result<Sealed> {
    let mut nonce = [0; NONCE_SIZE];
    fill_with_random(&mut nonce)?;
    encode(owner, id, passphrase, key, &nonce, storage, stored)
}

fn encode(
    owner: &Owner,
    id: &KeyIdentifier,
    passphrase: &[u8],
    key: &EntryKey,
    nonce: &[u8; NONCE_SIZE],
    storage: Storage,
    stored: &[u8],
) -> Result<Sealed> {
    ensure!(is_storable(passphrase), "this passphrase cannot be stored");
    // Full capacity at once: growing would leave an unwiped copy of the key.
    let mut file = Zeroizing::new(Vec::with_capacity(MAX_FILE));
    keep_out_of_swap(file.spare_capacity_mut());
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&[VERSION, storage as u8]);
    file.extend_from_slice(&owner.uid.to_be_bytes());
    for field in [owner.name.as_bytes(), id.as_str().as_bytes(), stored] {
        file.extend_from_slice(&u16::try_from(field.len())?.to_be_bytes());
        ensure!(file.len() + field.len() < MAX_FILE / 2, "entry too large");
        file.extend_from_slice(field);
    }
    let payload = Payload {
        msg: passphrase,
        aad: &file,
    };
    let sealed = XChaCha20Poly1305::new_from_slice(key)
        .ok()
        .and_then(|cipher| cipher.encrypt(nonce.into(), payload).ok())
        .context("encryption failed")?;
    Ok(Sealed {
        header: file,
        body: [&nonce[..], &sealed].concat(),
    })
}

/// Whether the keyring has the other half. Without checking anything else.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn is_in_keyring(file: &[u8]) -> bool {
    file.get(MAGIC.len() + 1) == Some(&(Storage::Keyring as u8))
}

/// An entry file, checked but not decrypted.
pub struct Entry<'a> {
    pub storage: Storage,
    pub header: &'a [u8],
    /// The key, or its sealed form.
    pub stored: &'a [u8],
    /// Empty if the encrypted passphrase is in the keyring.
    pub body: &'a [u8],
}

impl<'a> Entry<'a> {
    pub fn parse(owner: &Owner, id: &KeyIdentifier, file: &'a [u8]) -> Result<Self> {
        ensure!(file.len() <= MAX_FILE, "entry too large");
        let mut rest = file;
        ensure!(take(&mut rest, MAGIC.len())? == MAGIC, "not an entry");
        ensure!(take(&mut rest, 1)? == [VERSION], "unknown entry version");
        let storage = match take(&mut rest, 1)? {
            [1] => Storage::Tpm,
            [2] => Storage::Keyring,
            [3] => Storage::Folder,
            #[cfg(windows)]
            [4] => Storage::Hello,
            _ => bail!("unknown storage type"),
        };
        ensure!(
            take(&mut rest, 4)? == owner.uid.to_be_bytes()
                && field(&mut rest)? == owner.name.as_bytes(),
            "entry belongs to another account"
        );
        ensure!(
            field(&mut rest)? == id.as_str().as_bytes(),
            "entry belongs to another key"
        );
        let stored = field(&mut rest)?;
        ensure!(
            stored.len() == KEY_SIZE || !matches!(storage, Storage::Keyring | Storage::Folder),
            "damaged entry"
        );
        ensure!(
            rest.is_empty() == (storage == Storage::Keyring),
            "damaged entry"
        );
        Ok(Self {
            storage,
            header: file.strip_suffix(rest).context("damaged entry")?,
            stored,
            body: rest,
        })
    }

    pub fn open(&self, key: &EntryKey, mut body: &[u8]) -> Result<Secret> {
        let nonce: &XNonce = take(&mut body, NONCE_SIZE)?.try_into()?;
        let payload = Payload {
            msg: body,
            aad: self.header,
        };
        let passphrase = XChaCha20Poly1305::new_from_slice(key)
            .ok()
            .context("damaged entry")?
            .decrypt(nonce, payload)
            .map(Zeroizing::new)
            .ok()
            .context("damaged entry")?;
        ensure!(is_storable(&passphrase), "damaged entry");
        Ok(Secret::new(&passphrase))
    }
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
    const SAMPLE: &str = "5042494f0103000003e80005616c69636500066e2f41424344002007070707070707070707070707070707070707070707070707070707070707070909090909090909090909090909090909090909090909099e0283f90f8f090a86737b59487ada96f68f6ad106ede3ed5d1ee7dd1f";

    const KEYRING_SAMPLE: &str = "0909090909090909090909090909090909090909090909099e0283f90f8f090a86737b5948792d1aba98c58047100036caab2e755d";

    const TPM_SAMPLE: &str = "5042494f0101000003e80005616c69636500066e2f4142434400067365616c65640909090909090909090909090909090909090909090909099e0283f90f8f090a86737b594839be35d361e56e7e168cac4e3a0e0f09";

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

    fn sample(storage: Storage) -> Result<Sealed> {
        let sevens = sevens()?;
        let stored: &[u8] = if storage == Storage::Tpm {
            b"sealed"
        } else {
            &sevens
        };
        encode(
            &owner(),
            &key("n/ABCD")?,
            b" pass%phrase ",
            &sevens,
            &[9; NONCE_SIZE],
            storage,
            stored,
        )
    }

    fn open(owner: &Owner, id: &KeyIdentifier, file: &[u8]) -> Result<Secret> {
        let entry = Entry::parse(owner, id, file)?;
        entry.open(&EntryKey::read(entry.stored)?, entry.body)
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
        let folder = sample(Storage::Folder)?;
        let file = [&folder.header[..], &folder.body].concat();
        assert_eq!(hex(&file)?, SAMPLE);
        assert_eq!(&*open(&owner(), &key("n/ABCD")?, &file)?, b" pass%phrase ");

        let keyring = sample(Storage::Keyring)?;
        assert_eq!(hex(&keyring.body)?, KEYRING_SAMPLE);
        assert_eq!(keyring.header[5], 2);
        assert_eq!(keyring.header[6..], folder.header[6..]);
        let entry = Entry::parse(&owner(), &key("n/ABCD")?, &keyring.header)?;
        assert_eq!(&*entry.open(&sevens()?, &keyring.body)?, b" pass%phrase ");

        let tpm = sample(Storage::Tpm)?;
        let tpm = [&tpm.header[..], &tpm.body].concat();
        assert_eq!(hex(&tpm)?, TPM_SAMPLE);
        let sealed = Entry::parse(&owner(), &key("n/ABCD")?, &tpm)?;
        assert_eq!(sealed.stored, b"sealed");
        assert_eq!(&*sealed.open(&sevens()?, sealed.body)?, b" pass%phrase ");
        assert!(EntryKey::read(sealed.stored).is_err());
        // The storage type is authenticated.
        assert!(entry.open(&sevens()?, &folder.body).is_err());
        assert!(Entry::parse(&owner(), &key("n/ABCD")?, &folder.header).is_err());
        Ok(())
    }

    #[test]
    fn every_change_is_refused() -> Result<()> {
        let good = sample(Storage::Folder)?;
        let good = [&good.header[..], &good.body].concat();
        for length in 0..good.len() {
            assert!(open(&owner(), &key("n/ABCD")?, &good[..length]).is_err());
        }
        for index in 0..good.len() {
            let mut bad = good.clone();
            bad[index] ^= 1;
            assert!(
                open(&owner(), &key("n/ABCD")?, &bad).is_err(),
                "byte {index}"
            );
        }
        assert!(open(&owner(), &key("n/ABCD")?, &[&*good, b"x"].concat()).is_err());
        assert!(open(&owner(), &key("s/ABCD")?, &good).is_err());
        let mut other = owner();
        other.name = "bob".into();
        assert!(open(&other, &key("n/ABCD")?, &good).is_err());
        Ok(())
    }

    #[test]
    fn every_entry_gets_its_own_key_and_limits_hold() -> Result<()> {
        let new = |id: &KeyIdentifier, passphrase: &[u8]| {
            let key = EntryKey::new()?;
            seal(&owner(), id, passphrase, &key, Storage::Folder, &key)
        };
        assert_ne!(
            new(&key("n/A")?, b"x")?.header,
            new(&key("n/A")?, b"x")?.header
        );
        assert!(new(&key("n/A")?, &[b'x'; 255]).is_ok());
        for bad in [&b""[..], &[b'x'; 256], b"a\0b"] {
            assert!(new(&key("n/A")?, bad).is_err());
        }
        assert!(new(&key(&"x".repeat(40_000))?, b"x").is_err());
        Ok(())
    }
}
