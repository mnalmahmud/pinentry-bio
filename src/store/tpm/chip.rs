//! What the TPM itself does for us.
use crate::{
    secret::Secret,
    store::format::{KEY, field},
};
use anyhow::{Context as _, Result, bail, ensure};
use nix::{libc, sys::stat::stat};
use tss_esapi::{
    Context, TctiNameConf,
    attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
    constants::SessionType,
    handles::{KeyHandle, ObjectHandle, PersistentTpmHandle, SessionHandle, TpmHandle},
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        ecc::EccCurve,
        resource_handles::Hierarchy,
    },
    structures::{
        Digest, EccParameter, EccPoint, KeyedHashScheme, Private, Public, PublicBuffer,
        PublicBuilder, PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData,
        SymmetricDefinition, SymmetricDefinitionObject,
    },
};

/// The system's own device file. Linux only has this one for TPM 2.0, and it lets
/// programs share the chip.
pub const SYSTEM_DEVICE: &str = if cfg!(target_os = "linux") {
    "/dev/tpmrm0"
} else {
    "/dev/tpm0"
};
/// On Linux `install.sh` makes a second one for our group.
pub const DEVICE: &str = if cfg!(target_os = "linux") {
    "/dev/pinentry-bio-tpm"
} else {
    SYSTEM_DEVICE
};
/// Where system tools put the TPM's standard storage key.
const STANDARD_KEY: u32 = 0x8100_0001;
/// Which parent sealed an entry's key. Part of the file format.
const PERSISTENT: u8 = 1;
const TEMPORARY: u8 = 2;

/// The library leaves the open device to every program that we start later, such as `dd`, from
/// which other programs could take it.
fn keep_from_children(device: &str) -> Result<()> {
    let chip = stat(device)?.st_rdev;
    let mut found = false;
    for number in 3_i32..1024_i32 {
        // SAFETY: zeros are a valid `stat`. The calls only fail for a number that is not open.
        let marked = unsafe {
            let mut file: libc::stat = std::mem::zeroed();
            let is_chip = libc::fstat(number, &raw mut file) == 0_i32 && file.st_rdev == chip;
            is_chip.then(|| libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC))
        };
        ensure!(
            marked != Some(-1_i32),
            "the TPM can't be kept from other programs"
        );
        found |= marked.is_some();
    }
    ensure!(found, "the TPM can't be kept from other programs");
    Ok(())
}

pub struct Chip(Context);
// SAFETY: the library ties nothing to a thread, and the mutex gives it to one at a time.
unsafe impl Send for Chip {}

impl Chip {
    pub fn open(device: &str) -> Result<Self> {
        let transport = TctiNameConf::Device(device.parse()?);
        let chip = Context::new(transport).context("the TPM can't be started")?;
        keep_from_children(device)?;
        Ok(Self(chip))
    }

    pub fn seal(&mut self, key: &Secret) -> Result<Vec<u8>> {
        let kind = if self.persistent().is_ok() {
            PERSISTENT
        } else {
            TEMPORARY
        };
        self.with_parent(kind, |tpm, parent| {
            let attributes = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(true)
                .with_no_da(true) // failed PINs elsewhere must not lock us out
                .build()?;
            let public = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(attributes)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Digest::default())
                .build()?;
            let data = SensitiveData::try_from(key.to_vec())?;
            let sealed = tpm.create(parent, public, None, Some(data), None, None)?;
            let mut out = vec![kind];
            let sealed_public = PublicBuffer::try_from(sealed.out_public)?;
            for part in [sealed_public.value(), sealed.out_private.value()] {
                out.extend_from_slice(&u16::try_from(part.len())?.to_be_bytes());
                out.extend_from_slice(part);
            }
            Ok(out)
        })
    }

    pub fn unseal(&mut self, sealed: &[u8]) -> Result<Secret> {
        let (&kind, mut sealed) = sealed.split_first().context("damaged entry")?;
        let public = PublicBuffer::try_from(field(&mut sealed)?.to_vec())?;
        let private = Private::try_from(field(&mut sealed)?.to_vec())?;
        ensure!(sealed.is_empty(), "damaged entry");
        let public = Public::try_from(public)?;
        self.with_parent(kind, |tpm, parent| {
            let object = ObjectHandle::from(tpm.load(parent, private.clone(), public.clone())?);
            let key = tpm.unseal(object);
            let flushed = tpm.flush_context(object);
            let key = key?;
            flushed?;
            ensure!(key.len() == KEY, "damaged entry");
            Ok(Secret::new(&key))
        })
    }

    /// The standard storage key, if there is one and it is fit to be a parent.
    fn persistent(&mut self) -> Result<KeyHandle> {
        let place = TpmHandle::Persistent(PersistentTpmHandle::new(STANDARD_KEY)?);
        let mut object = self.0.tr_from_tpm_public(place)?;
        let handle = KeyHandle::from(object);
        let (public, ..) = self.0.read_public(handle)?;
        let attributes = public.object_attributes();
        if attributes.restricted() && attributes.decrypt() && attributes.fixed_tpm() {
            return Ok(handle);
        }
        self.0.tr_close(&mut object)?;
        bail!("the TPM's persistent key is not a storage key")
    }

    /// The TPM derives the same key from the same template until it is cleared, so
    /// this must never change. It is the TCG's standard ECC storage key.
    fn temporary(&mut self) -> Result<KeyHandle> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()?;
        let zero = || EccParameter::try_from(vec![0; 32]);
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new_restricted_decryption_key(
                    SymmetricDefinitionObject::AES_128_CFB,
                    EccCurve::NistP256,
                )
                .build()?,
            )
            .with_ecc_unique_identifier(EccPoint::new(zero()?, zero()?))
            .build()?;
        let primary = self
            .0
            .execute_with_nullauth_session(|tpm| {
                tpm.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })
            .context("the TPM can't make a key. Does it have an owner password?")?;
        Ok(primary.key_handle)
    }

    /// Runs `action` in an encrypted session, then frees the chip's memory.
    fn with_parent<T>(
        &mut self,
        kind: u8,
        action: impl FnOnce(&mut Context, KeyHandle) -> Result<T>,
    ) -> Result<T> {
        let parent = match kind {
            PERSISTENT => self.persistent()?,
            TEMPORARY => self.temporary()?,
            _ => bail!("damaged entry"),
        };
        let result = self.with_session(parent, action);
        let mut object = ObjectHandle::from(parent);
        let cleaned = if kind == TEMPORARY {
            self.0.flush_context(object)
        } else {
            self.0.tr_close(&mut object)
        };
        let value = result?;
        cleaned?;
        Ok(value)
    }

    fn with_session<T>(
        &mut self,
        parent: KeyHandle,
        action: impl FnOnce(&mut Context, KeyHandle) -> Result<T>,
    ) -> Result<T> {
        let tpm = &mut self.0;
        let session = tpm
            .start_auth_session(
                Some(parent),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )?
            .context("the TPM returned no session")?;
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        let result = tpm
            .tr_sess_set_attributes(session, attributes, mask)
            .map_err(Into::into)
            .and_then(|()| {
                tpm.set_sessions((Some(session), None, None));
                action(tpm, parent)
            });
        tpm.clear_sessions();
        let flushed = tpm.flush_context(SessionHandle::from(session).into());
        let value = result?;
        flushed?;
        Ok(value)
    }
}
