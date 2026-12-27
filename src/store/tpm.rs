//! Seals entry keys so that only this computer's TPM can recover them.
cfg_select! {
    any(target_os = "linux", target_os = "freebsd") => {
        use chip::{Chip, DEVICE, SYSTEM_DEVICE};
    }
    _ => {
        /// OpenBSD has no TPM support that we can use, and `DragonFly`'s was not tried yet.
        pub enum Chip {}
        const DEVICE: &str = "";
        const SYSTEM_DEVICE: &str = "";
        #[allow(clippy::needless_pass_by_ref_mut, clippy::unused_self, reason = "as on other systems")]
        impl Chip {
            fn open(_: &str) -> Result<Self> {
                Err(anyhow!("not supported"))
            }
            fn seal(&mut self, _: &Secret) -> Result<Vec<u8>> {
                Err(anyhow!("not supported"))
            }
            fn unseal(&mut self, _: &[u8]) -> Result<Secret> {
                Err(anyhow!("not supported"))
            }
        }
    }
}

use crate::{
    secret::Secret,
    store::{
        format::{self, KEY},
        in_thread,
    },
};
use anyhow::{Context as _, Result, anyhow, ensure};
use std::{
    fs::OpenOptions,
    io::ErrorKind,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(10);

pub enum Tpm {
    Absent,
    /// Treated as absent, but `--check` reports it.
    Denied,
    Failed(String),
    Ready(Arc<Mutex<Chip>>),
}

impl Tpm {
    /// Call with our group active. The chip stays open afterwards.
    pub fn open() -> Self {
        if let Err(error) = OpenOptions::new().read(true).write(true).open(DEVICE) {
            let missing = error.kind() == ErrorKind::NotFound;
            return if missing && !Path::new(SYSTEM_DEVICE).exists() {
                Self::Absent
            } else if missing || error.kind() == ErrorKind::PermissionDenied {
                Self::Denied
            } else {
                Self::Failed(format!("cannot open {DEVICE}: {error}"))
            };
        }
        match Chip::open(DEVICE) {
            Ok(chip) => Self::Ready(Arc::new(Mutex::new(chip))),
            Err(error) => Self::Failed(format!("{error:#}")),
        }
    }

    /// `None` if there is no TPM that we may use.
    pub async fn seal(&self, key: &[u8; KEY]) -> Result<Option<Vec<u8>>> {
        let key = Secret::new(key);
        self.run(move |chip| chip.seal(&key)).await?.transpose()
    }

    /// The outer error means "not now", the inner one that this TPM cannot unseal it.
    pub async fn unseal(&self, sealed: &[u8]) -> Result<Result<Secret>> {
        let sealed = sealed.to_vec();
        let key = self.run(move |chip| chip.unseal(&sealed)).await?;
        Ok(key.unwrap_or_else(|| Err(anyhow!("it needs a TPM that we cannot use"))))
    }

    /// For `--check`. Leaves nothing behind in the TPM. `None` if there is none.
    pub async fn check(&self) -> Option<Result<String>> {
        match self {
            Self::Absent => None,
            Self::Denied => Some(Err(anyhow!("no permission"))),
            Self::Failed(_) | Self::Ready(_) => Some(self.try_out().await),
        }
    }

    async fn try_out(&self) -> Result<String> {
        let key = format::new_key()?;
        let sealed = self.seal(&key).await?.context("no TPM")?;
        ensure!(
            self.unseal(&sealed).await??[..] == key[..],
            "the TPM returned a wrong key"
        );
        Ok("Your passphrases are locked to this computer's TPM chip".into())
    }

    /// The TPM can take a second, or hang.
    async fn run<T: Send + 'static>(
        &self,
        action: impl Fn(&mut Chip) -> Result<T> + Send + 'static,
    ) -> Result<Option<Result<T>>> {
        let chip = match self {
            Self::Absent | Self::Denied => return Ok(None),
            Self::Failed(why) => return Err(anyhow!("it doesn't work: {why}")),
            Self::Ready(chip) => Arc::clone(chip),
        };
        let answer = in_thread(LIMIT, move || {
            let mut chip = chip.try_lock().ok()?;
            Some(action(&mut chip).or_else(|_| {
                // FreeBSD does not manage the chip's little memory between programs.
                thread::sleep(Duration::from_millis(300));
                action(&mut chip)
            }))
        });
        let answer = answer.await.context("the TPM doesn't answer")?;
        Ok(Some(answer.context("the TPM is still busy")?))
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod chip {
    use crate::{
        secret::Secret,
        store::format::{KEY, field},
    };
    use anyhow::{Context as _, Result, bail, ensure};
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

    pub struct Chip(Context);
    // SAFETY: the library ties nothing to a thread, and the mutex gives it to one at a time.
    unsafe impl Send for Chip {}

    impl Chip {
        pub fn open(device: &str) -> Result<Self> {
            let transport = TctiNameConf::Device(device.parse()?);
            Ok(Self(
                Context::new(transport).context("the TPM can't be started")?,
            ))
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
                    .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
                        KeyedHashScheme::Null,
                    ))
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
                let object =
                    ObjectHandle::from(tpm.load(parent, private.clone(), public.clone())?);
                let key = tpm.unseal(object);
                tpm.flush_context(object)?;
                let key = key?;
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
            if kind == TEMPORARY {
                self.0.flush_context(object)?;
            } else {
                self.0.tr_close(&mut object)?;
            }
            result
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
            tpm.flush_context(SessionHandle::from(session).into())?;
            result
        }
    }
}
