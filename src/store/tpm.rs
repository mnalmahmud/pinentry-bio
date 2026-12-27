//! Seals entry keys so that only this computer's TPM can recover them.
cfg_select! {
    any(target_os = "linux", target_os = "freebsd") => {
        mod chip;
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
