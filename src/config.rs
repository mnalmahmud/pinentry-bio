use crate::{auth::Rule, log::Level};
use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// A new setting also belongs in `assets/config.toml` and the README.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub pinentry: String,
    /// The login password no longer approves. On Windows nothing is saved or returned then,
    /// because the PIN always approves.
    pub fingerprint_only: bool,
    pub log_level: Level,
    /// These are the defaults, because the user's settings cannot be read. They may
    /// allow only a fingerprint, so nothing is saved or returned.
    #[serde(skip)]
    pub is_broken: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pinentry: if cfg!(target_os = "macos") {
                "pinentry-mac"
            } else {
                "pinentry"
            }
            .into(),
            fingerprint_only: false,
            log_level: Level::Error,
            is_broken: false,
        }
    }
}

impl Config {
    /// For what is saved from now on.
    pub const fn rule(&self) -> Rule {
        if self.fingerprint_only {
            Rule::Finger
        } else {
            Rule::AnyWay
        }
    }

    /// Uses the first file that exists, without merging.
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::read(path)?.with_context(|| format!("{} not found", path.display()));
        }
        for path in places()? {
            if let Some(config) = Self::read(&path)? {
                return Ok(config);
            }
        }
        Ok(Self::default())
    }

    fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => match Self::parse(&text) {
                Ok(config) => Ok(Some(config)),
                Err(line) => bail!("There's a mistake in {}, line {line}", path.display()),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("Can't read {}", path.display())),
        }
    }

    /// The error is only a line number. TOML's own message quotes the file, which
    /// could leak a protected file passed to `--config`.
    fn parse(text: &str) -> Result<Self, usize> {
        toml::from_str(text).map_err(|error| {
            let start = error.span().map_or(0, |span| span.start);
            text.bytes().take(start).filter(|b| *b == b'\n').count() + 1
        })
    }
}

/// The account database, not HOME, decides whose configuration this is.
#[cfg(unix)]
fn places() -> Result<Vec<PathBuf>> {
    let user =
        crate::account::own()?.map(|user| user.home.join(".config/pinentry-bio/config.toml"));
    let system = PathBuf::from("/etc/pinentry-bio/config.toml");
    Ok(user.into_iter().chain([system]).collect())
}

/// Only the user's: any user may create a missing folder where programs keep shared ones.
#[cfg(windows)]
fn places() -> Result<Vec<PathBuf>> {
    let settings = crate::windows::folder(&crate::windows::FOLDERID_RoamingAppData)?;
    Ok(vec![settings.join(r"pinentry-bio\config.toml")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_never_quote_the_file() {
        for text in [
            "fingerprint_only = true\nPBIOsecret = 1",
            "\nlog_level = \"PBIOsecret\"",
            "\nPBIOsecret",
        ] {
            assert_eq!(Config::parse(text).err(), Some(2));
        }
    }

    #[test]
    fn missing_fields_use_defaults() -> Result<(), usize> {
        let config = Config::parse("pinentry = \"x\"\nlog_level = \"debug\"")?;
        assert_eq!(config.pinentry, "x");
        assert_eq!(config.log_level, Level::Debug);
        Ok(())
    }
}
