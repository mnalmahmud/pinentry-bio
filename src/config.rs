use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};
use tracing::level_filters::LevelFilter;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub pinentry: String,
    #[serde(deserialize_with = "level")]
    pub log_level: LevelFilter,
    /// These are the defaults, because the user's settings cannot be read. They may have
    /// turned us off, so nothing is saved or returned.
    #[serde(skip)]
    pub is_broken: bool,
}

fn level<'de, D: Deserializer<'de>>(value: D) -> Result<LevelFilter, D::Error> {
    let name = String::deserialize(value)?;
    name.parse().map_err(D::Error::custom)
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            pinentry: if cfg!(target_os = "macos") {
                "pinentry-mac"
            } else {
                "pinentry"
            }
            .into(),
            log_level: LevelFilter::ERROR,
            is_broken: false,
        }
    }
}

impl Config {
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
            Ok(text) => Self::parse(&text)
                .with_context(|| format!("in {}", path.display()))
                .map(Some),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// Errors give only a line number. TOML's own message quotes the file, which
    /// could leak a protected file passed to `--config`.
    fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|error| {
            let start = error.span().map_or(0, |span| span.start);
            let line = text.bytes().take(start).filter(|b| *b == b'\n').count() + 1;
            anyhow!("invalid configuration at line {line}")
        })
    }
}

/// The account database, not HOME, decides whose configuration this is.
#[cfg(unix)]
fn places() -> Result<Vec<PathBuf>> {
    let home = nix::unistd::User::from_uid(nix::unistd::getuid())?.map(|user| user.dir);
    let user = home.map(|home| home.join(".config/pinentry-bio/config.toml"));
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
            "enabled = true\nPBIOsecret = 1",
            "\nlog_level = \"PBIOsecret\"",
            "\nPBIOsecret",
        ] {
            let message = Config::parse(text).err().map(|e| format!("{e:#}"));
            assert_eq!(message.as_deref(), Some("invalid configuration at line 2"));
        }
    }

    #[test]
    fn missing_fields_use_defaults() -> Result<()> {
        let config = Config::parse("pinentry = \"x\"\nlog_level = \"debug\"")?;
        assert!(config.enabled && config.pinentry == "x");
        assert_eq!(config.log_level, LevelFilter::DEBUG);
        Ok(())
    }
}
