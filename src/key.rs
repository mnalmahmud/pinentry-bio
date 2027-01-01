//! Which key a passphrase is for.
use std::fmt::{self, Display, Formatter};

const GPG: &str = "n/";
const SSH: &str = "s/";

/// What `GnuPG` calls a key when it asks for the passphrase: what the key is used for, and then
/// usually its keygrip. `GnuPG`'s "key ID" is something else.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyIdentifier(String);

impl KeyIdentifier {
    /// Nothing if it is not for a key. `u/` is for a passphrase without one, such as that of a
    /// file. `GnuPG` hands it on unchecked, so we never learn whether it was right.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = str::from_utf8(text).ok()?;
        let has_key = !text.is_empty() && text != "--clear" && !text.starts_with("u/");
        has_key.then(|| Self(text.into()))
    }

    /// Of a key's use for GPG and for SSH. Nothing if `text` is no keygrip.
    pub fn of_keygrip(text: &str) -> Option<[Self; 2]> {
        let grip = text.to_ascii_uppercase();
        is_keygrip(text).then(|| [GPG, SSH].map(|usage| Self(format!("{usage}{grip}"))))
    }

    /// A whole one as a person types it, so a keygrip may be in lower case. Nothing if `text`
    /// does not start like one.
    pub fn typed(text: &str) -> Option<Self> {
        let (usage, rest) = text.split_at_checked(GPG.len())?;
        let rest = if is_keygrip(rest) {
            rest.to_ascii_uppercase()
        } else {
            rest.into()
        };
        [GPG, SSH]
            .contains(&usage)
            .then(|| Self(format!("{usage}{rest}")))
    }

    pub fn is_ssh(&self) -> bool {
        self.0.starts_with(SSH)
    }

    /// Without what it is used for. Nothing if that is not known.
    pub fn without_usage(&self) -> Option<&str> {
        let rest = self
            .0
            .strip_prefix(GPG)
            .or_else(|| self.0.strip_prefix(SSH));
        rest.filter(|rest| !rest.is_empty())
    }

    /// For people: the keygrip, or everything if it has none.
    pub fn shown(&self) -> &str {
        let grip = self.without_usage().filter(|grip| is_keygrip(grip));
        grip.unwrap_or(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for KeyIdentifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.as_bytes().escape_ascii())
    }
}

fn is_keygrip(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context as _, Result};

    #[test]
    fn only_of_keys() -> Result<()> {
        for other in [&b""[..], b"--clear", b"u/S0123", b"n/\xff"] {
            assert_eq!(KeyIdentifier::parse(other), None);
        }
        let grip = "AB".repeat(20);
        let both = KeyIdentifier::of_keygrip(&grip.to_lowercase()).context("no keygrip")?;
        for (id, usage) in both.iter().zip(["n/", "s/"]) {
            assert_eq!(id.as_str(), format!("{usage}{grip}"));
            assert_eq!((id.is_ssh(), id.shown()), (usage == "s/", &*grip));
            assert_eq!(
                KeyIdentifier::parse(id.as_str().as_bytes()).as_ref(),
                Some(id)
            );
        }
        assert_eq!(KeyIdentifier::of_keygrip(&grip[1..]), None);
        let odd = KeyIdentifier::parse(b"n/KEY").context("no identifier")?;
        assert_eq!((odd.shown(), odd.without_usage()), ("n/KEY", Some("KEY")));
        Ok(())
    }
}
