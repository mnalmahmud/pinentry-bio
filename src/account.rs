//! The user's name and home, from the account database.
use anyhow::Result;
use nix::unistd::{Uid, User, getuid};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _, path::PathBuf, process::Command};

#[derive(Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub home: PathBuf,
}

/// The user running us, never one from the environment. Not with our group active, because
/// this can start a program.
pub fn own() -> Result<Option<Account>> {
    let user = getuid();
    let known = User::from_uid(user);
    if let Ok(Some(User { name, dir, .. })) = known {
        return Ok(Some(Account { name, home: dir }));
    }
    // A static program only knows /etc/passwd, not accounts from sssd, LDAP or systemd-homed.
    let answer = Command::new("/usr/bin/getent")
        .args(["passwd", &user.to_string()])
        .env_clear()
        .output();
    let account = answer.ok().and_then(|answer| parse(user, &answer.stdout));
    if account.is_none() {
        known?;
    }
    Ok(account)
}

/// `name:password:uid:gid:comment:home:shell`
fn parse(user: Uid, line: &[u8]) -> Option<Account> {
    let fields: Vec<_> = line.trim_ascii_end().split(|byte| *byte == b':').collect();
    let [name, _, uid, _, _, home, _] = fields[..] else {
        return None;
    };
    (!name.is_empty() && uid == user.to_string().as_bytes()).then_some(())?;
    Some(Account {
        name: str::from_utf8(name).ok()?.into(),
        home: OsStr::from_bytes(home).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_getent() {
        let user = Uid::from_raw(1000);
        let account = Account {
            name: "alice".into(),
            home: "/home/alice".into(),
        };
        let line = b"alice:x:1000:1000:Alice A.:/home/alice:/bin/sh\n";
        assert_eq!(parse(user, line), Some(account));
        assert_eq!(parse(Uid::from_raw(100), line), None);
        for bad in [
            &b""[..],
            b"alice",
            b":x:1000:1000::/:/bin/sh",
            b"a:x:1000:1:::x:y",
        ] {
            assert_eq!(parse(user, bad), None);
        }
    }
}
