//! The user's name and home, from the account database.
use anyhow::Result;
use nix::{
    errno::Errno,
    unistd::{Uid, User, getuid},
};
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt as _,
    path::PathBuf,
    process::{Command, Stdio},
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

/// Nobody can type a passphrase while we wait for an account server.
const LIMIT: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub home: PathBuf,
}

/// The user running us, never one from the environment. Not with our group active, because
/// this can start a program. Looked up only once, because that can take long.
pub fn own() -> Result<Option<&'static Account>> {
    static OWN: OnceLock<Result<Option<Account>, Errno>> = OnceLock::new();
    let own = OWN.get_or_init(look_up).as_ref();
    Ok(own.map_err(|error| *error)?.as_ref())
}

fn look_up() -> Result<Option<Account>, Errno> {
    let user = getuid();
    let known = User::from_uid(user);
    if let Ok(Some(User { name, dir, .. })) = known {
        return Ok(Some(Account { name, home: dir }));
    }
    // A static program only knows /etc/passwd, not accounts from sssd, LDAP or systemd-homed.
    let account = getent(user).and_then(|answer| parse(user, &answer));
    if account.is_none() {
        known?;
    }
    Ok(account)
}

/// Without a thread, which the sandbox would not cover. The answer is short enough for the
/// pipe to hold it until the end.
fn getent(user: Uid) -> Option<Vec<u8>> {
    let mut child = Command::new("/usr/bin/getent")
        .args(["passwd", &user.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let end = Instant::now() + LIMIT;
    while child.try_wait().ok()?.is_none() {
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
    Some(child.wait_with_output().ok()?.stdout)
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
