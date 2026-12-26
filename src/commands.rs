//! `--check`: what works, and how to fix what does not. `--forget`: deleting entries.
use crate::{auth, config::Config, privilege::Privilege, proxy, sandbox, store::Store};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use std::{
    collections::HashMap,
    ffi::OsString,
    fmt::Display,
    io::{ErrorKind, IsTerminal as _, Write as _},
    path::PathBuf,
    process::ExitCode,
};

/// What `--check` prints, one line at a time.
pub struct Report {
    healthy: bool,
}

impl Report {
    pub fn add(&mut self, name: &str, result: Result<impl Display>) {
        match result {
            Ok(text) => println!("ok       {name}: {text}"),
            Err(error) => {
                self.healthy = false;
                println!("problem  {name}: {error:#}");
            }
        }
    }

    /// Worth knowing, but nothing is broken.
    #[expect(clippy::unused_self, reason = "used like `add`")]
    pub fn note(&self, name: &str, text: &str) {
        println!("note     {name}: {text}");
    }
}

pub async fn check(config: Result<Config>, privilege: Privilege) -> ExitCode {
    let mut report = Report { healthy: true };
    let (config, result) = match config {
        Ok(config) if config.enabled => (config, Ok("valid")),
        Ok(config) => (config, Ok("valid, but pinentry-bio is turned off")),
        Err(error) => (Config::default(), Err(error)),
    };
    report.add("configuration", result);

    let pinentry = proxy::try_pinentry(&config).await;
    let pinentry = pinentry.map(|()| format!("{} starts", config.pinentry));
    report.add("normal pinentry", pinentry);

    // These need files that are out of reach inside the sandbox.
    let settings = agent_settings();
    let agent = settings
        .as_ref()
        .map_or_else(|error| Err(anyhow!("{error:#}")), uses_us);
    let store = Store::open(privilege);
    // From here on as in normal use, which also shows that the rest works inside it.
    sandbox::check(store.as_ref().ok().map(Store::folder), &mut report);
    match store {
        Ok(store) => store.report(&mut report).await,
        Err(error) => report.add("saving", Err::<&str, _>(error)),
    }
    auth::check(&mut report).await;
    report.add("gpg-agent", agent);
    if let Ok(settings) = settings {
        report.note("reuse", &reuse(&settings));
    }
    if report.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// As `gpgconf --list-dirs sysconfdir` says for each system's own package, or Homebrew's.
const SYSTEM_GNUPG: &str = if cfg!(target_os = "freebsd") {
    "/usr/local/etc/gnupg"
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "/opt/homebrew/etc/gnupg"
} else if cfg!(target_os = "macos") {
    "/usr/local/etc/gnupg"
} else {
    "/etc/gnupg"
};

/// This user's `gpg-agent.conf`.
fn own_settings_file() -> Option<PathBuf> {
    let home = std::env::var_os("GNUPGHOME").filter(|home| !home.is_empty());
    let home = home.map(PathBuf::from).or_else(|| {
        let user = nix::unistd::User::from_uid(nix::unistd::getuid()).ok()??;
        Some(user.dir.join(".gnupg"))
    })?;
    Some(home.join("gpg-agent.conf"))
}

/// The settings in `gpg-agent.conf`: the system's, then this user's.
fn agent_settings() -> Result<HashMap<String, String>> {
    let system = PathBuf::from(SYSTEM_GNUPG).join("gpg-agent.conf");
    let mut settings = HashMap::new();
    for file in [Some(system), own_settings_file()].into_iter().flatten() {
        match std::fs::read_to_string(&file) {
            Ok(text) => settings.extend(parse_settings(&text)),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            // SELinux and AppArmor only let us read the usual places.
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("cannot tell, because {} cannot be read", file.display())
                });
            }
        }
    }
    Ok(settings)
}

fn parse_settings(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', '[']))
        .map(|line| {
            let (name, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            (name.into(), value.trim().trim_matches('"').into())
        })
}

fn uses_us(settings: &HashMap<String, String>) -> Result<String> {
    let me = std::env::current_exe()?.canonicalize()?;
    let line = format!(
        "put `pinentry-program {}` in {}, then run gpgconf --kill gpg-agent",
        me.display(),
        own_settings_file()
            .unwrap_or_else(|| "gpg-agent.conf".into())
            .display()
    );
    let Some(program) = settings.get("pinentry-program") else {
        bail!("does not use pinentry-bio yet; {line}");
    };
    ensure!(
        std::fs::canonicalize(program).is_ok_and(|program| program == me),
        "uses {program} instead; {line}"
    );
    for (name, effect) in [
        (
            "no-allow-external-cache",
            "nothing can be saved or returned",
        ),
        (
            "ignore-cache-for-signing",
            "nothing can be saved or returned when signing",
        ),
    ] {
        ensure!(
            !settings.contains_key(name),
            "with {name}, {effect}; remove it"
        );
    }
    Ok("uses pinentry-bio".into())
}

/// How long `gpg-agent` itself answers without asking anybody.
fn reuse(settings: &HashMap<String, String>) -> String {
    let seconds = |name, default| {
        settings
            .get(name)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let longest: u64 = seconds("max-cache-ttl", 7200);
    let idle = seconds("default-cache-ttl", 600).min(longest);
    let mut text = format!(
        "gpg-agent reuses a passphrase without asking for {} after each use, {} at most",
        duration(idle),
        duration(longest)
    );
    if idle > 3600 {
        text += "; `default-cache-ttl 600` in gpg-agent.conf is safer";
    }
    text
}

fn duration(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..120 => (seconds, "seconds"),
        120..7200 => (seconds / 60, "minutes"),
        7200..172_800 => (seconds / 3600, "hours"),
        _ => (seconds / 86400, "days"),
    };
    format!("{count} {unit}")
}

pub async fn forget(key: Option<OsString>, privilege: Privilege) -> Result<()> {
    let ids = key
        .map(|key| identifiers(&key.to_string_lossy()))
        .transpose()?;
    let ids = ids.as_deref();
    let store = Store::open(privilege)?;
    let files = store.files_of(ids)?;
    let _ = sandbox::start(Some(store.folder()));
    if files.is_empty() {
        let which = ids.map_or("", |_| " for this key");
        println!("Nothing is saved{which}.");
        return Ok(());
    }

    let never = files.iter().filter(|file| file.ends_with("never")).count();
    let entries = files.iter().filter(|file| !file.contains('.')).count();
    ensure!(
        std::io::stdin().is_terminal(),
        "run this in a terminal, so that you can confirm it"
    );
    println!("This deletes {entries} saved passphrase(s) and {never} \"Never\" choice(s).");
    println!("Your GnuPG keys and their passphrases stay as they are.");
    print!("Type yes to delete: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    ensure!(answer.trim() == "yes", "nothing was deleted");

    let all_gone = store.forget(ids).await?;
    println!("Deleted.");
    if !all_gone {
        println!("Your keyring kept its encrypted copies, but nothing can read them any more.");
    }
    println!("gpg-agent may still remember a passphrase; gpgconf --kill gpg-agent ends that.");
    println!("Each GnuPG folder has its own: add --homedir FOLDER for any other folder.");
    Ok(())
}

/// `GnuPG` puts a letter before the keygrip, depending on what the passphrase is for.
fn identifiers(key: &str) -> Result<Vec<String>> {
    if key.as_bytes().get(1) == Some(&b'/') {
        return Ok(vec![key.into()]);
    }
    ensure!(
        key.len() == 40 && key.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "not a keygrip: use the one shown by gpg -K --with-keygrip"
    );
    let key = key.to_ascii_uppercase();
    Ok(["n", "u", "s"].map(|kind| format!("{kind}/{key}")).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(text: &str) -> HashMap<String, String> {
        parse_settings(text).collect()
    }

    #[test]
    fn agent_settings_are_understood() {
        let found =
            settings(" # note\n[x]\n\ndefault-cache-ttl\t 5\ndefault-cache-ttl 60  \ngrab\n");
        assert_eq!(found.len(), 2);
        assert_eq!(found["default-cache-ttl"], "60");
        assert!(reuse(&found).contains("60 seconds after each use, 2 hours"));
        assert!(!reuse(&settings("")).contains("safer"));
        let long = "default-cache-ttl 34560000\nmax-cache-ttl 34560000";
        assert!(reuse(&settings(long)).contains("400 days at most; `default"));
        assert!(!reuse(&settings("default-cache-ttl 34560000")).contains("400 days"));
    }

    #[test]
    fn keys_to_forget() -> Result<()> {
        assert_eq!(identifiers("s/Sab")?, ["s/Sab"]);
        assert_eq!(
            identifiers(&"a".repeat(40))?[1],
            format!("u/{}", "A".repeat(40))
        );
        for bad in ["", "alice", &"g".repeat(40)] {
            assert!(identifiers(bad).is_err());
        }
        Ok(())
    }
}
