//! `--check`: what works, and how to fix what does not. `--list` and `--forget`: entries.
use crate::{
    auth::{self, request::clean},
    config::Config,
    privilege::Privilege,
    proxy, sandbox,
    store::{Key, Store},
};
use anyhow::{Context as _, Result, bail, ensure};
use std::{
    collections::HashMap,
    ffi::OsString,
    fmt::Display,
    io::{ErrorKind, IsTerminal as _, Write as _},
    iter,
    path::{Path, PathBuf},
    process::ExitCode,
};

/// What `--check` tells. Problems come last, so that nobody overlooks them.
pub struct Report {
    problems: Vec<String>,
}

impl Report {
    /// `broken` is what to say before the reason if it does not work, as in "`broken`,
    /// because `result`".
    pub fn add(&mut self, broken: &str, result: Result<impl Display>) {
        match result {
            Ok(text) => self.works(&text.to_string()),
            Err(error) => self.problem(&format!("{broken}, because {}", explain(&error))),
        }
    }

    pub fn problem(&mut self, text: &str) {
        self.problems.push(text.into());
    }

    #[expect(clippy::unused_self, reason = "used like `add`")]
    pub fn works(&self, text: &str) {
        println!("✓ {text}");
    }

    /// Worth knowing, but nothing is broken.
    #[expect(clippy::unused_self, reason = "used like `add`")]
    pub fn note(&self, text: &str) {
        println!("• {text}");
    }

    fn finish(self) -> ExitCode {
        if self.problems.is_empty() {
            println!("\nEverything works");
            return ExitCode::SUCCESS;
        }
        println!("\nTo fix:");
        for problem in self.problems {
            println!("✗ {problem}");
        }
        ExitCode::FAILURE
    }
}

/// The error and its causes, without those that an earlier one already quotes.
fn explain(error: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in error.chain().map(ToString::to_string) {
        if text.is_empty() {
            text = cause;
        } else if !text.contains(&cause) {
            text = format!("{text}: {cause}");
        }
    }
    text
}

pub async fn check(config: Result<Config>, privilege: Privilege) -> ExitCode {
    let mut report = Report { problems: vec![] };
    let config = config.unwrap_or_else(|error| {
        report.problem(&explain(&error));
        Config::default()
    });
    if !config.enabled {
        report.note("pinentry-bio is turned off in config.toml");
    }

    // These need files that are out of reach inside the sandbox.
    let agent = agent_settings().map(|settings| (uses_us(&settings), reuse(&settings)));
    let pinentry = proxy::try_pinentry(&config).await;
    let store = Store::open(privilege);

    match agent {
        Ok((agent, reuse)) => {
            match agent {
                // Fine for those who only use GnuPG inside WSL.
                Err(error) if cfg!(windows) => report.note(&format!("{error}\n    {IN_WSL}")),
                Err(error) => report.problem(&explain(&error)),
                Ok(text) => report.works(text),
            }
            report.note(&reuse);
        }
        Err(error) => {
            let broken = "Can't tell whether GnuPG uses pinentry-bio";
            report.add(broken, Err::<&str, _>(error));
        }
    }
    report.add(
        "Your passphrase window doesn't open",
        pinentry.map(|()| format!("Your passphrase window works ({})", config.pinentry)),
    );
    // From here on as in normal use, which also shows that the rest works inside it.
    sandbox::check(store.as_ref().ok().map(Store::folder), &report);
    match store {
        Ok(store) => store.report(&mut report).await,
        Err(error) => report.add(CANNOT_SAVE, Err::<&str, _>(error)),
    }
    auth::check(&mut report).await;
    report.finish()
}

const IN_WSL: &str = "If you use GnuPG in WSL, add this to ~/.gnupg/gpg-agent.conf there:\n        pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe";
pub const CANNOT_SAVE: &str = "Can't save passphrases";

/// As `gpgconf --list-dirs sysconfdir` says for each system's own package, or Homebrew's.
const SYSTEM_GNUPG: &str = if cfg!(windows) {
    r"C:\ProgramData\GNU\etc\gnupg"
} else if cfg!(any(target_os = "freebsd", target_os = "dragonfly")) {
    "/usr/local/etc/gnupg"
} else if cfg!(target_os = "macos") {
    "/opt/homebrew/etc/gnupg"
} else {
    "/etc/gnupg"
};

/// This user's `gpg-agent.conf`.
fn own_settings_file() -> Option<PathBuf> {
    let home = std::env::var_os("GNUPGHOME").filter(|home| !home.is_empty());
    let home = home.map(PathBuf::from).or_else(gnupg_folder)?;
    Some(home.join("gpg-agent.conf"))
}

#[cfg(unix)]
fn gnupg_folder() -> Option<PathBuf> {
    Some(crate::account::own().ok()??.home.join(".gnupg"))
}

#[cfg(windows)]
fn gnupg_folder() -> Option<PathBuf> {
    use crate::windows::{FOLDERID_RoamingAppData, folder};
    Some(folder(&FOLDERID_RoamingAppData).ok()?.join("gnupg"))
}

/// As people write it. Windows' own full form starts with `\\?\`.
fn shown(path: &Path) -> String {
    let path = path.display().to_string();
    path.strip_prefix(r"\\?\").unwrap_or(&path).into()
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
                return Err(error).with_context(|| format!("{} can't be read", file.display()));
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

fn uses_us(settings: &HashMap<String, String>) -> Result<&'static str> {
    let me = std::env::current_exe()?.canonicalize()?;
    let fix = format!(
        "dd this to {}:\n        pinentry-program {}\n    Then run: gpgconf --kill gpg-agent",
        own_settings_file()
            .unwrap_or_else(|| "gpg-agent.conf".into())
            .display(),
        shown(&me)
    );
    let Some(program) = settings.get("pinentry-program") else {
        bail!("GnuPG doesn't use pinentry-bio yet. A{fix}");
    };
    ensure!(
        std::fs::canonicalize(program).is_ok_and(|program| program == me),
        "GnuPG uses {program} instead of pinentry-bio.\n    To change that, a{fix}"
    );
    for (name, effect) in [
        ("no-allow-external-cache", "nothing can be saved"),
        (
            "ignore-cache-for-signing",
            "every signature asks for the passphrase",
        ),
    ] {
        ensure!(
            !settings.contains_key(name),
            "Because of `{name}` in gpg-agent.conf, {effect}. Remove that line."
        );
    }
    Ok("GnuPG uses pinentry-bio")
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
    if idle == 0 {
        return "GnuPG asks every time".into();
    }
    let mut time = duration(idle);
    if idle < longest {
        time = format!(
            "{time}, or up to {} while you keep using it",
            duration(longest)
        );
    }
    let advice = if idle > 3600 {
        ".\n    To make that 10 minutes, put `default-cache-ttl 600` in gpg-agent.conf."
    } else {
        ""
    };
    format!("After you unlock a key, GnuPG won't ask again for {time}{advice}")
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

pub fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}

pub fn list(privilege: Privilege) -> Result<()> {
    let store = Store::open(privilege)?;
    let _ = sandbox::start(Some(store.folder()), None);
    let keys = store.keys()?;
    if keys.is_empty() {
        println!("Nothing is saved");
    }
    print!("{}", table(keys.iter()));
    Ok(())
}

/// One line for each key, or nothing if there are none.
fn table<'a>(keys: impl Iterator<Item = &'a Key> + Clone) -> String {
    let named = |key: &'a Key| match &*key.name {
        "" => "(no name)",
        name => name,
    };
    let widths = keys.clone().map(|key| named(key).chars().count());
    let Some(width) = widths.max() else {
        return String::new();
    };
    let width = width.max("NAME".len());
    let rows = keys.map(|key| {
        let kind = match &*key.id {
            "" => "?",
            id if id.starts_with("s/") => "SSH",
            _ => "GPG",
        };
        let saved = if key.is_never { "never" } else { "yes" };
        let grip = key.id.get(2..).filter(|grip| is_keygrip(grip));
        let id = clean(grip.unwrap_or(&key.id));
        format!("{:width$}  {kind:4}  {saved:5}  {id}\n", named(key))
    });
    let title = format!("{:width$}  TYPE  SAVED  KEYGRIP\n", "NAME");
    iter::once(title).chain(rows).collect()
}

pub async fn forget(wanted: Option<OsString>, privilege: Privilege) -> Result<()> {
    let store = Store::open(privilege)?;
    let keys = store.keys()?;
    let ids = wanted
        .map(|wanted| identifiers(&wanted.to_string_lossy(), &keys))
        .transpose()?;
    let ids = ids.as_deref();
    let files = store.files_of(ids)?;
    let _ = sandbox::start(Some(store.folder()), None);
    if files.is_empty() {
        let which = ids.map_or("", |_| " for this key");
        println!("Nothing is saved{which}");
        return Ok(());
    }

    let never = files.iter().filter(|file| file.ends_with("never")).count();
    let entries = files.iter().filter(|file| !file.contains('.')).count();
    ensure!(std::io::stdin().is_terminal(), "run this in a terminal");
    let what = match (
        counted(entries, "saved passphrase"),
        counted(never, "\"Never\" choice"),
    ) {
        _ if entries + never == 0 => "unfinished files".into(),
        (entries, _) if never == 0 => entries,
        (_, never) if entries == 0 => never,
        (entries, never) => format!("{entries} and {never}"),
    };
    println!("This deletes {what}. Your GPG keys stay.");
    if let Some(ids) = ids {
        print!("{}", table(keys.iter().filter(|key| ids.contains(&key.id))));
    }
    print!("Type yes to delete: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    ensure!(answer.trim() == "yes", "nothing was deleted");

    let all_gone = store.forget(ids).await?;
    println!("Deleted");
    if !all_gone {
        println!("Your keyring still has encrypted copies, but nothing can open them");
    }
    println!("To make GnuPG forget too, run: gpgconf --kill gpg-agent");
    Ok(())
}

fn is_keygrip(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// `wanted` is a keygrip, part of a name or a whole identifier. `GnuPG` puts a letter before the
/// keygrip, depending on what the passphrase is for.
fn identifiers(wanted: &str, keys: &[Key]) -> Result<Vec<String>> {
    if wanted.as_bytes().get(1) == Some(&b'/') {
        return Ok(vec![wanted.into()]);
    }
    if is_keygrip(wanted) {
        let grip = wanted.to_ascii_uppercase();
        return Ok(["n", "u", "s"].map(|kind| format!("{kind}/{grip}")).into());
    }
    // As the names are kept, so that "<alice@example.org>" is found too.
    let part = clean(wanted).to_lowercase();
    let matches = |key: &&Key| key.name.to_lowercase().contains(&part);
    let ids: Vec<_> = keys
        .iter()
        .filter(matches)
        .map(|key| key.id.clone())
        .collect();
    ensure!(
        !part.trim().is_empty() && !ids.is_empty(),
        "nothing saved has that name or keygrip. To see what is, run: pinentry-bio --list"
    );
    Ok(ids)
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
        assert!(reuse(&found).contains("again for 60 seconds, or up to 2 hours"));
        assert!(!reuse(&settings("")).contains("default-cache-ttl"));
        assert!(reuse(&settings("default-cache-ttl 0")).contains("asks every time"));
        let long = "default-cache-ttl 34560000\nmax-cache-ttl 34560000";
        assert!(reuse(&settings(long)).contains("again for 400 days."));
        assert!(!reuse(&settings("default-cache-ttl 34560000")).contains("400 days"));
    }

    #[test]
    fn keys_to_forget() -> Result<()> {
        let grip = "A".repeat(40);
        let key = |id: &str, name: &str, is_never| Key {
            id: id.into(),
            name: name.into(),
            is_never,
        };
        let keys = [
            key("n/KEY", "", false),
            key(&format!("n/{grip}"), "Alice (alice@example.org)", false),
            key("s/B", "\u{e4}lice@laptop", true),
        ];
        assert_eq!(identifiers("s/Sab", &keys)?, ["s/Sab"]);
        assert_eq!(identifiers(&"a".repeat(40), &[])?[1], format!("u/{grip}"));
        assert_eq!(identifiers("LICE", &keys)?.len(), 2);
        assert_eq!(identifiers("\u{c4}lice", &keys)?, ["s/B"]);
        assert_eq!(identifiers("<alice@example.org>", &keys)?.len(), 1);
        for bad in ["", " ", "bob", &grip[1..]] {
            assert!(identifiers(bad, &keys).is_err());
        }
        assert_eq!(
            table(keys.iter()),
            format!(
                "NAME                       TYPE  SAVED  KEYGRIP\n\
                 (no name)                  GPG   yes    n/KEY\n\
                 Alice (alice@example.org)  GPG   yes    {grip}\n\
                 \u{e4}lice@laptop               SSH   never  s/B\n"
            )
        );
        assert_eq!(table([].iter()), "");
        Ok(())
    }
}
