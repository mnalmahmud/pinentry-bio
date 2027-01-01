//! `--check`: what works, and how to fix what does not. `--list`, `--forget` and
//! `--forget-all`: entries.
use crate::{
    auth::{self, request::clean},
    config::Config,
    key::KeyIdentifier,
    outside,
    privilege::Privilege,
    proxy,
    report::{CANNOT_SAVE, Report, counted, explain},
    store::{SavedKey, Store, Which},
};
use anyhow::{Context as _, Result, bail, ensure};
use std::{
    collections::HashMap,
    ffi::OsStr,
    io::{IsTerminal as _, Write as _},
    iter,
    path::{Path, PathBuf},
    process::ExitCode,
};

pub async fn check(config: Result<Config>, privilege: Privilege) -> ExitCode {
    let mut report = Report::default();
    let config = config.unwrap_or_else(|error| {
        report.problem(&explain(&error));
        Config::default()
    });

    let agent = agent_settings().map(|settings| (uses_us(&settings), reuses(&settings)));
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
            for line in reuse {
                report.note(&line);
            }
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
    #[cfg(target_os = "linux")]
    report_selinux(&report);
    #[cfg(target_os = "linux")]
    report_log(&mut report);
    match store {
        Ok(store) => store.report(&mut report, config.rule()).await,
        Err(error) => report.add(CANNOT_SAVE, Err::<&str, _>(error)),
    }
    auth::check(&mut report, config.fingerprint_only).await;
    report.finish()
}

/// Says nothing where it is off, which is fine.
#[cfg(target_os = "linux")]
fn report_selinux(report: &Report) {
    let label = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    if label.contains(":pinentry_bio") {
        report.works("SELinux is on");
    } else if label.contains(':') {
        report.note("SELinux protection is missing. Install pinentry-bio again.");
    }
}

/// Writing to the log never fails, so without this nobody would notice that it is missing.
#[cfg(target_os = "linux")]
fn report_log(report: &mut Report) {
    let log = std::os::unix::net::UnixDatagram::unbound();
    if log.and_then(|log| log.connect("/dev/log")).is_err() {
        report.problem(
            "There is no system log, so you can't see which program used a saved passphrase. \
             Start one, such as syslog-ng or rsyslog.",
        );
    }
}

const IN_WSL: &str = "If you use GnuPG in WSL, add this to ~/.gnupg/gpg-agent.conf there:\n        pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe";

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
        // This much SELinux allows us. Only another program may read it.
        if file.try_exists().is_ok_and(|exists| !exists) {
            continue;
        }
        let text = outside::read(&file);
        let text = text.with_context(|| format!("{} can't be read", file.display()))?;
        settings.extend(parse_settings(&text));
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
        "dd this to {}:\n        pinentry-program {}\n    Then run: gpgconf --kill gpg-agent; gpgconf --launch gpg-agent",
        own_settings_file()
            .unwrap_or_else(|| "gpg-agent.conf".into())
            .display(),
        shown(&me)
    );
    let Some(program) = settings
        .get("pinentry-program")
        .filter(|program| !program.is_empty())
    else {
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

/// How long `gpg-agent` itself answers without asking anybody. SSH keys have their own settings.
fn reuses(settings: &HashMap<String, String>) -> Vec<String> {
    if settings.contains_key("enable-ssh-support") {
        vec![
            reuse(settings, "a GPG key", "", 600),
            reuse(settings, "an SSH key", "-ssh", 1800),
        ]
    } else {
        vec![reuse(settings, "a key", "", 600)]
    }
}

fn reuse(settings: &HashMap<String, String>, key: &str, suffix: &str, usual: u64) -> String {
    let seconds = |name, default| {
        settings
            .get(&format!("{name}{suffix}"))
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let longest: u64 = seconds("max-cache-ttl", 7200);
    let idle = seconds("default-cache-ttl", usual).min(longest);
    if idle == 0 {
        return format!("GnuPG asks every time you use {key}");
    }
    let mut time = duration(idle);
    if idle < longest {
        time = format!(
            "{time}, or up to {} while you keep using it",
            duration(longest)
        );
    }
    let advice = if idle > 3600 {
        format!(
            ".\n    To make that 10 minutes, put `default-cache-ttl{suffix} 600` in gpg-agent.conf."
        )
    } else {
        String::new()
    };
    format!("After you unlock {key}, GnuPG won't ask again for {time}{advice}")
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

pub fn list(privilege: Privilege) -> Result<()> {
    let store = Store::open(privilege)?;
    let keys = store.keys()?;
    if keys.is_empty() {
        println!("Nothing is saved");
    }
    print!("{}", table(keys.iter()));
    Ok(())
}

/// One line for each key, or nothing if there are none.
fn table<'a>(keys: impl Iterator<Item = &'a SavedKey> + Clone) -> String {
    let named = |key: &'a SavedKey| match &*key.name {
        "" => "(no name)",
        name => name,
    };
    let widths = keys.clone().map(|key| named(key).chars().count());
    let Some(width) = widths.max() else {
        return String::new();
    };
    let width = width.max("NAME".len());
    let rows = keys.map(|key| {
        let kind = match &key.id {
            None => "?",
            Some(id) if id.is_ssh() => "SSH",
            Some(_) => "GPG",
        };
        let saved = match key.id {
            None => "?",
            Some(_) if key.is_never => "never",
            Some(_) => "yes",
        };
        let id = clean(key.id.as_ref().map_or("", KeyIdentifier::shown));
        format!("{:width$}  {kind:4}  {saved:5}  {id}\n", named(key))
    });
    let title = format!("{:width$}  TYPE  SAVED  KEYGRIP\n", "NAME");
    iter::once(title).chain(rows).collect()
}

/// `wanted` is a keygrip, part of a name or a whole identifier.
pub async fn forget(wanted: &OsStr, privilege: Privilege) -> Result<()> {
    let store = Store::open(privilege)?;
    let keys = store.keys()?;
    let ids = identifiers(&wanted.to_string_lossy(), &keys)?;
    delete(&store, &keys, &Which::Keys(ids)).await
}

pub async fn forget_all(privilege: Privilege) -> Result<()> {
    let store = Store::open(privilege)?;
    delete(&store, &store.keys()?, &Which::Everything).await
}

/// Says what goes, and asks first.
async fn delete(store: &Store, keys: &[SavedKey], which: &Which) -> Result<()> {
    let chosen = keys.iter().filter(|key| which.includes(key));
    if !store.has_files_of(which)? {
        // The keyring or Keychain can have leftovers, such as what version 2 saved on a Mac.
        // Nothing can open them, so this asks and says nothing.
        let _ = store.forget(which).await;
        println!(
            "Nothing is saved{}",
            match which {
                Which::Everything => "",
                Which::Keys(_) => " for this key",
            }
        );
        return Ok(());
    }

    let never = chosen.clone().filter(|key| key.is_never).count();
    let entries = chosen.clone().count() - never;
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
    if matches!(which, Which::Keys(_)) {
        print!("{}", table(chosen));
    }
    print!("Type yes to delete: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    ensure!(answer.trim() == "yes", "nothing was deleted");

    let all_gone = store.forget(which).await?;
    println!("Deleted");
    if !all_gone {
        let place = if cfg!(target_os = "macos") {
            "Keychain"
        } else {
            "keyring"
        };
        println!("Your {place} still has encrypted copies, but nothing can open them");
    }
    println!("To make GnuPG forget too, run: gpgconf --reload gpg-agent");
    Ok(())
}

/// `wanted` is a keygrip, part of a name or a whole identifier.
fn identifiers(wanted: &str, keys: &[SavedKey]) -> Result<Vec<KeyIdentifier>> {
    if let Some(id) = KeyIdentifier::typed(wanted) {
        return Ok(vec![id]);
    }
    if let Some(both) = KeyIdentifier::of_keygrip(wanted) {
        return Ok(both.into());
    }
    // As the names are kept, so that "<alice@example.org>" is found too.
    let part = clean(wanted).to_lowercase();
    let matches = |key: &&SavedKey| key.name.to_lowercase().contains(&part);
    let ids: Vec<_> = keys
        .iter()
        .filter(matches)
        .filter_map(|key| key.id.clone())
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
        let reuse = |text: &str| reuses(&settings(text)).join("\n");
        assert!(reuse("default-cache-ttl 60").contains("again for 60 seconds, or up to 2 hours"));
        assert!(!reuse("").contains("default-cache-ttl") && !reuse("").contains("SSH"));
        assert!(reuse("default-cache-ttl 0").contains("asks every time"));
        let long = "default-cache-ttl 34560000\nmax-cache-ttl 34560000";
        assert!(reuse(long).contains("again for 400 days."));
        assert!(!reuse("default-cache-ttl 34560000").contains("400 days"));
        let both = reuse("enable-ssh-support\ndefault-cache-ttl 0\nmax-cache-ttl-ssh 1200");
        assert_eq!(
            both,
            "GnuPG asks every time you use a GPG key\n\
             After you unlock an SSH key, GnuPG won't ask again for 20 minutes"
        );
    }

    #[test]
    fn keys_to_forget() -> Result<()> {
        let grip = "A".repeat(40);
        let key = |id: &str, name: &str, is_never| SavedKey {
            file: String::new(),
            id: KeyIdentifier::parse(id.as_bytes()),
            name: name.into(),
            is_never,
        };
        let keys = [
            key("n/KEY", "", false),
            key(&format!("n/{grip}"), "Alice (alice@example.org)", false),
            key("s/B", "\u{e4}lice@laptop", true),
        ];
        let found = |wanted: &str| -> Result<Vec<String>> {
            let ids = identifiers(wanted, &keys)?;
            Ok(ids.iter().map(|id| id.as_str().into()).collect())
        };
        assert_eq!(found("s/Sab")?, ["s/Sab"]);
        assert_eq!(
            found(&format!("n/{}", "a".repeat(40)))?,
            [format!("n/{grip}")]
        );
        assert_eq!(found(&"a".repeat(40))?[1], format!("s/{grip}"));
        assert_eq!(found("LICE")?.len(), 2);
        assert_eq!(found("\u{c4}lice")?, ["s/B"]);
        assert_eq!(found("<alice@example.org>")?.len(), 1);
        for bad in ["", " ", "bob", "A/B", &grip[1..]] {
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
