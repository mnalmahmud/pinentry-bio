//! What the dialogs say: which program wants which key. This helps to notice a
//! request that was not expected, but proves nothing. A program can take any name, and can
//! start us itself with any description.
use std::{
    collections::HashMap,
    env,
    fmt::{self, Display, Formatter},
    fs, iter,
};

/// Never worth naming: what the person ran in them, or what opened them, is.
const SHELLS: [&str; 10] = [
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "login",
    "cmd",
    "powershell",
    "pwsh",
];
/// They start everything on a desktop, so naming them says nothing.
const DESKTOPS: [&str; 4] = ["systemd", "gnome-shell", "plasmashell", "explorer"];

/// Shown as "git, started by claude, wants to use your key Alice".
pub struct Request<'a> {
    pub asker: &'a Asker,
    /// What it wants, such as "use your key Alice".
    pub purpose: String,
}

impl<'a> Request<'a> {
    pub fn new(asker: &'a Asker, key: Option<&str>) -> Self {
        let purpose = key.map_or_else(
            || "use your saved passphrase".into(),
            |key| format!("use your key {key}"),
        );
        Self { asker, purpose }
    }
}

impl Display for Request<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let comma = if self.asker.starter.is_some() {
            ","
        } else {
            ""
        };
        write!(f, "{}{comma} wants to {}", self.asker, self.purpose)
    }
}

/// The program that asks, and the app or terminal it was started from.
#[derive(Debug, PartialEq, Eq)]
pub struct Asker {
    program: String,
    starter: Option<String>,
}

impl Default for Asker {
    fn default() -> Self {
        Self {
            program: "GnuPG".into(),
            starter: None,
        }
    }
}

impl Display for Asker {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.program)?;
        self.starter
            .iter()
            .try_for_each(|starter| write!(f, ", started by {starter}"))
    }
}

impl Asker {
    /// From names: the program that asked `gpg-agent`, then what started each one before.
    fn new(mut names: impl Iterator<Item = String>) -> Self {
        let Some(first) = names.next().filter(|name| !name.is_empty()) else {
            return Self::default();
        };
        let is_shell = |name: &String| SHELLS.contains(&&**name);
        let mut names = names.peekable();
        // Programs such as git use these to reach the key.
        let is_helper = first.starts_with("gpg") || first.starts_with("ssh");
        let user = names.next_if(|name| is_helper && !name.is_empty() && !is_shell(name));
        let program = user.unwrap_or(first);
        let starter = names
            .find(|name| !name.is_empty() && !is_shell(name) && *name != program)
            .filter(|name| !DESKTOPS.contains(&&**name));
        Self { program, starter }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Program {
    name: String,
    parent: u32,
    /// Such as `ttys001`. Unknown on Linux, where nothing needs it.
    terminal: String,
}

/// Knows the running programs. On FreeBSD it is not needed, because `GnuPG` cannot
/// tell there which one asks.
#[derive(Default)]
pub struct Programs(HashMap<u32, Program>);

impl Programs {
    #[cfg(windows)]
    pub fn running() -> Self {
        let known = crate::windows::programs().map(|(id, parent, name)| {
            let terminal = String::new();
            (
                id,
                Program {
                    name,
                    parent,
                    terminal,
                },
            )
        });
        let known = Self(known.collect());
        // An agent inside WSL names programs by Linux' numbers, which mean others here.
        let ours = known.find(std::process::id());
        match ours.and_then(|ours| known.find(ours.parent)) {
            Some(agent) if agent.name == "gpg-agent" => known,
            _ => Self::default(),
        }
    }

    /// Call it before opening the store. The program that asks waits for us, so it is
    /// included. Linux needs no list: see `find`.
    #[cfg(unix)]
    pub fn running() -> Self {
        if !cfg!(any(target_os = "macos", target_os = "openbsd")) {
            return Self::default();
        }
        let list = std::process::Command::new("/bin/ps")
            .args(["-ax", "-o", "pid=", "-o", "ppid="])
            .args(["-o", "tty=", "-o", "comm="])
            .output();
        let list = list.map_or_default(|list| list.stdout);
        let list = String::from_utf8_lossy(&list);
        Self(list.lines().filter_map(parse_ps).collect())
    }

    fn find(&self, id: u32) -> Option<Program> {
        if cfg!(target_os = "linux") && self.0.is_empty() {
            // Not `stat`, for which AppArmor would have to let us look into the program.
            let status = fs::read(format!("/proc/{id}/status")).ok()?;
            return parse_status(&String::from_utf8_lossy(&status));
        }
        self.0.get(&id).cloned()
    }

    /// The names of a program and of everything it was started from, without the system's
    /// first one. The limit is for a list that is out of date and leads in a circle.
    fn names(&self, id: u32) -> impl Iterator<Item = String> {
        let parent = |program: &Program| self.find(program.parent).filter(|_| program.parent > 1);
        iter::successors(self.find(id), parent)
            .take(30)
            .map(|program| clean(&program.name))
    }

    /// `owner` is `GnuPG`'s option: a process number, `/`, and more.
    pub fn asker(&self, owner: &[u8]) -> Asker {
        let id = owner.split(|byte| *byte == b'/').next();
        let id = id.and_then(|id| std::str::from_utf8(id).ok()?.parse().ok());
        Asker::new(id.into_iter().flat_map(|id| self.names(id)))
    }

    /// Whether to ask in the terminal, because the person is not at this Mac. Elsewhere a
    /// missing display already says so. `gpg-agent` tells us only which terminal it is.
    /// shortcut: misses a tmux started over SSH, so `PINENTRY_USER_DATA` can say it too,
    /// as for pinentry-mac.
    pub fn over_ssh(&self) -> bool {
        let get = |name| env::var(name).unwrap_or_default();
        cfg!(target_os = "macos")
            && (get("PINENTRY_USER_DATA").contains("USE_CURSES=1")
                || self.is_ssh(get("GPG_TTY").trim_start_matches("/dev/")))
    }

    fn is_ssh(&self, terminal: &str) -> bool {
        let mut there = self.0.iter().filter(|(_, it)| it.terminal == terminal);
        there.any(|(id, _)| self.names(*id).any(|name| name.starts_with("sshd")))
    }
}

/// A line of `ps`: number, parent, terminal, and a name, on macOS with its folder. Login
/// shells have a `-` before theirs.
#[cfg(any(unix, test))]
fn parse_ps(line: &str) -> Option<(u32, Program)> {
    let (id, rest) = line.trim().split_once(' ')?;
    let (parent, rest) = rest.trim_start().split_once(' ')?;
    let (terminal, path) = rest.trim_start().split_once(' ')?;
    let name = path.trim().trim_start_matches('-').rsplit('/').next()?;
    let program = Program {
        name: name.into(),
        parent: parent.parse().ok()?,
        terminal: terminal.into(),
    };
    Some((id.parse().ok()?, program))
}

/// `/proc/N/status`: lines such as `Name:` and a tab, then the name.
fn parse_status(status: &str) -> Option<Program> {
    let get = |field| {
        let mut lines = status.lines();
        lines.find_map(|line| line.strip_prefix(field)?.strip_prefix(":\t"))
    };
    Some(Program {
        name: get("Name")?.into(),
        parent: get("PPid")?.parse().ok()?,
        terminal: String::new(),
    })
}

/// The key's name in `GnuPG`'s description. The first line asks for the passphrase, in any
/// language. Then comes `"Alice <alice@example.org>"`, or for SSH a fingerprint and `(name)`.
pub fn key_name(description: &[u8]) -> Option<String> {
    let description = String::from_utf8_lossy(description);
    let lines: Vec<_> = description.lines().skip(1).take(2).map(str::trim).collect();
    let named = lines.iter().find_map(|line| {
        let quoted = line
            .strip_prefix('"')
            .and_then(|line| line.strip_suffix('"'));
        let name = quoted.or_else(|| line.strip_prefix('(')?.strip_suffix(')'));
        name.filter(|name| !name.is_empty())
    });
    let name = clean(named.or_else(|| lines.first().copied())?);
    (!name.trim().is_empty()).then_some(name)
}

/// Dialogs may take `<` and `&` for formatting. Invisible characters could reorder the text.
fn clean(text: &str) -> String {
    text.chars()
        .take(100)
        .filter_map(|char| match char {
            '<' => Some('('),
            '>' => Some(')'),
            '&' => Some('+'),
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' => None,
            _ => (!char.is_control()).then_some(char),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_both_formats() {
        let expected = |name: &str, terminal: &str| Program {
            name: name.into(),
            parent: 10,
            terminal: terminal.into(),
        };
        let status = "Name:\tMy (app\nUmask:\t0022\nPid:\t20\nPPid:\t10\n";
        assert_eq!(parse_status(status), Some(expected("My (app", "")));
        assert_eq!(parse_status("Name:\tx\n"), None);
        for (line, name) in [
            ("   20    10 ttys001  /Apps/My App/git", "git"),
            ("20 10 ttys001 -zsh ", "zsh"),
            (" 20 10 ttys001 gpg", "gpg"),
        ] {
            assert_eq!(parse_ps(line), Some((20, expected(name, "ttys001"))));
        }
        assert_eq!(parse_ps("x"), None);
    }

    /// With real programs, as `ps` or Linux itself reports them.
    #[cfg(all(unix, not(target_os = "freebsd")))]
    #[test]
    fn names_what_started_gpg() -> anyhow::Result<()> {
        use std::process::Command;
        let folder = tempfile::tempdir()?;
        let gpg = folder.path().join("gpg-test");
        // Not our own copy: a program that another test starts meanwhile would hold it open.
        let copied = Command::new("cp").arg("/bin/sleep").arg(&gpg).status()?;
        assert!(copied.success());
        let mut child = Command::new(&gpg).arg("60").spawn()?;
        let programs = Programs::running();
        let name = |id: u32| programs.asker(format!("{id}/1000 host").as_bytes());
        let (ours, theirs) = (name(std::process::id()), name(child.id()));
        child.kill()?;
        child.wait()?;
        assert_ne!(ours, Asker::default());
        assert_eq!(theirs, ours);
        for unclear in ["", "x", "4294967295/0 host"] {
            assert_eq!(programs.asker(unclear.as_bytes()), Asker::default());
        }
        Ok(())
    }

    #[test]
    fn names_what_started_it() {
        for (names, shown) in [
            (
                &["git", "zsh", "claude", "node"][..],
                "git, started by claude",
            ),
            (&["gpg", "git", "git", "sh", "code"], "git, started by code"),
            (
                &["ssh", "git", "bash", "login", "Terminal"],
                "git, started by Terminal",
            ),
            (&["gpg2", "zsh", "kitty"], "gpg2, started by kitty"),
            (&["thunderbird", "systemd"], "thunderbird"),
            (&["git", "zsh", "plasmashell", "sddm"], "git"),
            (&["git"], "git"),
            (&["", "zsh"], "GnuPG"),
            (&[], "GnuPG"),
        ] {
            let names = names.iter().map(ToString::to_string);
            assert_eq!(Asker::new(names).to_string(), shown);
        }
    }

    #[test]
    fn knows_who_came_over_ssh() {
        let list = "1 0 ?? /sbin/launchd\n5 1 ?? sshd-session: al [priv]\n6 5 ?? sshd-session: al@ttys001\n\
                    7 6 ttys001 -zsh\n8 1 ?? /Apps/Terminal\n9 8 ttys002 login\n10 9 ttys002 -zsh\n\
                    11 10 ttys002 ssh\n20 21 ttys003 a\n21 20 ttys003 b\n";
        let programs = Programs(list.lines().filter_map(parse_ps).collect());
        assert!(programs.is_ssh("ttys001"));
        for here in ["ttys002", "ttys003", "ttys009", ""] {
            assert!(!programs.is_ssh(here), "{here}");
        }
    }

    #[test]
    fn names_the_key() {
        for (description, name) in [
            (
                "Please:\n\"A & B <a@b.c>\"\n255-bit EDDSA key, ID 12AB,\ncreated 2026-01-01.\n",
                Some("A + B (a@b.c)"),
            ),
            (
                "Please:\n  SHA256:abc\n  (alice@laptop)",
                Some("alice@laptop"),
            ),
            ("Please:\n  SHA256:abc\n  ()", Some("SHA256:abc")),
            ("Please:\nsomething", Some("something")),
            ("", None),
            ("One line", None),
            ("One line\n \u{202e}\n", None),
        ] {
            assert_eq!(key_name(description.as_bytes()).as_deref(), name);
        }
        let long = key_name(format!("x\n{}", "\u{e9}".repeat(5000)).as_bytes());
        assert_eq!(long.map(|name| name.chars().count()), Some(100));
        let claude = Asker {
            program: "git".into(),
            starter: Some("claude".into()),
        };
        assert_eq!(
            Request::new(&claude, Some("Alice")).to_string(),
            "git, started by claude, wants to use your key Alice"
        );
        assert_eq!(
            Request::new(&Asker::default(), None).to_string(),
            "GnuPG wants to use your saved passphrase"
        );
    }
}
