//! What the dialogs say: which program wants which key. This helps to notice a
//! request that was not expected, but proves nothing. A program can take any name, and can
//! start us itself with any description.
use std::{
    collections::HashMap,
    fmt::{self, Display, Formatter},
    fs,
    process::Command,
};

/// Rarely what the person started, so what they ran in it is not worth naming either.
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "fish", "ksh"];

/// Shown as "git wants to use your key Alice".
pub struct Request {
    pub program: String,
    /// What it wants, such as "use your key Alice".
    pub purpose: String,
}

impl Request {
    pub fn new(program: Option<&str>, key: Option<&str>) -> Self {
        Self {
            program: program.unwrap_or("GnuPG").into(),
            purpose: key.map_or_else(
                || "use your saved passphrase".into(),
                |key| format!("use your key {key}"),
            ),
        }
    }
}

impl Display for Request {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{} wants to {}", self.program, self.purpose)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Program {
    name: String,
    parent: u32,
}

/// Knows the names of running programs. On FreeBSD it is not needed, because `GnuPG` cannot
/// tell there which one asks.
#[derive(Default)]
pub struct Programs(HashMap<u32, Program>);

impl Programs {
    /// Call it before opening the store. The program that asks waits for us, so it is
    /// included. Linux needs no list: see `find`.
    pub fn running() -> Self {
        if !cfg!(any(target_os = "macos", target_os = "openbsd")) {
            return Self::default();
        }
        let list = Command::new("/bin/ps")
            .args(["-ax", "-o", "pid=", "-o", "ppid=", "-o", "comm="])
            .output();
        let list = list.map_or_default(|list| list.stdout);
        let list = String::from_utf8_lossy(&list);
        Self(list.lines().filter_map(parse_ps).collect())
    }

    fn find(&self, id: u32) -> Option<Program> {
        if cfg!(target_os = "linux") {
            // Not `stat`, for which AppArmor would have to let us look into the program.
            let status = fs::read(format!("/proc/{id}/status")).ok()?;
            return parse_status(&String::from_utf8_lossy(&status));
        }
        self.0.get(&id).cloned()
    }

    /// `owner` is `GnuPG`'s option: a process number, `/`, and more. Names what started
    /// gpg, such as git, unless that is a shell.
    pub fn name(&self, owner: &[u8]) -> Option<String> {
        let id = owner.split(|byte| *byte == b'/').next()?;
        let program = self.find(std::str::from_utf8(id).ok()?.parse().ok()?)?;
        let name = if program.name.starts_with("gpg") && program.parent > 1 {
            let caller = self.find(program.parent).map(|caller| caller.name);
            caller.filter(|name| !SHELLS.contains(&&**name))
        } else {
            None
        };
        Some(clean(&name.unwrap_or(program.name))).filter(|name| !name.is_empty())
    }
}

/// A line of `ps`: number, parent, and a name, on macOS with its folder. Login shells have
/// a `-` before theirs.
fn parse_ps(line: &str) -> Option<(u32, Program)> {
    let (id, rest) = line.trim().split_once(' ')?;
    let (parent, path) = rest.trim_start().split_once(' ')?;
    let name = path.trim().trim_start_matches('-').rsplit('/').next()?;
    let program = Program {
        name: name.into(),
        parent: parent.parse().ok()?,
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
        let expected = |name: &str, parent| {
            let name = name.into();
            Program { name, parent }
        };
        let status = "Name:\tMy (app\nUmask:\t0022\nPid:\t20\nPPid:\t10\n";
        assert_eq!(parse_status(status), Some(expected("My (app", 10)));
        assert_eq!(parse_status("Name:\tx\n"), None);
        for (line, name) in [
            ("   20    10 /Apps/My App/git", "git"),
            ("20 10 -zsh ", "zsh"),
            (" 20 10 gpg", "gpg"),
        ] {
            assert_eq!(parse_ps(line), Some((20, expected(name, 10))));
        }
        assert_eq!(parse_ps("x"), None);
    }

    /// With real programs, as `ps` or Linux itself reports them.
    #[cfg(not(target_os = "freebsd"))]
    #[test]
    fn names_what_started_gpg() -> anyhow::Result<()> {
        let folder = tempfile::tempdir()?;
        let gpg = folder.path().join("gpg-test");
        // Not our own copy: a program that another test starts meanwhile would hold it open.
        let copied = Command::new("cp").arg("/bin/sleep").arg(&gpg).status()?;
        assert!(copied.success());
        let mut child = Command::new(&gpg).arg("60").spawn()?;
        let programs = Programs::running();
        let name = |id: u32| programs.name(format!("{id}/1000 host").as_bytes());
        let (ours, theirs) = (name(std::process::id()), name(child.id()));
        child.kill()?;
        child.wait()?;
        assert!(ours.is_some());
        assert_eq!(theirs, ours);
        for unclear in ["", "x", "4294967295/0 host"] {
            assert_eq!(programs.name(unclear.as_bytes()), None);
        }
        Ok(())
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
        assert_eq!(
            Request::new(Some("git"), Some("Alice")).to_string(),
            "git wants to use your key Alice"
        );
        assert_eq!(
            Request::new(None, None).to_string(),
            "GnuPG wants to use your saved passphrase"
        );
    }
}
