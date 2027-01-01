//! What the dialogs say: which program wants which key. This helps to notice a
//! request that was not expected, but proves nothing. A program can take any name, and can
//! start us itself with any description.
mod command;
mod git;
mod programs;

pub use programs::{asker, over_ssh};
use std::{
    fmt::{self, Display, Formatter},
    path::{MAIN_SEPARATOR, Path},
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

/// Shown as "git commit in ~/work, started by claude, wants to use your key Alice", and below
/// it "On main: Fix the login".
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

    /// Last and on its own line, because a dialog may not have room for all.
    pub fn branch_and_message(&self) -> String {
        let text = self.asker.branch_and_message.as_ref();
        text.map_or_default(|text| format!("\n\n{text}"))
    }
}

impl Display for Request<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let comma = if self.asker.starter.is_some() {
            ","
        } else {
            ""
        };
        write!(f, "{}{comma} wants to {}", self.asker, self.purpose)?;
        f.write_str(&self.branch_and_message())
    }
}

/// The program that asks, its folder, and the app or terminal it was started from.
#[derive(Debug, PartialEq, Eq)]
pub struct Asker {
    program: String,
    folder: Option<String>,
    starter: Option<String>,
    /// `GnuPG`'s own words if the request is from another computer or a web browser.
    pub origin: Option<String>,
    /// Every program from the one that asked back to the first, such as "gpg < git < zsh". Only
    /// for the log: a dialog has no room for it.
    pub chain: String,
    /// What git is about to sign. Only for the dialog: the log keeps no commit messages.
    branch_and_message: Option<String>,
}

impl Default for Asker {
    fn default() -> Self {
        Self {
            program: "GnuPG".into(),
            folder: None,
            starter: None,
            origin: None,
            chain: String::new(),
            branch_and_message: None,
        }
    }
}

impl Display for Asker {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.program)?;
        if let Some(folder) = &self.folder {
            write!(f, " in {folder}")?;
        }
        if let Some(starter) = &self.starter {
            write!(f, ", started by {starter}")?;
        }
        if let Some(origin) = &self.origin {
            write!(f, " ({origin})")?;
        }
        Ok(())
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
        let user = names.next_if(|name| is_helper(&first) && !name.is_empty() && !is_shell(name));
        let program = user.unwrap_or(first);
        let starter = names
            .find(|name| !name.is_empty() && !is_shell(name) && *name != program)
            .filter(|name| !DESKTOPS.contains(&&**name));
        Self {
            program,
            starter,
            ..Self::default()
        }
    }
}

/// Programs such as git use these to reach the key, and start them in their own folder.
fn is_helper(name: &str) -> bool {
    name.starts_with("gpg") || name.starts_with("ssh")
}

/// The most letters of a folder to show.
const FOLDER: usize = 40;

/// As people write it, and only its end if it is long. The home folder and the system's first
/// one say nothing.
fn shorten(folder: &Path, home: &Path) -> Option<String> {
    if folder == home || folder.parent().is_none() {
        return None;
    }
    let inside = folder.strip_prefix(home).ok();
    let inside = inside.filter(|_| home.parent().is_some());
    let path = inside.map_or_else(
        || folder.display().to_string(),
        |inside| format!("~{MAIN_SEPARATOR}{}", inside.display()),
    );
    let extra = path.chars().count().saturating_sub(FOLDER);
    if extra == 0 {
        return Some(clean(&path));
    }
    let end: String = path.chars().skip(extra).collect();
    let end = end.find(MAIN_SEPARATOR).map_or(&*end, |at| &end[at..]);
    Some(format!("\u{2026}{}", clean(end)))
}

/// `GnuPG` puts a line such as "Note: Request from a remote site." and an empty one before the
/// description, in any language. What follows can be from the other side, but this line is not.
fn split_origin(description: &str) -> (Option<&str>, &str) {
    match description.split_once("\n\n") {
        Some((note, rest)) if !note.contains('\n') && !rest.is_empty() => (Some(note), rest),
        _ => (None, description),
    }
}

/// Such as "Request from a remote site".
pub fn origin(description: &[u8]) -> Option<String> {
    let description = String::from_utf8_lossy(description);
    let note = split_origin(&description).0?;
    let note = note.split_once(": ").map_or(note, |(_, note)| note);
    Some(clean(note.trim_end_matches('.')))
}

/// The key's name in `GnuPG`'s description. The first line asks for the passphrase, in any
/// language. Then comes `"Alice <alice@example.org>"`, or for SSH a fingerprint and `(name)`.
pub fn key_name(description: &[u8]) -> Option<String> {
    let description = String::from_utf8_lossy(description);
    let lines = split_origin(&description).1.lines();
    let lines: Vec<_> = lines.skip(1).take(2).map(str::trim).collect();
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
pub fn clean(text: &str) -> String {
    text.chars()
        .filter_map(|char| match char {
            '<' => Some('('),
            '>' => Some(')'),
            '&' => Some('+'),
            '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' => None,
            _ => (!char.is_control()).then_some(char),
        })
        .take(100)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortens_folders() {
        let long = "/srv/projects/customers/example/website/shop";
        for (folder, shown) in [
            ("/home/al/work/shop", Some("~/work/shop")),
            ("/home/alice/work", Some("/home/alice/work")),
            ("/home/al", None),
            ("/", None),
            ("/a<b>\n", Some("/a(b)")),
            (
                long,
                Some("\u{2026}/projects/customers/example/website/shop"),
            ),
        ] {
            let own = |path: &str| path.replace('/', std::path::MAIN_SEPARATOR_STR);
            let found = shorten(Path::new(&own(folder)), Path::new(&own("/home/al")));
            assert_eq!(found, shown.map(own));
        }
        let one = shorten(Path::new(&format!("/{}", "x".repeat(200))), Path::new(""));
        assert_eq!(one.map(|name| name.chars().count()), Some(FOLDER + 1));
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
            ("One line\n \u{202e}\u{61c}\n", None),
        ] {
            assert_eq!(key_name(description.as_bytes()).as_deref(), name);
        }
        let long = key_name(format!("x\n{}", "\u{e9}".repeat(5000)).as_bytes());
        assert_eq!(long.map(|name| name.chars().count()), Some(100));
        assert_eq!(clean(&format!("{}Alice", "\u{200b}".repeat(100))), "Alice");
        let claude = Asker {
            program: "git".into(),
            folder: Some("~/work".into()),
            starter: Some("claude".into()),
            origin: None,
            chain: "gpg < git < claude".into(),
            branch_and_message: Some("On main: Fix it".into()),
        };
        assert_eq!(
            Request::new(&claude, Some("Alice")).to_string(),
            "git in ~/work, started by claude, wants to use your key Alice\n\nOn main: Fix it"
        );
        let remote =
            "Note: Request from a remote site.\n\nPlease:\n\"Alice\"\n255-bit\n".as_bytes();
        let ssh = Asker {
            program: "ssh".into(),
            starter: Some("kitty".into()),
            origin: origin(remote),
            ..Asker::default()
        };
        assert_eq!(
            Request::new(&ssh, key_name(remote).as_deref()).to_string(),
            "ssh, started by kitty (Request from a remote site), wants to use your key Alice"
        );
        for local in [
            "Please:\n\"A\"\n255-bit\n",
            "Please:\n\"A\"\n\nmore",
            "One line\n\n",
            "",
        ] {
            assert_eq!(origin(local.as_bytes()), None, "{local}");
        }
        assert_eq!(
            Request::new(&Asker::default(), None).to_string(),
            "GnuPG wants to use your saved passphrase"
        );
    }
}
