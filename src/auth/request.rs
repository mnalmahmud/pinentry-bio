//! What the dialogs say: which program wants which key. This helps to notice a
//! request that was not expected, but proves nothing. A program can take any name, and can
//! start us itself with any description.
use std::{
    collections::HashMap,
    env,
    fmt::{self, Display, Formatter},
    fs, iter,
    path::{Path, PathBuf},
    process::Command,
};

/// Never worth naming: what the person ran in them, or what opened them, is.
const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "fish", "ksh", "login"];
/// They start everything on a desktop, so naming them says nothing.
const DESKTOPS: [&str; 3] = ["systemd", "gnome-shell", "plasmashell"];

/// Shown as "git in ~/work, started by claude, wants to use your key Alice".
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

/// The program that asks, its folder, and the app or terminal it was started from.
#[derive(Debug, PartialEq, Eq)]
pub struct Asker {
    program: String,
    folder: Option<String>,
    starter: Option<String>,
}

impl Default for Asker {
    fn default() -> Self {
        Self {
            program: "GnuPG".into(),
            folder: None,
            starter: None,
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
            folder: None,
            starter,
        }
    }
}

/// Programs such as git use these to reach the key, and start them in their own folder.
fn is_helper(name: &str) -> bool {
    name.starts_with("gpg") || name.starts_with("ssh")
}

#[derive(Clone, Debug, PartialEq)]
struct Program {
    name: String,
    parent: u32,
    /// Such as `ttys001`. Unknown on Linux, where nothing needs it.
    terminal: String,
}

/// Knows the running programs. On Windows it is not needed, because `GnuPG` cannot
/// tell there which one asks.
#[derive(Default)]
pub struct Programs {
    list: HashMap<u32, Program>,
    /// Where the helpers were started, as shown to the person.
    folders: HashMap<u32, String>,
}

impl Programs {
    /// Call it before opening the store and before the sandbox, which lets us see neither
    /// list nor folders. The program that asks waits for us, so it is included.
    pub fn running() -> Self {
        let mut programs = Self {
            list: list(),
            ..Self::default()
        };
        let home = env::home_dir().unwrap_or_default();
        let shown = |id| {
            let helper = programs.find(id).filter(|it| is_helper(&it.name));
            helper.and_then(|_| shorten(&folder_of(id)?, &home))
        };
        let ids = cfg_select! {
            target_os = "linux" => own_programs(),
            _ => programs.list.keys().copied(),
        };
        programs.folders = ids.filter_map(|id| Some((id, shown(id)?))).collect();
        programs
    }

    fn find(&self, id: u32) -> Option<Program> {
        if cfg!(target_os = "linux") && self.list.is_empty() {
            let status = fs::read(format!("/proc/{id}/status")).ok()?;
            return parse_status(&String::from_utf8_lossy(&status));
        }
        self.list.get(&id).cloned()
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
        let id: Option<u32> = id.and_then(|id| std::str::from_utf8(id).ok()?.parse().ok());
        Asker {
            folder: id.and_then(|id| self.folders.get(&id).cloned()),
            ..Asker::new(id.into_iter().flat_map(|id| self.names(id)))
        }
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
        let mut there = self.list.iter().filter(|(_, it)| it.terminal == terminal);
        there.any(|(id, _)| self.names(*id).any(|name| name.starts_with("sshd")))
    }
}

/// Linux needs no list: see `find`.
fn list() -> HashMap<u32, Program> {
    if cfg!(any(target_os = "linux", windows)) {
        return HashMap::new();
    }
    let list = Command::new("/bin/ps")
        .args(["-ax", "-o", "pid=", "-o", "ppid="])
        .args(["-o", "tty=", "-o", "comm="])
        .output();
    let list = list.map_or_default(|list| list.stdout);
    let list = String::from_utf8_lossy(&list);
    list.lines().filter_map(parse_ps).collect()
}

/// Only this user's, because the system hides the folders of all others.
#[cfg(target_os = "linux")]
fn own_programs() -> impl Iterator<Item = u32> {
    use std::os::unix::fs::MetadataExt as _;
    let user = nix::unistd::getuid().as_raw();
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    let own = all.filter(move |file| file.metadata().is_ok_and(|it| it.uid() == user));
    own.filter_map(|file| file.file_name().to_str()?.parse().ok())
}

/// The folder a program was started in, or moved to.
fn folder_of(id: u32) -> Option<PathBuf> {
    cfg_select! {
        target_os = "macos" => {
            use nix::libc;
            let id = id.try_into().ok()?;
            let size = size_of::<libc::proc_vnodepathinfo>().try_into().ok()?;
            // SAFETY: it is plain numbers, for which zero is fine.
            let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
            let place = (&raw mut info).cast();
            // SAFETY: the call writes at most `size` bytes to `info`.
            let written = unsafe {
                libc::proc_pidinfo(id, libc::PROC_PIDVNODEPATHINFO, 0, place, size)
            };
            (written == size).then(|| path_from(info.pvi_cdir.vip_path.as_flattened()))?
        }
        target_os = "freebsd" => {
            use nix::libc;
            use std::ptr;
            let which = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_CWD, id.try_into().ok()?];
            // SAFETY: it is plain numbers, for which zero is fine.
            let mut info: libc::kinfo_file = unsafe { std::mem::zeroed() };
            let mut size = size_of::<libc::kinfo_file>();
            let place = (&raw mut info).cast();
            // SAFETY: the call reads four numbers and writes at most `size` bytes to `info`.
            let result = unsafe {
                libc::sysctl(which.as_ptr(), 4, place, &raw mut size, ptr::null_mut(), 0)
            };
            (result == 0).then(|| path_from(&info.kf_path))?
        }
        any(target_os = "openbsd", target_os = "dragonfly") => {
            use nix::libc;
            use std::ptr;
            let id = id.try_into().ok()?;
            #[cfg(target_os = "openbsd")]
            let which = [libc::CTL_KERN, libc::KERN_PROC_CWD, id];
            #[cfg(target_os = "dragonfly")]
            let which = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_CWD, id];
            let count = which.len().try_into().ok()?;
            // The system's longest path.
            let mut path: [libc::c_char; 1024] = [0; 1024];
            let mut size = path.len();
            let place = path.as_mut_ptr().cast();
            // SAFETY: the call reads `count` numbers and writes at most `size` bytes to `path`.
            let result = unsafe {
                libc::sysctl(which.as_ptr(), count, place, &raw mut size, ptr::null_mut(), 0)
            };
            (result == 0).then(|| path_from(&path))?
        }
        // Linux. Windows has no program to ask about.
        _ => fs::read_link(format!("/proc/{id}/cwd")).ok(),
    }
}

/// From a system's text, which ends with a zero.
#[cfg(all(unix, not(target_os = "linux")))]
fn path_from(text: &[nix::libc::c_char]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt as _;
    let text = text.iter().map(|letter| letter.cast_unsigned());
    let text: Vec<_> = text.take_while(|letter| *letter != 0).collect();
    (!text.is_empty()).then(|| std::ffi::OsString::from_vec(text).into())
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
        |inside| format!("~/{}", inside.display()),
    );
    let extra = path.chars().count().saturating_sub(FOLDER);
    if extra == 0 {
        return Some(clean(&path));
    }
    let end: String = path.chars().skip(extra).collect();
    let end = end.find('/').map_or(&*end, |at| &end[at..]);
    Some(format!("\u{2026}{}", clean(end)))
}

/// A line of `ps`: number, parent, terminal, and a name, on macOS with its folder. Login
/// shells have a `-` before theirs.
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
    #[cfg(unix)]
    #[test]
    fn names_what_started_gpg() -> anyhow::Result<()> {
        let folder = tempfile::tempdir()?;
        let gpg = folder.path().join("gpg-test");
        // Not our own copy: a program that another test starts meanwhile would hold it open.
        // A shell, because `sleep` can be a part of a program that knows itself by name. The
        // Mac's `sh` starts another one.
        let shell = if cfg!(target_os = "macos") {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        let copied = Command::new("cp").arg(shell).arg(&gpg).status()?;
        assert!(copied.success());
        let work = folder.path().canonicalize()?.join("work");
        fs::create_dir(&work)?;
        let mut child = Command::new(&gpg)
            .args(["-c", "read x"])
            .current_dir(&work)
            .stdin(std::process::Stdio::piped())
            .spawn()?;
        let programs = Programs::running();
        let name = |id: u32| programs.asker(format!("{id}/1000 host").as_bytes());
        let (ours, theirs) = (name(std::process::id()), name(child.id()));
        child.kill()?;
        child.wait()?;
        assert_ne!(ours, Asker::default());
        assert_eq!(theirs.folder, shorten(&work, Path::new("/none")));
        assert!(theirs.folder.is_some() && ours.folder.is_none());
        assert_eq!(
            (theirs.program, theirs.starter),
            (ours.program, ours.starter)
        );
        for unclear in ["", "x", "4294967295/0 host"] {
            assert_eq!(programs.asker(unclear.as_bytes()), Asker::default());
        }
        Ok(())
    }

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
            let found = shorten(Path::new(folder), Path::new("/home/al"));
            assert_eq!(found.as_deref(), shown);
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
    fn knows_who_came_over_ssh() {
        let list = "1 0 ?? /sbin/launchd\n5 1 ?? sshd-session: al [priv]\n6 5 ?? sshd-session: al@ttys001\n\
                    7 6 ttys001 -zsh\n8 1 ?? /Apps/Terminal\n9 8 ttys002 login\n10 9 ttys002 -zsh\n\
                    11 10 ttys002 ssh\n20 21 ttys003 a\n21 20 ttys003 b\n";
        let programs = Programs {
            list: list.lines().filter_map(parse_ps).collect(),
            ..Programs::default()
        };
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
            folder: Some("~/work".into()),
            starter: Some("claude".into()),
        };
        assert_eq!(
            Request::new(&claude, Some("Alice")).to_string(),
            "git in ~/work, started by claude, wants to use your key Alice"
        );
        assert_eq!(
            Request::new(&Asker::default(), None).to_string(),
            "GnuPG wants to use your saved passphrase"
        );
    }
}
