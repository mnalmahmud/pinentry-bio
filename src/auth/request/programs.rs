//! The programs that run, and how to find the one that asks.
use super::{Asker, clean, is_helper, shorten};
use std::{collections::HashMap, env, fs, iter, path::PathBuf, process::Command};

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
        let list = list();
        let home = env::home_dir().unwrap_or_default();
        let helpers = cfg_select! {
            target_os = "linux" => own_helpers(),
            _ => list.iter().filter(|(_, it)| is_helper(&it.name)).map(|(id, _)| *id),
        };
        let folders = helpers.filter_map(|id| Some((id, shorten(&folder_of(id)?, &home)?)));
        Self {
            folders: folders.collect(),
            list,
        }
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
fn own_helpers() -> impl Iterator<Item = u32> {
    use std::os::unix::fs::MetadataExt as _;
    let user = nix::unistd::getuid().as_raw();
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    let own = all.filter(move |file| file.metadata().is_ok_and(|it| it.uid() == user));
    own.filter_map(|file| {
        // Only the name: `status` takes the system much longer to put together.
        let name = fs::read_to_string(file.path().join("comm")).ok()?;
        is_helper(&name).then(|| file.file_name().to_str()?.parse().ok())?
    })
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
        any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly") => {
            use nix::libc;
            use std::ptr;
            // FreeBSD tells more than the path. 1024 is the longest path of the others.
            #[cfg(target_os = "freebsd")]
            type Answer = libc::kinfo_file;
            #[cfg(not(target_os = "freebsd"))]
            type Answer = [libc::c_char; 1024];
            let id = id.try_into().ok()?;
            #[cfg(target_os = "openbsd")]
            let which = [libc::CTL_KERN, libc::KERN_PROC_CWD, id];
            #[cfg(not(target_os = "openbsd"))]
            let which = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_CWD, id];
            let count = which.len().try_into().ok()?;
            // SAFETY: it is plain numbers, for which zero is fine.
            let mut answer: Answer = unsafe { std::mem::zeroed() };
            let mut size = size_of::<Answer>();
            let place = (&raw mut answer).cast();
            // SAFETY: the call reads `count` numbers and writes at most `size` bytes to `answer`.
            let result = unsafe {
                libc::sysctl(which.as_ptr(), count, place, &raw mut size, ptr::null_mut(), 0)
            };
            #[cfg(target_os = "freebsd")]
            let answer = answer.kf_path;
            (result == 0).then(|| path_from(&answer))?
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
        assert_eq!(theirs.folder, shorten(&work, std::path::Path::new("/none")));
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
}
