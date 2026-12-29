//! The programs that run, and how to find the one that asks.
use super::{Asker, clean, command, is_helper, shorten, work};
use std::{
    collections::HashMap,
    env, fs, iter,
    path::{Path, PathBuf},
    process::Command,
};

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
    /// What git, gpg and ssh were told to do. Unknown on Linux, as above.
    commands: HashMap<u32, String>,
    /// What git wants each helper to sign, as shown to the person.
    work: HashMap<u32, String>,
}

impl Programs {
    /// The program that asks waits for us, so it is included.
    pub fn running() -> Self {
        let list = list();
        let home = env::home_dir().unwrap_or_default();
        let helpers = cfg_select! {
            target_os = "linux" => own_helpers(),
            _ => list.iter().filter(|(_, it)| is_helper(&it.name)).map(|(id, _)| *id),
        };
        let folders: Vec<_> = helpers
            .filter_map(|id| Some((id, folder_of(id)?)))
            .collect();
        let mut programs = Self {
            commands: commands(&list),
            list,
            ..Self::default()
        };
        for (id, folder) in folders {
            let started_by_git = programs.names(id).nth(1).is_some_and(|name| name == "git");
            if started_by_git
                && let Some(command) = programs.detail(id, "git")
                && let Some(work) = work::describe(&folder, &home, &command)
            {
                programs.work.insert(id, work);
            }
            if let Some(folder) = shorten(&folder, &home) {
                programs.folders.insert(id, folder);
            }
        }
        programs
    }

    fn find(&self, id: u32) -> Option<Program> {
        if cfg!(target_os = "linux") && self.list.is_empty() {
            let status = fs::read(format!("/proc/{id}/status")).ok()?;
            return parse_status(&String::from_utf8_lossy(&status));
        }
        self.list.get(&id).cloned()
    }

    /// The number and name of a program and of everything it was started from, without the
    /// system's first one. The limit is for a list that is out of date and leads in a circle.
    fn chain(&self, id: u32) -> impl Iterator<Item = (u32, String)> {
        let find = |number| Some((number, self.find(number)?));
        iter::successors(find(id), move |(_, it)| {
            find(it.parent).filter(|_| it.parent > 1)
        })
        .take(30)
        .map(|(id, program)| (id, clean(&program.name)))
    }

    fn names(&self, id: u32) -> impl Iterator<Item = String> {
        self.chain(id).map(|(_, name)| name)
    }

    /// What the nearest program with this name was told to do, such as "commit" for git.
    fn detail(&self, id: u32, program: &str) -> Option<String> {
        if !command::KNOWN.contains(&program) {
            return None;
        }
        let (found, _) = self.chain(id).find(|(_, name)| name == program)?;
        if cfg!(target_os = "linux") {
            let line = fs::read(format!("/proc/{found}/cmdline")).ok()?;
            return command::detail(program, String::from_utf8_lossy(&line).split('\0'), true);
        }
        self.commands.get(&found).cloned()
    }

    /// `owner` is `GnuPG`'s option: a process number, `/`, and more.
    pub fn asker(&self, owner: &[u8]) -> Asker {
        let id = owner.split(|byte| *byte == b'/').next();
        let id: Option<u32> = id.and_then(|id| std::str::from_utf8(id).ok()?.parse().ok());
        let names: Vec<_> = id.into_iter().flat_map(|id| self.names(id)).collect();
        let mut asker = Asker::new(names.iter().cloned());
        asker.chain = names.join(" < ");
        asker.folder = id.and_then(|id| self.folders.get(&id).cloned());
        if cfg!(windows) {
            asker.folder = env::current_dir().ok().and_then(|folder| wsl(&folder));
        }
        if let Some(detail) = id.and_then(|id| self.detail(id, &asker.program)) {
            asker.program = format!("{} {detail}", asker.program);
            asker.work = id.and_then(|id| self.work.get(&id).cloned());
        }
        asker
    }

    /// Whether to ask in the terminal, because the person is not at this Mac. Elsewhere a
    /// missing display already says so. `gpg-agent` tells us only which terminal it is.
    /// `gpg` takes its own terminal if `GPG_TTY` is not set, and so does `--check`.
    /// shortcut: knows tmux, but not screen and others like it, so `PINENTRY_USER_DATA` can say
    /// it too, as for pinentry-mac.
    pub fn over_ssh(&self) -> bool {
        let get = |name| env::var(name).unwrap_or_default();
        cfg!(target_os = "macos")
            && (get("PINENTRY_USER_DATA").contains("USE_CURSES=1")
                || self.is_ssh(match get("GPG_TTY").trim_start_matches("/dev/") {
                    "" => self.own_terminal(),
                    terminal => terminal,
                }))
    }

    /// Empty if there is none, which `ps` shows as `??`.
    fn own_terminal(&self) -> &str {
        let own = self.list.get(&std::process::id());
        own.map_or("", |it| it.terminal.trim_matches('?'))
    }

    fn is_ssh(&self, terminal: &str) -> bool {
        // SSH starts mosh's server, which then goes on without it.
        let is_server = |name: String| name.starts_with("sshd") || name == "mosh-server";
        let from_ssh = |id: u32| self.names(id).any(is_server);
        let mut there = self.list.iter().filter(|(_, it)| it.terminal == terminal);
        there.any(|(id, _)| {
            // What runs in tmux comes from its server, which belongs to no terminal. Who looks
            // at it is another tmux. With several, one over SSH is enough to ask there.
            let mut viewers = self.list.iter().filter(|(_, it)| it.name == "tmux");
            from_ssh(*id)
                || self.names(*id).any(|name| name == "tmux")
                    && viewers.any(|(viewer, _)| from_ssh(*viewer))
        })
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

/// Such as "Ubuntu", if WSL started us: Windows sees its folders as `\\wsl.localhost\Ubuntu`.
/// A folder of Windows itself says nothing.
fn wsl(folder: &Path) -> Option<String> {
    let path = folder
        .to_str()?
        .trim_start_matches(r"\\?\UNC")
        .trim_start_matches('\\');
    let mut parts = path.split('\\');
    let server = parts.next()?.to_ascii_lowercase();
    let system = parts.next().filter(|name| !name.is_empty())?;
    ["wsl.localhost", "wsl$"]
        .contains(&&*server)
        .then(|| clean(system))
}

/// Asks the system once more, and only if such a program runs. Not in `list`, because on macOS
/// a name can have spaces, so nothing can come after it.
fn commands(list: &HashMap<u32, Program>) -> HashMap<u32, String> {
    let known = |program: &Program| command::KNOWN.contains(&&*program.name);
    let running = list.iter().filter(|(_, program)| known(program));
    let running: Vec<_> = running.map(|(id, _)| id.to_string()).collect();
    if running.is_empty() {
        return HashMap::new();
    }
    let lines = Command::new("/bin/ps")
        .args(["-ww", "-o", "pid=", "-o", "args=", "-p", &running.join(",")])
        .output();
    let lines = lines.map_or_default(|lines| lines.stdout);
    let lines = String::from_utf8_lossy(&lines);
    let commands = lines.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let id = words.next()?.parse().ok()?;
        Some((id, command::detail(&list.get(&id)?.name, words, false)?))
    });
    commands.collect()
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
        use anyhow::Context as _;
        use std::{io::Read as _, process::Stdio};

        let folder = tempfile::tempdir()?;
        let (gpg, git) = (folder.path().join("gpg-test"), folder.path().join("git"));
        // Not our own copy: a program that another test starts meanwhile would hold it open.
        // A shell, because `sleep` can be a part of a program that knows itself by name. The
        // Mac's `sh` starts another one.
        let shell = if cfg!(target_os = "macos") {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        for copy in [&gpg, &git] {
            assert!(Command::new("cp").arg(shell).arg(copy).status()?.success());
        }
        let work = folder.path().canonicalize()?.join("work");
        fs::create_dir(&work)?;
        fs::write(work.join("commit"), "echo\nread x")?; // a script, which `git` runs here
        let start = |program, words: &[&str]| {
            let mut command = Command::new(program);
            command.args(words).current_dir(&work);
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()
        };
        let mut child = start(&gpg, &["-c", "read x"])?;
        let mut committing = start(&git, &["commit", "secret"])?;
        // Linux knows a new program's name a moment before its command line.
        let output = committing.stdout.as_mut().context("no output")?;
        output.read_exact(&mut [0])?;
        let programs = Programs::running();
        let name = |id: u32| programs.asker(format!("{id}/1000 host").as_bytes());
        let (ours, theirs) = (name(std::process::id()), name(child.id()));
        let commit = name(committing.id());
        for started in [&mut child, &mut committing] {
            started.kill()?;
            started.wait()?;
        }
        assert_eq!(commit.program, "git commit");
        assert!(commit.chain.starts_with("git < "), "{}", commit.chain);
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
    fn names_the_wsl_system() {
        for (folder, system) in [
            (
                r"\\wsl.localhost\Ubuntu-24.04\home\al",
                Some("Ubuntu-24.04"),
            ),
            (r"\\wsl.localhost\Debian\", Some("Debian")),
            (r"\\WSL$\Arch<x>", Some("Arch(x)")),
            (r"\\?\UNC\wsl.localhost\Debian", Some("Debian")),
            (r"\\server\share\x", None),
            (r"\\wsl.localhost\", None),
            (r"C:\wsl.localhost\x", None),
        ] {
            assert_eq!(wsl(Path::new(folder)).as_deref(), system, "{folder}");
        }
    }

    #[test]
    fn knows_our_own_terminal() {
        for (shown, terminal) in [("??", ""), ("ttys001", "ttys001")] {
            let line = format!("{} 1 {shown} x", std::process::id());
            let programs = Programs {
                list: parse_ps(&line).into_iter().collect(),
                ..Programs::default()
            };
            assert_eq!(programs.own_terminal(), terminal);
        }
        assert_eq!(Programs::default().own_terminal(), "");
    }

    #[test]
    fn knows_who_came_over_ssh() {
        let list = "1 0 ?? /sbin/launchd\n5 1 ?? sshd-session: al [priv]\n6 5 ?? sshd-session: al@ttys001\n\
                    7 6 ttys001 -zsh\n8 1 ?? /Apps/Terminal\n9 8 ttys002 login\n10 9 ttys002 -zsh\n\
                    11 10 ttys002 ssh\n20 21 ttys003 a\n21 20 ttys003 b\n\
                    30 1 ?? tmux\n31 30 ttys004 -zsh\n32 10 ttys002 tmux\n";
        let with = |more: &str| Programs {
            list: (list.to_owned() + more)
                .lines()
                .filter_map(parse_ps)
                .collect(),
            ..Programs::default()
        };
        let programs = with("");
        assert!(programs.is_ssh("ttys001"));
        for here in ["ttys002", "ttys003", "ttys004", "ttys009", ""] {
            assert!(!programs.is_ssh(here), "{here}");
        }
        assert!(with("40 1 ?? mosh-server\n41 40 ttys005 -zsh\n").is_ssh("ttys005"));
        // The same tmux, now also looked at over SSH. Other terminals stay as they are.
        let watched = with("33 7 ttys001 /opt/homebrew/bin/tmux\n");
        assert!(watched.is_ssh("ttys004") && !watched.is_ssh("ttys003"));
    }
}
