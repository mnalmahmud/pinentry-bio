//! How to find the program that asks, and what it is about to do.
use super::{Asker, clean, command, git, is_helper, shorten};
use crate::key::KeyIdentifier;
use std::{env, iter, path::Path};

// Each has `program`, its `words` (the command line) and its `folder`, for the number of a
// program. Where `GnuPG` does not always say who asks, there is also `client`, which looks.
cfg_select! {
    target_os = "linux" => {
        mod linux;
        use linux as system;
    }
    target_os = "macos" => {
        mod macos;
        use macos as system;
    }
    windows => {
        mod windows;
        use windows as system;
    }
    _ => {
        mod bsd;
        use bsd as system;
    }
}

struct Program {
    name: String,
    /// What started it.
    parent: u32,
}

/// The number and name of a program and of everything it was started from, without the
/// system's first one. The limit is for numbers that lead in a circle.
fn chain(id: u32) -> Vec<(u32, String)> {
    let find = |number| Some((number, system::program(number)?));
    let chain = iter::successors(find(id), move |(_, it)| {
        (it.parent > 1).then(|| find(it.parent))?
    });
    let chain = chain.take(30);
    chain
        .map(|(number, it)| (number, clean(&it.name)))
        .collect()
}

/// The texts in what a system answers. Each ends in a zero.
#[cfg(unix)]
fn texts(answer: &[u8]) -> impl Iterator<Item = String> {
    let texts = answer.split(|byte| *byte == 0);
    texts.map(|text| String::from_utf8_lossy(text).into())
}

/// What the nearest program with this name was told to do, such as "commit" for git.
fn detail(chain: &[(u32, String)], program: &str) -> Option<String> {
    let (id, _) = chain.iter().find(|(_, name)| name == program)?;
    command::detail(program, &system::words(*id)?)
}

/// `owner` is what `GnuPG` says about the program that asks: a process number, `/`, and more.
/// Nothing if it does not know. `key` is the one it wants. The program waits for us, so it is
/// still there.
pub fn asker(owner: &[u8], key: &KeyIdentifier) -> Asker {
    if cfg!(windows) {
        let system = env::current_dir().ok().and_then(|folder| wsl(&folder));
        // SSH reaches `gpg-agent` in another way than the one that we look at. Whoever else is
        // connected meanwhile did not ask.
        if system.is_some() || key.is_ssh() {
            return Asker {
                folder: system,
                ..Asker::default()
            };
        }
    }
    // Only WSL sends a number to Windows, where it means another program.
    let owner = if cfg!(windows) { b"" } else { owner };
    let said = owner.split(|byte| *byte == b'/').next();
    let said = said.and_then(|id| std::str::from_utf8(id).ok()?.parse().ok());
    let said = said.map(chain).filter(|chain| !chain.is_empty());
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly", windows))]
    let said = said.or_else(|| system::client().map(chain));
    said.map_or_else(Asker::default, |chain| describe(&chain))
}

fn describe(chain: &[(u32, String)]) -> Asker {
    let names: Vec<_> = chain.iter().map(|(_, name)| name.clone()).collect();
    let mut asker = Asker::new(names.iter().cloned());
    asker.chain = names.join(" < ");
    let detail = detail(chain, &asker.program);
    // Only helpers say where the work is. An app was started anywhere.
    let [(id, first), rest @ ..] = chain else {
        return asker;
    };
    if is_helper(first)
        && let Some(folder) = system::folder(*id)
    {
        let home = env::home_dir().unwrap_or_default();
        asker.folder = shorten(&folder, &home);
        if let [(_, parent), ..] = rest
            && parent == "git"
            && let Some(command) = &detail
        {
            asker.branch_and_message = git::describe(&folder, &home, command);
        }
    }
    if let Some(detail) = detail {
        asker.program = format!("{} {detail}", asker.program);
    }
    asker
}

/// The program at the other end, if it is the only one: a wrong name is worse than none.
/// `gpg-agent` also talks to itself and to what it started, such as the one for smartcards. One
/// that we know nothing about can be who asks, so it counts.
#[cfg(any(target_os = "freebsd", target_os = "dragonfly", windows))]
fn only_client(agent: u32, peers: &[u32]) -> Option<u32> {
    if system::program(agent)?.name != "gpg-agent" {
        return None;
    }
    let is_ours = |id| id == agent || system::program(id).is_some_and(|it| it.parent == agent);
    let mut clients = peers.iter().copied().filter(|id| !is_ours(*id));
    let client = clients.next()?;
    clients.all(|other| other == client).then_some(client)
}

/// Whether to ask in the terminal, because the person is not at this Mac. Elsewhere a missing
/// display already says so.
/// shortcut: knows tmux, but not screen and others like it, so `PINENTRY_USER_DATA` can say it
/// too, as for pinentry-mac.
#[cfg(target_os = "macos")]
pub fn over_ssh() -> bool {
    let names = |ids: Vec<u32>| -> Vec<Vec<_>> {
        let names = |id| chain(id).into_iter().map(|(_, name)| name).collect();
        ids.into_iter().map(names).collect()
    };
    env::var("PINENTRY_USER_DATA").is_ok_and(|data| data.contains("USE_CURSES=1"))
        || system::around().is_some_and(|(there, viewers)| is_ssh(&names(there), &names(viewers)))
}

#[cfg(not(target_os = "macos"))]
pub const fn over_ssh() -> bool {
    false
}

/// From the names of the programs in a terminal and of every tmux, each with what started it.
#[cfg(any(target_os = "macos", test))]
fn is_ssh(there: &[Vec<String>], viewers: &[Vec<String>]) -> bool {
    // SSH starts mosh's server, which then goes on without it.
    let is_server = |name: &String| name.starts_with("sshd") || name == "mosh-server";
    let from_ssh = |names: &Vec<String>| names.iter().any(is_server);
    // What runs in tmux comes from its server, which belongs to no terminal. Who looks at it is
    // another tmux. With several, one over SSH is enough to ask there.
    there.iter().any(|names| {
        from_ssh(names) || names.iter().any(|name| name == "tmux") && viewers.iter().any(from_ssh)
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_itself() -> anyhow::Result<()> {
        let own = std::process::id();
        let file = env::current_exe()?;
        let name = file.file_stem().unwrap_or_default().to_string_lossy();
        // Systems cut long names off.
        let known = system::program(own).map_or_default(|it| it.name);
        assert!(!known.is_empty() && name.starts_with(&known), "{known}");
        let words: Vec<_> = env::args().collect();
        assert!(system::words(own).is_some_and(|it| it.starts_with(&words)));
        assert_eq!(system::folder(own), env::current_dir().ok());
        Ok(())
    }

    /// With real programs, as each system reports them.
    #[cfg(unix)]
    #[test]
    fn names_what_started_gpg() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use std::{
            fs,
            io::Read as _,
            os::unix::process::CommandExt as _,
            process::{Command, Stdio},
        };

        let folder = tempfile::tempdir()?;
        let (gpg, git) = (folder.path().join("gpg-test"), folder.path().join("git"));
        // macOS may kill copies of its own programs, but there the name that one was started as
        // is enough. Its `sh` starts another one.
        let is_mac = cfg!(target_os = "macos");
        if !is_mac {
            // Not our own copy: a program that another test starts meanwhile would hold it open.
            // A shell, because `sleep` can be a part of a program that knows itself by name.
            for copy in [&gpg, &git] {
                assert!(
                    Command::new("cp")
                        .arg("/bin/sh")
                        .arg(copy)
                        .status()?
                        .success()
                );
            }
        }
        let work = folder.path().canonicalize()?.join("work");
        fs::create_dir(&work)?;
        fs::write(work.join("commit"), "echo\nread x")?; // a script, which `git` runs here
        let start = |program: &Path, words: &[&str]| {
            let mut command = Command::new(if is_mac {
                Path::new("/bin/bash")
            } else {
                program
            });
            command.arg0(program).args(words).current_dir(&work);
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()
        };
        let mut child = start(&gpg, &["-c", "read x"])?;
        let mut committing = start(&git, &["commit", "secret"])?;
        // Linux knows a new program's name a moment before its command line.
        let output = committing.stdout.as_mut().context("no output")?;
        output.read_exact(&mut [0])?;
        let key = &KeyIdentifier::parse(b"n/KEY").context("no identifier")?;
        let name = |id: u32| asker(format!("{id}/1000 host").as_bytes(), key);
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
            assert_eq!(asker(unclear.as_bytes(), key), Asker::default());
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
    fn knows_who_came_over_ssh() {
        let names = |chains: &[&str]| -> Vec<Vec<String>> {
            let split = |chain: &&str| chain.split(" < ").map(Into::into).collect();
            chains.iter().map(split).collect()
        };
        let is_ssh = |there: &[&str], viewers: &[&str]| is_ssh(&names(there), &names(viewers));
        let (here, ssh) = (
            "tmux < zsh < Terminal",
            "tmux < zsh < sshd-session: al@ttys001",
        );
        assert!(is_ssh(&["zsh < sshd-session: al < sshd"], &[]));
        assert!(is_ssh(&["zsh < mosh-server"], &[]));
        assert!(!is_ssh(&["ssh < zsh < login < Terminal"], &[ssh]));
        assert!(!is_ssh(&["zsh < tmux"], &[here]));
        assert!(is_ssh(&["zsh < tmux"], &[here, ssh]));
        assert!(!is_ssh(&[], &[ssh]));
    }
}
