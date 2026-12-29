//! What git is about to sign: its branch and commit message, from the files of the repository.
use super::clean;
use std::{ffi::OsString, path::Path, process::Command};

/// These sign on the branch that is checked out. Others, such as `push`, can be about another.
const SIGNING: [&str; 7] = [
    "am",
    "cherry-pick",
    "commit",
    "merge",
    "rebase",
    "revert",
    "tag",
];
/// The most letters to show.
const BRANCH: usize = 40;
const MESSAGE: usize = 70;

/// Such as "On main: Fix the login". `folder` is where git started its helper, which is the
/// top of its files. A repository elsewhere, set by `GIT_DIR`, stays unnamed.
pub fn describe(folder: &Path, home: &Path, command: &str) -> Option<String> {
    if !SIGNING.contains(&command) || asks_first(folder, home) {
        return None;
    }
    let mut place = folder.join(".git");
    // An extra worktree or a submodule has a file there, which names the real folder.
    if let Some(link) = head(&place) {
        place = folder.join(link.strip_prefix("gitdir: ")?.trim_end());
    }
    let position = head(&place.join("HEAD"))?;
    // None between branches, as in a rebase. Newer repositories can keep it elsewhere.
    let branch = position.strip_prefix("ref: refs/heads/").map(str::trim_end);
    let branch = branch.filter(|name| *name != ".invalid");
    let branch = branch.map(|name| cut(name, BRANCH));
    // Only `commit` writes its message there before it signs.
    let message = (command == "commit").then(|| head(&place.join("COMMIT_EDITMSG")));
    let message = message.flatten().and_then(|text| first_line(&text));
    match (branch, message) {
        (Some(branch), Some(message)) => Some(format!("On {branch}: {message}")),
        (Some(branch), None) => Some(format!("On {branch}")),
        (None, message) => message.map(|message| format!("Commit message: {message}")),
    }
}

/// macOS would ask whether we may open files in these folders.
fn asks_first(folder: &Path, home: &Path) -> bool {
    let personal = ["Desktop", "Documents", "Downloads", "Library"];
    cfg!(target_os = "macos")
        && (folder.starts_with("/Volumes")
            || personal
                .iter()
                .any(|name| folder.starts_with(home.join(name))))
}

/// The start of a file. Another program reads it, so that `SELinux` can keep us out of
/// the person's files, and because it never has our group.
fn head(file: &Path) -> Option<String> {
    let mut input = OsString::from("if=");
    input.push(file);
    // Not `head`, which cannot count bytes on OpenBSD.
    let mut command = Command::new("/bin/dd");
    let command = command.arg(input).args(["bs=4096", "count=1"]);
    let text = command.output().ok()?.stdout;
    (!text.is_empty()).then(|| String::from_utf8_lossy(&text).into_owned())
}

/// Nothing if it starts with a `#`, because it can be one of git's own hints.
fn first_line(message: &str) -> Option<String> {
    let line = message.lines().map(str::trim).find(|line| !line.is_empty());
    let line = line.filter(|line| !line.starts_with('#'))?;
    Some(cut(line, MESSAGE)).filter(|line| !line.is_empty())
}

fn cut(text: &str, most: usize) -> String {
    let text = clean(text);
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}\u{2026}", text[..end].trim_end()),
        None => text,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn describes_a_repository() -> anyhow::Result<()> {
        let top = tempfile::tempdir()?;
        let (folder, git) = (top.path(), top.path().join(".git"));
        let shown = |command| describe(folder, Path::new("/none"), command);
        assert_eq!(shown("commit"), None);
        fs::create_dir(&git)?;
        fs::write(git.join("HEAD"), "ref: refs/heads/fix/login\n")?;
        assert_eq!(shown("commit").as_deref(), Some("On fix/login"));
        for (message, line) in [
            (
                "\n Fix <b>it</b>\u{202e}\nmore\n",
                "On fix/login: Fix (b)it(/b)",
            ),
            ("\n# Please enter the commit message\n", "On fix/login"),
            ("\u{202e}\n", "On fix/login"),
            ("", "On fix/login"),
        ] {
            fs::write(git.join("COMMIT_EDITMSG"), message)?;
            assert_eq!(shown("commit").as_deref(), Some(line), "{message}");
        }
        fs::write(git.join("COMMIT_EDITMSG"), "\u{e9}".repeat(5000))?;
        let long = format!("On fix/login: {}\u{2026}", "\u{e9}".repeat(MESSAGE));
        assert_eq!(shown("commit"), Some(long));
        // It is from an earlier commit.
        assert_eq!(shown("tag").as_deref(), Some("On fix/login"));
        assert_eq!(shown("push"), None);

        fs::write(git.join("COMMIT_EDITMSG"), "Fix it")?;
        for between in ["0123abcd\n", "ref: refs/heads/.invalid\n"] {
            fs::write(git.join("HEAD"), between)?;
            assert_eq!(shown("commit").as_deref(), Some("Commit message: Fix it"));
            assert_eq!(shown("rebase"), None);
        }

        fs::rename(&git, folder.join("real"))?;
        for link in ["real", &folder.join("real").display().to_string()] {
            fs::write(&git, format!("gitdir: {link}\n"))?;
            assert_eq!(shown("commit").as_deref(), Some("Commit message: Fix it"));
        }
        fs::write(&git, "something else")?;
        assert_eq!(shown("commit"), None);
        Ok(())
    }
}
