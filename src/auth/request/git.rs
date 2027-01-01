//! What git is about to sign: its branch and commit message, from the files of the repository.
use super::clean;
use crate::outside;
use std::path::{Component, Path, PathBuf};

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
        if asks_first(&place, home) {
            return None;
        }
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
    let mut plain = PathBuf::new(); // without `..`, which git's links can have
    for part in folder.components() {
        if part == Component::ParentDir {
            plain.pop();
        } else {
            plain.push(part);
        }
    }
    cfg!(target_os = "macos")
        && (plain.starts_with("/Volumes")
            || personal
                .iter()
                .any(|name| plain.starts_with(home.join(name))))
}

fn head(file: &Path) -> Option<String> {
    outside::read(file).ok().filter(|text| !text.is_empty())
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

#[cfg(test)]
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
        // The repository of a worktree can be in a folder that a Mac protects.
        fs::create_dir(folder.join("Documents"))?;
        fs::rename(folder.join("real"), folder.join("Documents/real"))?;
        fs::create_dir(folder.join("x"))?;
        for link in ["Documents/real", "x/../Documents/real"] {
            fs::write(&git, format!("gitdir: {link}\n"))?;
            let found = describe(folder, folder, "commit");
            assert_eq!(found.is_none(), cfg!(target_os = "macos"), "{link}");
        }
        fs::write(&git, "something else")?;
        assert_eq!(shown("commit"), None);
        Ok(())
    }
}
