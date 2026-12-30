//! The part of a command line that says what a program is about to do. Nothing else of it is
//! ever shown or logged, because it could be a secret.
use super::clean;

/// The commands of git that can need a key.
const GIT: [&str; 13] = [
    "am",
    "cherry-pick",
    "clone",
    "commit",
    "fetch",
    "merge",
    "pull",
    "push",
    "rebase",
    "remote",
    "revert",
    "submodule",
    "tag",
];
/// Those of gpg.
const GPG: [&str; 11] = [
    "--change-passphrase",
    "--clear-sign",
    "--clearsign",
    "--decrypt",
    "--detach-sign",
    "--edit-key",
    "--export-secret-keys",
    "--export-secret-subkeys",
    "--quick-sign-key",
    "--sign",
    "--sign-key",
];
/// The options of ssh that have a value.
const SSH_VALUES: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// Such as "commit" for git, "--decrypt" for gpg, or "alice@server" for ssh.
pub fn detail(program: &str, words: &[String]) -> Option<String> {
    let words = words.iter().skip(1).map(|word| &**word);
    match program {
        "git" => git_command(words).map(Into::into),
        "gpg" | "gpg2" => gpg_command(words).map(Into::into),
        "ssh" => ssh_server(words).map(clean),
        _ => None,
    }
}

fn git_command<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    loop {
        match words.next()? {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            word => return GIT.into_iter().find(|command| *command == word),
        }
    }
}

fn gpg_command<'a>(words: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    words
        .take_while(|word| *word != "--")
        .find_map(|word| match word {
            "-d" => Some("--decrypt"),
            "-s" => Some("--sign"),
            "-b" => Some("--detach-sign"),
            _ => GPG.into_iter().find(|command| *command == word),
        })
}

/// The first word that is neither an option nor the value of one.
fn ssh_server<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    loop {
        let word = words.next()?;
        let Some(letters) = word.strip_prefix('-') else {
            return Some(word).filter(|word| !word.is_empty());
        };
        // After a letter with a value, the rest is that value, or if nothing is left, the next word.
        if let Some(at) = letters.find(|letter| SSH_VALUES.contains(letter))
            && at + 1 == letters.len()
        {
            words.next();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_only_what_is_safe() {
        for (line, shown) in [
            ("git commit -m secret", Some("commit")),
            (
                "/usr/bin/git -C tag -c a.b=c --no-pager rebase -i",
                Some("rebase"),
            ),
            ("git --git-dir=/x tag -s v1", Some("tag")),
            ("git secret commit", None),
            ("git -c a.b=secret word commit", None),
            ("git -c", None),
            ("git", None),
            ("gpg --passphrase secret -d file", Some("--decrypt")),
            ("gpg2 --batch --detach-sign file", Some("--detach-sign")),
            ("gpg --passphrase secret file", None),
            ("gpg -- -d", None),
            ("ssh server secret", Some("server")),
            (
                "ssh -4vi key -p22 -o A=secret alice@server",
                Some("alice@server"),
            ),
            ("ssh -vp 22 -- server", Some("server")),
            ("ssh -o", None),
            ("pass secret", None),
        ] {
            let program = line.split(' ').next().unwrap_or_default();
            let program = program.trim_start_matches("/usr/bin/");
            let words: Vec<_> = line.split(' ').map(Into::into).collect();
            let found = detail(program, &words);
            assert_eq!(found.as_deref(), shown, "{line}");
        }
        let one = ["ssh", "-o", "ProxyCommand=x secret", "server"].map(Into::into);
        assert_eq!(detail("ssh", &one).as_deref(), Some("server"));
    }
}
