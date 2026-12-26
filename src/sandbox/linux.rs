//! Landlock, and what `--check` says about `SELinux` and `AppArmor`.
use crate::commands::Report;
use anyhow::{Result, bail};
use std::os::fd::OwnedFd;

pub fn report_policy(report: &mut Report) {
    match system_policy() {
        Ok(on) => report.add("policy", Ok(on)),
        Err(why) => report.note("policy", why),
    }
}

/// `SELinux` and `AppArmor` show what they apply to us in the same place. Reading it stays
/// possible under both of ours.
fn system_policy() -> Result<&'static str, &'static str> {
    let label = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    match label.trim_end_matches(['\0', '\n']) {
        "pinentry-bio (enforce)" => Ok("our AppArmor profile is in use"),
        label if label.contains(":pinentry_bio") => Ok("our SELinux module is in use"),
        "" => Err("neither SELinux nor AppArmor is on; the group protects entries without them"),
        label if label.contains(':') => {
            Err("SELinux is on, but our module is not in use; run install.sh again")
        }
        _ => Err("AppArmor is on, but our profile is not in use; run install.sh again"),
    }
}

/// Afterwards no program can be started, no TCP connection made, and only our folder
/// and system libraries opened. Files that are already open keep working. Connecting to
/// D-Bus is not limited. Neither are signals, because we must be able to stop pinentry.
pub fn start(folder: Option<&OwnedFd>) -> Result<&'static str> {
    use landlock::{
        ABI, Access as _, AccessFs, AccessNet, PathBeneath, Ruleset, RulesetAttr as _,
        RulesetCreatedAttr as _, RulesetStatus, path_beneath_rules,
    };
    // The newest version this was tested with. Older kernels get what they support.
    let version = ABI::V6;
    // The TPM library loads its cryptography on first use.
    let libraries = [
        "/usr",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/pki",
        "/etc/crypto-policies",
        "/etc/ld.so.cache",
    ];
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let write = AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(version))?
        .handle_access(AccessNet::from_all(version))?
        .create()?
        .add_rules(path_beneath_rules(libraries, read))?
        .add_rules(
            folder.map(|folder| Ok::<_, anyhow::Error>(PathBeneath::new(folder, read | write))),
        )?
        .restrict_self()?;
    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok("Landlock is on"),
        RulesetStatus::PartiallyEnforced => {
            Ok("Landlock is on; a newer kernel would limit a little more")
        }
        RulesetStatus::NotEnforced => bail!("this kernel has Landlock turned off"),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use std::{
        fs::{self, File},
        io::ErrorKind::PermissionDenied,
        net::{TcpListener, TcpStream},
        process::Command,
    };

    /// Landlock works per thread, so the other tests are not affected.
    #[test]
    fn only_our_folder_stays_reachable() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let other = tempfile::NamedTempFile::new()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let test = move || -> Result<()> {
            let opened = File::open(folder.path())?.into();
            let already_open = File::open(other.path())?;
            Command::new("true").status()?;
            if let Err(why) = super::start(Some(&opened)) {
                eprintln!("skipped: {why}");
                return Ok(());
            }
            let denied = |error: Option<std::io::Error>| {
                assert_eq!(error.map(|error| error.kind()), Some(PermissionDenied));
            };
            denied(Command::new("true").status().err());
            denied(File::open(other.path()).err());
            denied(File::open("/etc/passwd").err());
            denied(File::open("/proc/self/environ").err());
            denied(fs::read_dir("/").err());
            denied(fs::write(other.path(), "x").err());
            denied(fs::remove_file(other.path()).err());
            denied(TcpStream::connect(listener.local_addr()?).err());
            denied(fs::create_dir(folder.path().join("sub")).err());
            denied(File::create("/usr/x").err());

            let (new, name) = (folder.path().join("new"), folder.path().join("name"));
            fs::write(&new, "x")?;
            fs::rename(&new, &name)?;
            assert_eq!(fs::read(&name)?, b"x");
            assert_eq!(fs::read_dir(folder.path())?.count(), 1);
            fs::remove_file(&name)?;
            fs::read_dir("/usr")?;
            already_open.metadata()?;
            Ok(())
        };
        std::thread::spawn(test).join().ok().context("failed")?
    }
}
