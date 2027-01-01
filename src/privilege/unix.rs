//! The installed group's rights.
use anyhow::{Context as _, Result, ensure};
use nix::{
    sys::resource::{Resource, setrlimit},
    unistd::{Gid, getegid, geteuid, getgid, setegid},
};

/// The group given by the installed setgid bit. Held in reserve, not in use, until
/// `with_group` raises it once. Either way it is then given up for good.
pub struct Privilege {
    group: Option<Gid>,
}

/// Call first in `main`, while the process has a single thread.
pub fn start() -> Result<Privilege> {
    // These can point trusted libraries at a fake system bus or TPM, or at other settings.
    // OpenSSL ignores its own in setgid programs, but with musl it cannot tell that we are one.
    for (name, _) in std::env::vars_os() {
        let bytes = name.as_encoded_bytes();
        if name == "DBUS_SYSTEM_BUS_ADDRESS"
            || bytes.starts_with(b"TSS2_")
            || bytes.starts_with(b"OPENSSL_")
        {
            // SAFETY: no other thread exists yet.
            unsafe { std::env::remove_var(name) };
        }
    }
    // The TPM library would write over a terminal pinentry. We report its errors.
    // SAFETY: as above.
    unsafe { std::env::set_var("TSS2_LOG", "all+NONE") };
    setrlimit(Resource::RLIMIT_CORE, 0, 0).context("cannot turn off core dumps")?;
    let ours = getegid();
    // A program started from here gets no way back to our group: exec replaces the
    // saved group with the effective one.
    set_group(getgid())?;
    Ok(Privilege {
        group: (ours != getgid()).then_some(ours),
    })
}

/// Linux makes a process readable again after some group changes, so repeat it each
/// time. The BSDs keep setgid programs protected until they exit.
fn set_group(group: Gid) -> Result<()> {
    setegid(group).context("cannot change group")?;
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).context("cannot turn off debugging")?;
    Ok(())
}

impl Privilege {
    /// Runs `action` with our group, if we have it, then gives the group up for good.
    #[cfg(not(target_os = "macos"))]
    pub fn with_group<T>(self, action: impl FnOnce(Option<Gid>) -> T) -> T {
        if let Some(ours) = self.group {
            set_group(ours).expect("our own group can be used");
        }
        let result = action(self.group);
        self.give_up();
        result
    }

    /// Going on without having given the group up would be unsafe, so then the program ends.
    pub fn give_up(self) {
        if let Some(ours) = self.group {
            leave(ours).expect("the group can be given up");
        }
    }
}

fn leave(ours: Gid) -> Result<()> {
    let own = getgid();
    #[cfg(not(target_os = "macos"))]
    nix::unistd::setresgid(own, own, own)?;
    #[cfg(target_os = "macos")]
    nix::unistd::setgid(own)?;
    set_group(own)?;
    ensure!(
        geteuid().is_root() || setegid(ours).is_err(),
        "it could be taken back"
    );
    Ok(())
}
