//! Capsicum. Inside it nothing can be named by a path or process number, only used if it is
//! already open. So `start` first opens what is needed later.
use anyhow::{Context as _, Result, ensure};
use nix::{errno::Errno, libc};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
        unix::{fs::OpenOptionsExt as _, net::UnixStream},
    },
    path::{Path, PathBuf},
    sync::OnceLock,
    thread,
    time::Duration,
};

// Not in the libc crate yet.
unsafe extern "C" {
    safe fn getosreldate() -> libc::c_int;
    safe fn pdopenpid(process: libc::pid_t, flags: libc::c_int) -> libc::c_int;
    fn connectat(
        there: libc::c_int,
        ours: libc::c_int,
        address: *const libc::sockaddr,
        size: libc::socklen_t,
    ) -> libc::c_int;
}
const PD_CLOEXEC: libc::c_int = 2;
/// 15.2, the first with `pdopenpid`.
const FIRST_VERSION: libc::c_int = 1_502_000;

struct Opened {
    /// Both D-Bus sockets, not connected yet.
    sockets: Vec<(PathBuf, io::Result<File>)>,
    /// The system kills normal pinentry when this closes, so also when we end.
    pinentry: Option<OwnedFd>,
}

static OPENED: OnceLock<Opened> = OnceLock::new();

/// Afterwards no program can be started, no network used, and only our folder, the two
/// D-Bus sockets and what is already open reached.
pub fn start(_: Option<&OwnedFd>, pinentry: Option<u32>) -> Result<&'static str> {
    // An older one would end us for a call that it does not know.
    ensure!(
        getosreldate() >= FIRST_VERSION,
        "it needs FreeBSD 15.2 or newer"
    );
    let open = |path: PathBuf| {
        let mut options = OpenOptions::new();
        let socket = options.read(true).custom_flags(libc::O_PATH).open(&path);
        (path, socket)
    };
    let opened = Opened {
        sockets: crate::bus::sockets().into_iter().map(open).collect(),
        pinentry: pinentry.map(open_process).transpose()?,
    };
    ensure!(OPENED.set(opened).is_ok(), "it was already started");
    crate::auth::open_log();
    // SAFETY: it takes nothing.
    Errno::result(unsafe { libc::cap_enter() }).context("Capsicum")?;
    Ok("Capsicum")
}

fn open_process(id: u32) -> Result<OwnedFd> {
    let id = id.try_into()?;
    let mut tries = 0..100_u8;
    loop {
        match Errno::result(pdopenpid(id, PD_CLOEXEC)) {
            // SAFETY: it was just opened, and nothing else has it.
            Ok(handle) => return Ok(unsafe { OwnedFd::from_raw_fd(handle) }),
            // It is just being started, by us or by a wrapper.
            Err(Errno::EBUSY) if tries.next().is_some() => (),
            Err(error) => return Err(error).context("normal pinentry can't be opened"),
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// `None` if the sandbox is off, or `path` was not opened for it.
pub fn connect(path: &Path) -> Option<io::Result<UnixStream>> {
    let mut sockets = OPENED.get()?.sockets.iter();
    let (_, socket) = sockets.find(|(opened, _)| opened == path)?;
    Some(match socket {
        Ok(socket) => connect_to(socket),
        Err(error) => Err(error.kind().into()),
    })
}

fn connect_to(there: &File) -> io::Result<UnixStream> {
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    // SAFETY: it takes only numbers.
    let ours = Errno::result(unsafe { libc::socket(libc::AF_UNIX, kind, 0) })?;
    // SAFETY: it was just opened, and nothing else has it.
    let ours = unsafe { UnixStream::from_raw_fd(ours) };
    // SAFETY: it is plain numbers, for which zero is fine. The empty path means `there` itself.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX.try_into().map_err(io::Error::other)?;
    let place = (&raw const address).cast();
    let size = size_of_val(&address).try_into().map_err(io::Error::other)?;
    // SAFETY: the address lives until the call returns, and is `size` bytes long.
    Errno::result(unsafe { connectat(there.as_raw_fd(), ours.as_raw_fd(), place, size) })?;
    Ok(ours)
}

/// `false` if the sandbox is off, and signals work as usual.
pub fn ask_to_stop() -> bool {
    let pinentry = OPENED.get().and_then(|opened| opened.pinentry.as_ref());
    // SAFETY: the handle stays open, and the rest are numbers.
    let stop = |it: &OwnedFd| unsafe { libc::pdkill(it.as_raw_fd(), libc::SIGTERM) };
    pinentry.is_some_and(|it| Errno::result(stop(it)).is_ok())
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use nix::{
        fcntl::{OFlag, openat},
        sys::stat::Mode,
    };
    use std::{
        fs::{self, File},
        io::{Read as _, Write as _},
        net::UdpSocket,
        os::unix::{net::UnixListener, process::ExitStatusExt as _},
        process::Command,
    };

    #[test]
    fn only_what_is_open_stays_reachable() -> Result<()> {
        if crate::sandbox::run_alone("freebsd::tests::only_what_is_open_stays_reachable")? {
            return Ok(());
        }
        let folder = tempfile::tempdir()?;
        let path = folder.path().join("bus");
        let bus = UnixListener::bind(&path)?;
        // SAFETY: nothing else reads or changes the environment in this process.
        unsafe {
            std::env::set_var(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={},guid=1", path.display()),
            );
        }
        fs::write(folder.path().join("entry"), "x")?;
        let opened = File::open(folder.path())?.into();
        let mut program = Command::new("/bin/sleep").arg("60").spawn()?;
        assert!(super::connect(&path).is_none() && !super::ask_to_stop());
        super::start(Some(&opened), Some(program.id()))?;

        assert!(Command::new("/usr/bin/true").status().is_err());
        assert!(File::open("/etc/passwd").is_err() && fs::read_dir("/").is_err());
        assert!(UdpSocket::bind("127.0.0.1:0").is_err());
        assert!(super::connect("/other".as_ref()).is_none());
        openat(&opened, "entry", OFlag::O_RDONLY, Mode::empty())?;
        assert!(openat(&opened, "../..", OFlag::O_RDONLY, Mode::empty()).is_err());
        for _ in ["once", "again"] {
            let mut ours = super::connect(&path).context("not opened")??;
            ours.write_all(b"x")?;
            drop(ours);
            let mut text = String::new();
            bus.accept()?.0.read_to_string(&mut text)?;
            assert_eq!(text, "x");
        }
        assert!(super::ask_to_stop());
        assert_eq!(program.wait()?.signal(), Some(nix::libc::SIGTERM));
        Ok(())
    }
}
