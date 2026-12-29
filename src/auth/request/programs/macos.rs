//! macOS answers questions about programs through `libproc` and `sysctl`.
use super::{Program, texts};
use nix::libc::{self, c_int, c_void};
use std::{env, fs, mem, os::unix::fs::MetadataExt as _, path::Path, path::PathBuf, ptr};

/// From `<sys/proc_info.h>`.
const PROC_ALL_PIDS: u32 = 1;
const PROC_TTY_ONLY: u32 = 3;
/// The longest command line that macOS allows.
const MOST: usize = 1 << 20;

pub fn program(id: u32) -> Option<Program> {
    let short = short(id)?;
    // The system's own name for it can be cut off, or that of a file such as "2.1.0". What it
    // was started as is only known for this user's programs. Login shells have a `-` there.
    let first = words(id).and_then(|words| words.into_iter().next());
    let name = first.as_deref().and_then(|name| {
        let name = name.trim_start_matches('-').rsplit('/').next();
        name.filter(|name| !name.is_empty())
    });
    Some(Program {
        name: name.map_or(short.name, Into::into),
        parent: short.parent,
    })
}

/// With the system's own name for it.
fn short(id: u32) -> Option<Program> {
    let info: libc::proc_bsdshortinfo = info(id, libc::PROC_PIDT_SHORTBSDINFO)?;
    Some(Program {
        name: texts(&info.pbsi_comm.map(i8::cast_unsigned)).next()?,
        parent: info.pbsi_ppid,
    })
}

/// How many words there are, the program's file, some zeros, and then the words. What follows
/// them is the program's environment, which is none of our business.
pub fn words(id: u32) -> Option<Vec<String>> {
    let mut which = [libc::CTL_KERN, libc::KERN_PROCARGS2, id.try_into().ok()?];
    let mut answer = zeroize::Zeroizing::new(vec![0; MOST]);
    let mut size = answer.len();
    let place = answer.as_mut_ptr().cast();
    // SAFETY: the call reads 3 numbers and writes at most `size` bytes to `answer`.
    let result = unsafe {
        libc::sysctl(
            which.as_mut_ptr(),
            3,
            place,
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    (result == 0).then(|| parse(answer.get(..size)?))?
}

fn parse(answer: &[u8]) -> Option<Vec<String>> {
    let (count, rest) = answer.split_first_chunk()?;
    let count = usize::try_from(c_int::from_ne_bytes(*count)).ok()?;
    let file = rest.iter().position(|byte| *byte == 0)?;
    let rest = rest.get(file..)?;
    let start = rest.iter().position(|byte| *byte != 0)?;
    Some(texts(rest.get(start..)?).take(count).collect())
}

pub fn folder(id: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let info: libc::proc_vnodepathinfo = info(id, libc::PROC_PIDVNODEPATHINFO)?;
    let path = info.pvi_cdir.vip_path.as_flattened().iter();
    let path = path.map(|letter| letter.cast_unsigned());
    let path: Vec<_> = path.take_while(|letter| *letter != 0).collect();
    (!path.is_empty()).then(|| std::ffi::OsStr::from_bytes(&path).into())
}

/// The programs in the terminal where the person is, and every tmux: see `is_ssh`. `gpg-agent`
/// tells us only which terminal it is. `gpg` takes its own if `GPG_TTY` is not set, and so does
/// `--check`.
pub fn around() -> Option<(Vec<u32>, Vec<u32>)> {
    let terminal = match env::var_os("GPG_TTY").filter(|name| !name.is_empty()) {
        Some(name) => {
            let number = fs::metadata(Path::new("/dev").join(name)).ok()?.rdev();
            u32::try_from(number).ok()?
        }
        None => {
            let own: libc::proc_bsdinfo = info(std::process::id(), libc::PROC_PIDTBSDINFO)?;
            own.e_tdev
        }
    };
    // Without a terminal, this is the number for none.
    if terminal == u32::MAX || terminal == 0 {
        return None;
    }
    let mut viewers = list(PROC_ALL_PIDS, 0);
    viewers.retain(|id| short(*id).is_some_and(|it| it.name == "tmux"));
    Some((list(PROC_TTY_ONLY, terminal), viewers))
}

fn list(kind: u32, which: u32) -> Vec<u32> {
    // SAFETY: without a place, the call only says how many bytes it needs.
    let size = unsafe { libc::proc_listpids(kind, which, ptr::null_mut(), 0) };
    let count = usize::try_from(size).unwrap_or_default() / size_of::<u32>();
    let mut found = vec![0_u32; count + 100]; // more can start in between
    let size = c_int::try_from(size_of_val(&*found)).unwrap_or_default();
    // SAFETY: the call writes at most `size` bytes to `found`.
    let size = unsafe { libc::proc_listpids(kind, which, found.as_mut_ptr().cast(), size) };
    found.truncate(usize::try_from(size).unwrap_or_default() / size_of::<u32>());
    found.retain(|id| *id != 0);
    found
}

/// What the system knows about a program. `T` must be the structure that belongs to `kind`.
fn info<T: Copy>(id: u32, kind: c_int) -> Option<T> {
    let id = id.try_into().ok()?;
    let size = size_of::<T>().try_into().ok()?;
    let mut info = mem::MaybeUninit::<T>::zeroed();
    let place = info.as_mut_ptr().cast::<c_void>();
    // SAFETY: the call writes at most `size` bytes to `info`.
    let written = unsafe { libc::proc_pidinfo(id, kind, 0, place, size) };
    // SAFETY: it is filled, and only has numbers.
    (written == size).then(|| unsafe { info.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_out_the_environment() {
        let answer = [
            &3_i32.to_ne_bytes()[..],
            b"/bin/x\0\0\0\0x\0\0a b\0SECRET=1\0",
        ]
        .concat();
        assert_eq!(
            parse(&answer),
            Some(vec!["x".into(), String::new(), "a b".into()])
        );
        assert_eq!(parse(b"\0"), None);
    }

    /// Those of root too, or `sshd` would stay unnoticed.
    #[test]
    fn knows_the_systems_programs() {
        let first = program(1).map(|it| (it.name, it.parent));
        assert_eq!(first, Some(("launchd".into(), 0)));
        assert!(list(PROC_ALL_PIDS, 0).contains(&std::process::id()));
    }
}
