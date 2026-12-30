//! The BSDs answer all questions about programs through `sysctl`.
use super::{Program, texts};
use nix::libc::{self, c_int};
use std::{mem::offset_of, path::PathBuf, ptr};

/// Enough for any command line. Longer ones stay unknown.
const MOST: usize = 1 << 20;

pub fn program(id: u32) -> Option<Program> {
    use libc::kinfo_proc as Answer;
    let id = c_int::try_from(id).ok()?;
    let (parent, name) = cfg_select! {
        target_os = "freebsd" => (offset_of!(Answer, ki_ppid), offset_of!(Answer, ki_comm)),
        target_os = "dragonfly" => (offset_of!(Answer, kp_ppid), offset_of!(Answer, kp_comm)),
        _ => (offset_of!(Answer, p_ppid), offset_of!(Answer, p_comm)),
    };
    let mut which = vec![libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, id];
    if cfg!(target_os = "openbsd") {
        // It also wants to know how long one answer is, and how many we take.
        which.extend([size_of::<Answer>().try_into().ok()?, 1_i32]);
    }
    let answer = ask(&which, size_of::<Answer>())?;
    Some(Program {
        name: texts(answer.get(name..)?).next()?,
        parent: u32::from_ne_bytes(*answer.get(parent..)?.first_chunk()?),
    })
}

pub fn words(id: u32) -> Option<Vec<String>> {
    let id = id.try_into().ok()?;
    #[cfg(not(target_os = "openbsd"))]
    let line = ask(
        &[libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ARGS, id],
        MOST,
    )?;
    #[cfg(target_os = "openbsd")]
    let line = {
        let which = [
            libc::CTL_KERN,
            libc::KERN_PROC_ARGS,
            id,
            libc::KERN_PROC_ARGV,
        ];
        let mut answer = ask(&which, MOST)?;
        // First comes the address of each word in our own memory, then the words.
        let first = usize::from_ne_bytes(*answer.first_chunk()?);
        let start = first.checked_sub(answer.as_ptr().addr())?;
        answer.drain(..start.min(answer.len()));
        answer
    };
    Some(texts(&line).collect())
}

pub fn folder(id: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let id = id.try_into().ok()?;
    #[cfg(target_os = "openbsd")]
    let which = [libc::CTL_KERN, libc::KERN_PROC_CWD, id];
    #[cfg(not(target_os = "openbsd"))]
    let which = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_CWD, id];
    // FreeBSD tells more than the path. 1024 is the longest path of the others.
    #[cfg(target_os = "freebsd")]
    let (start, room) = (
        offset_of!(libc::kinfo_file, kf_path),
        size_of::<libc::kinfo_file>(),
    );
    #[cfg(not(target_os = "freebsd"))]
    let (start, room) = (0, 1024);
    let answer = ask(&which, room)?;
    let path = answer.get(start..)?.split(|byte| *byte == 0).next()?;
    (!path.is_empty()).then(|| std::ffi::OsStr::from_bytes(path).into())
}

/// Nothing if the answer needs more room.
fn ask(which: &[c_int], room: usize) -> Option<Vec<u8>> {
    let mut answer = vec![0; room];
    let mut size = room;
    let count = which.len().try_into().ok()?;
    let place = answer.as_mut_ptr().cast();
    // SAFETY: the call reads `count` numbers and writes at most `size` bytes to `answer`.
    let result = unsafe {
        libc::sysctl(
            which.as_ptr(),
            count,
            place,
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    answer.truncate(size);
    (result == 0).then_some(answer)
}

cfg_select! {
    target_os = "openbsd" => {}
    _ => {
        pub use sockets::client;

        /// Who talks to `gpg-agent`, for requests about which it does not say so: on `DragonFly`
        /// all, and on FreeBSD those for SSH keys. As the system's own `sockstat` finds it.
        /// shortcut: for FreeBSD only until `GnuPG` has the patch from
        /// <https://lists.gnupg.org/pipermail/gnupg-devel/2026-December/036658.html>.
        mod sockets {
            use super::super::only_client;
            use nix::libc;
            use std::{ffi::CStr, iter, ptr};

            const _: () = assert!(size_of::<usize>() == 8);
            /// Where the lists have what we need. Both systems begin their entries alike.
            const PROGRAM: usize = 8;
            const OPEN_SOCKET: usize = 56;
            const END: usize = 8;
            const OTHER_END: usize = 24;
            const SOCKET: usize = if cfg!(target_os = "freebsd") { 672 } else { 16 };

            pub fn client() -> Option<u32> {
                let agent = nix::unistd::getppid().as_raw().try_into().ok()?;
                let (files, sockets) = (list(c"kern.file")?, list(c"net.local.stream.pcblist")?);
                only_client(agent, &peers(agent, &files, &sockets))
            }

            /// The programs that `agent` is connected with.
            fn peers(agent: u32, files: &[u8], sockets: &[u8]) -> Vec<u32> {
                let open: Vec<_> = entries(files)
                    .filter_map(|it| Some((program(it)?, number(it, OPEN_SOCKET)?)))
                    .collect();
                let ends: Vec<_> = entries(sockets)
                    .filter_map(|it| Some((number(it, SOCKET)?, number(it, END)?, number(it, OTHER_END)?)))
                    .collect();
                let mut peers = Vec::new();
                for (_, ours) in open.iter().filter(|(id, _)| *id == agent) {
                    let other = ends.iter().find(|(socket, _, other)| socket == ours && *other != 0);
                    let theirs = other.and_then(|(_, _, other)| ends.iter().find(|(_, end, _)| end == other));
                    if let Some((theirs, ..)) = theirs {
                        let who = open.iter().filter(|(_, socket)| socket == theirs);
                        peers.extend(who.map(|(id, _)| *id));
                    }
                }
                peers
            }

            /// Each begins with its size. FreeBSD puts short ones around the list, which have
            /// none of our numbers.
            fn entries(mut list: &[u8]) -> impl Iterator<Item = &[u8]> {
                iter::from_fn(move || {
                    let size = number(list, 0)?.try_into().ok().filter(|size| *size > 0)?;
                    let (entry, rest) = list.split_at_checked(size)?;
                    list = rest;
                    Some(entry)
                })
            }

            fn number(entry: &[u8], at: usize) -> Option<u64> {
                Some(u64::from_ne_bytes(*entry.get(at..)?.first_chunk()?))
            }

            fn program(entry: &[u8]) -> Option<u32> {
                Some(u32::from_ne_bytes(*entry.get(PROGRAM..)?.first_chunk()?))
            }

            fn list(name: &CStr) -> Option<Vec<u8>> {
                let ask = |place: *mut libc::c_void, size: &mut usize| {
                    // SAFETY: the name ends in a zero, and the call writes at most `size` bytes.
                    let result = unsafe {
                        libc::sysctlbyname(name.as_ptr(), place, size, ptr::null_mut(), 0)
                    };
                    (result == 0_i32).then_some(())
                };
                let mut size = 0;
                ask(ptr::null_mut(), &mut size)?;
                size *= 2; // it can grow in between
                let mut list = vec![0; size];
                ask(list.as_mut_ptr().cast(), &mut size)?;
                list.truncate(size);
                Some(list)
            }

            #[cfg(test)]
            mod tests {
                use super::*;
                use std::os::unix::net::UnixStream;

                /// The other end is ours too, so the system must say that we talk to ourselves.
                #[test]
                fn finds_the_other_end() -> anyhow::Result<()> {
                    let own = std::process::id();
                    let find = || {
                        let lists = list(c"kern.file").zip(list(c"net.local.stream.pcblist"));
                        lists.map(|(files, sockets)| peers(own, &files, &sockets))
                    };
                    let pair = UnixStream::pair()?;
                    let peers = find();
                    drop(pair);
                    assert!(peers.is_some_and(|peers| peers.contains(&own)));
                    Ok(())
                }
            }
        }
    }
}
