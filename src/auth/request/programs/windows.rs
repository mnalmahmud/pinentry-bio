//! Windows' programs. `GnuPG` does not say there which one asks, but we can find it.
use super::{Program, only_client};
use std::{
    cell::RefCell,
    ffi::{OsString, c_void},
    os::windows::{
        ffi::OsStringExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::PathBuf,
    ptr, slice,
    time::{Duration, Instant},
};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::{FILETIME, INVALID_HANDLE_VALUE, LocalFree},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS,
        },
        Networking::WinSock::AF_INET,
        System::{
            Diagnostics::{
                Debug::ReadProcessMemory,
                ToolHelp::{
                    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                    TH32CS_SNAPPROCESS,
                },
            },
            Threading::{
                GetProcessTimes, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
            },
        },
        UI::Shell::CommandLineToArgvW,
    },
};

thread_local! {
    /// All programs, and since when we know them. Windows only lists all at once, and one
    /// request needs several.
    static PROGRAMS: RefCell<Option<(Instant, Vec<PROCESSENTRY32W>)>> = const { RefCell::new(None) };
}

fn find(id: u32) -> Option<PROCESSENTRY32W> {
    const FRESH: Duration = Duration::from_secs(1);
    PROGRAMS.with_borrow_mut(|known| {
        if !matches!(known, Some((since, _)) if since.elapsed() < FRESH) {
            *known = Some((Instant::now(), programs()?));
        }
        let (_, programs) = known.as_ref()?;
        programs.iter().find(|it| it.th32ProcessID == id).copied()
    })
}

fn programs() -> Option<Vec<PROCESSENTRY32W>> {
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>().try_into().ok()?,
        ..Default::default()
    };
    let mut programs = Vec::new();
    // SAFETY: the list is ours to close, unless there is none. The entry says how long it is.
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if list == INVALID_HANDLE_VALUE {
            return None;
        }
        let list = OwnedHandle::from_raw_handle(list);
        let mut more = Process32FirstW(list.as_raw_handle(), &raw mut entry);
        while more != 0_i32 {
            programs.push(entry);
            more = Process32NextW(list.as_raw_handle(), &raw mut entry);
        }
    }
    Some(programs)
}

pub fn program(id: u32) -> Option<Program> {
    let found = find(id)?;
    let name = found.szExeFile.split(|letter| *letter == 0).next()?;
    let name = PathBuf::from(OsString::from_wide(name));
    // Windows gives the number of a program that ended to a new one, which started nobody here.
    let parent = found.th32ParentProcessID;
    let is_newer = started(parent)
        .zip(started(id))
        .is_some_and(|(it, own)| it > own);
    Some(Program {
        // Windows starts `GPG.EXE` as `gpg` too, and we compare names.
        name: name.file_stem()?.to_string_lossy().to_lowercase(),
        parent: if is_newer { 0 } else { parent },
    })
}

pub fn words(id: u32) -> Option<Vec<String>> {
    /// Where the parameters have the command line.
    const COMMAND: usize = 0x70;
    let mut line = parameter(id, COMMAND).filter(|line| !line.is_empty())?;
    line.push(0);
    let mut count = 0_i32;
    // SAFETY: the line ends in a zero. The answer has `count` texts that do too, and is freed once.
    unsafe {
        let words = CommandLineToArgvW(line.as_ptr(), &raw mut count);
        if words.is_null() {
            return None;
        }
        let list = slice::from_raw_parts(words, usize::try_from(count).unwrap_or_default());
        let list = list.iter().map(|word| crate::windows::from_wide(*word));
        let list = list.map(|word| word.to_string_lossy().into()).collect();
        LocalFree(words.cast());
        Some(list)
    }
}

/// The one it was started in, which is what git does with its helpers.
pub fn folder(id: u32) -> Option<PathBuf> {
    /// Where the parameters have the folder.
    const FOLDER: usize = 0x38;
    let path = PathBuf::from(OsString::from_wide(&parameter(id, FOLDER)?));
    Some(path.components().collect()) // without the last `\`
}

/// The only program connected to `gpg-agent`, which uses TCP inside this computer.
pub fn client() -> Option<u32> {
    let agent = program(std::process::id())?.parent;
    let list = connections()?;
    // State, then address and port of this end and of the other one, then the program.
    let rows = list.get(1..)?.as_chunks::<6>().0;
    // Not those that are closing: whoever is waiting for us has not hung up.
    let open = MIB_TCP_STATE_ESTAB.cast_unsigned();
    let ours = rows
        .iter()
        .filter(|[state, .., id]| *id == agent && *state == open);
    let peers: Vec<_> = ours
        .flat_map(|[_, address, port, their_address, their_port, _]| {
            rows.iter().filter_map(move |[_, a, b, c, d, id]| {
                ([a, b, c, d] == [their_address, their_port, address, port]).then_some(*id)
            })
        })
        .collect();
    only_client(agent, &peers)
}

/// The number of rows, and then the rows.
fn connections() -> Option<Vec<u32>> {
    let mut list = Vec::<u32>::new();
    for _ in 0..5_u8 {
        let mut size = u32::try_from(size_of_val(&*list)).ok()?;
        let (place, kind) = (list.as_mut_ptr(), TCP_TABLE_OWNER_PID_CONNECTIONS);
        // SAFETY: the call writes at most `size` bytes to `list`, and else says how many it needs.
        let result =
            unsafe { GetExtendedTcpTable(place.cast(), &raw mut size, 0, AF_INET.into(), kind, 0) };
        if result == 0 {
            let count = usize::try_from(*list.first()?).ok()?;
            list.truncate(count * 6 + 1);
            return Some(list);
        }
        list = vec![0_u32; size as usize / 4 + 60]; // more can come in between
    }
    None
}

fn open(id: u32, rights: PROCESS_ACCESS_RIGHTS) -> Option<OwnedHandle> {
    // SAFETY: it only takes numbers, and a handle that is not null is ours to close.
    unsafe {
        let handle = OpenProcess(rights, 0, id);
        (!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle))
    }
}

fn started(id: u32) -> Option<u64> {
    let program = open(id, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut times = [FILETIME::default(); 4];
    let [start, end, kernel, user] = &mut times;
    // SAFETY: the handle is open, and the call fills in all four.
    let known = unsafe { GetProcessTimes(program.as_raw_handle(), start, end, kernel, user) };
    let time = u64::from(start.dwHighDateTime) << 32_u32 | u64::from(start.dwLowDateTime);
    (known != 0).then_some(time)
}

/// A text among the parameters that a program was started with. They are in its own memory, at
/// places that debuggers rely on and that are the same for every 64-bit Windows. A 32-bit
/// program has a 64-bit copy.
fn parameter(id: u32, which: usize) -> Option<Vec<u16>> {
    const PARAMETERS: usize = 0x20;
    const { assert!(size_of::<usize>() == 8) };
    let program = open(id, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let mut basics = [0_usize; 6];
    let size = u32::try_from(size_of_val(&basics)).ok()?;
    let place = basics.as_mut_ptr().cast();
    // SAFETY: the handle is open, and the call writes `size` bytes to `basics`.
    let result = unsafe {
        let handle = program.as_raw_handle();
        NtQueryInformationProcess(
            handle,
            ProcessBasicInformation,
            place,
            size,
            ptr::null_mut(),
        )
    };
    let [_, block, ..] = basics;
    if result != 0_i32 || block == 0 {
        return None;
    }
    let [parameters] = read(&program, block.checked_add(PARAMETERS)?)?;
    // Its length in bytes, in the first two of them, and where it is.
    let [length, start] = read(&program, parameters.checked_add(which)?)?;
    let mut text = vec![0_u16; (length & 0xffff) / 2];
    read_into(&program, start, &mut text)?;
    Some(text)
}

fn read<const COUNT: usize>(program: &OwnedHandle, from: usize) -> Option<[usize; COUNT]> {
    let mut numbers = [0; COUNT];
    read_into(program, from, &mut numbers)?;
    Some(numbers)
}

/// `T` is a kind of number.
fn read_into<T: Copy>(program: &OwnedHandle, from: usize, to: &mut [T]) -> Option<()> {
    let from = ptr::with_exposed_provenance::<c_void>(from);
    let (place, size) = (to.as_mut_ptr().cast(), size_of_val(to));
    // SAFETY: the handle is open. The call checks `from` itself, and writes `size` bytes to `to`.
    let result =
        unsafe { ReadProcessMemory(program.as_raw_handle(), from, place, size, ptr::null_mut()) };
    (result != 0).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_programs_in_capitals() -> anyhow::Result<()> {
        use std::process::{Command, Stdio};

        let folder = tempfile::tempdir()?;
        let gpg = folder.path().join("GPG.EXE");
        std::fs::copy(std::env::var("ComSpec")?, &gpg)?;
        // It waits for commands until we end it.
        let mut child = Command::new(gpg)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let found = program(child.id());
        child.kill()?;
        child.wait()?;
        assert_eq!(found.map(|it| it.name).as_deref(), Some("gpg"));
        Ok(())
    }

    #[test]
    fn knows_its_own_connections() -> anyhow::Result<()> {
        let server = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = u32::from(server.local_addr()?.port().to_be());
        let client = std::net::TcpStream::connect(server.local_addr()?)?;
        let list = connections().unwrap_or_default();
        drop(client);
        let rows = list.get(1..).unwrap_or_default().as_chunks::<6>().0;
        let own = std::process::id();
        assert!(
            rows.iter()
                .any(|[_, _, _, _, to, id]| *to == port && *id == own)
        );
        Ok(())
    }
}
