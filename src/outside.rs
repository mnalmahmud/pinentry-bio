//! Reading the person's own files, such as those of git.
use std::{io, path::Path};

/// Nobody can type a passphrase while we wait on a stuck network folder.
#[cfg(unix)]
const LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The start of a file. Another program reads it, so that `SELinux` can keep us out of the
/// person's files, and because that one never has our group.
#[cfg(unix)]
pub fn read(file: &Path) -> io::Result<String> {
    use std::{
        io::Read as _,
        process::{Command, Stdio},
        sync::mpsc,
        thread,
    };
    let mut input = std::ffi::OsString::from("if=");
    input.push(file);
    // Not `head`, which cannot count bytes on OpenBSD.
    let mut child = Command::new("/bin/dd")
        .arg(input)
        .args(["bs=65536", "count=1"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = child.stdout.take().ok_or(io::ErrorKind::Other)?;
    let (sender, answer) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = sender.send(output.read_to_end(&mut bytes).map(|_| bytes));
    });
    let Ok(bytes) = answer.recv_timeout(LIMIT) else {
        let _ = child.kill();
        return Err(io::ErrorKind::TimedOut.into());
    };
    let bytes = bytes?;
    if !child.wait()?.success() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The start of a file. Neither of the reasons for another program exists on Windows.
#[cfg(windows)]
pub fn read(file: &Path) -> io::Result<String> {
    use io::Read as _;
    let mut bytes = Vec::new();
    let file = std::fs::File::open(file)?;
    file.take(65536).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn gives_up_on_a_file_that_never_answers() -> anyhow::Result<()> {
        let folder = tempfile::tempdir()?;
        let file = folder.path().join("fifo");
        nix::unistd::mkfifo(&file, nix::sys::stat::Mode::S_IRWXU)?;
        let error = read(&file).err().map(|error| error.kind());
        assert_eq!(error, Some(io::ErrorKind::TimedOut));
        Ok(())
    }
}
