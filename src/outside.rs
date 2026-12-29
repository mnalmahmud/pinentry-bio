//! Reading the person's own files, such as those of git.
use std::{io, path::Path};

/// The start of a file. Another program reads it, so that `SELinux` can keep us out of the
/// person's files, and because that one never has our group.
#[cfg(unix)]
pub fn read(file: &Path) -> io::Result<String> {
    let mut input = std::ffi::OsString::from("if=");
    input.push(file);
    // Not `head`, which cannot count bytes on OpenBSD.
    let mut command = std::process::Command::new("/bin/dd");
    let answer = command
        .arg(input)
        .args(["bs=65536", "count=1"])
        .stdin(std::process::Stdio::null())
        .output()?;
    if !answer.status.success() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(String::from_utf8_lossy(&answer.stdout).into_owned())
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
