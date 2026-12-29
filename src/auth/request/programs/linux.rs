//! Linux describes each program in a folder of `/proc`.
use super::{Program, texts};
use std::{fs, path::PathBuf};

pub fn program(id: u32) -> Option<Program> {
    let status = fs::read(format!("/proc/{id}/status")).ok()?;
    parse(&String::from_utf8_lossy(&status))
}

/// Lines such as `Name:` and a tab, then the name.
fn parse(status: &str) -> Option<Program> {
    let get = |field| {
        let mut lines = status.lines();
        lines.find_map(|line| line.strip_prefix(field)?.strip_prefix(":\t"))
    };
    Some(Program {
        name: get("Name")?.into(),
        parent: get("PPid")?.parse().ok()?,
    })
}

pub fn words(id: u32) -> Option<Vec<String>> {
    let line = fs::read(format!("/proc/{id}/cmdline")).ok()?;
    Some(texts(&line).collect())
}

pub fn folder(id: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{id}/cwd")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_the_status() {
        let status = "Name:\tMy (app\nUmask:\t0022\nPid:\t20\nPPid:\t10\n";
        let program = parse(status).map(|it| (it.name, it.parent));
        assert_eq!(program, Some(("My (app".into(), 10)));
        assert!(parse("Name:\tx\n").is_none());
    }
}
