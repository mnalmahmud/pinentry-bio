//! `pinentry.py` for Windows, which starts only real programs.
#![cfg_attr(not(windows), allow(unused, reason = "only used on Windows"))]
#![allow(
    clippy::unwrap_used,
    clippy::significant_drop_tightening,
    reason = "only for tests, and a crash is how one fails"
)]
use std::{
    env, fs,
    io::{BufRead as _, Write as _},
    path::PathBuf,
    process, thread,
    time::Duration,
};

fn file(name: &str) -> PathBuf {
    PathBuf::from(env::var_os("FAKE_DIR").unwrap()).join(name)
}

fn note(name: &str, data: &[u8]) {
    let mut file = fs::File::options()
        .create(true)
        .append(true)
        .open(file(name))
        .unwrap();
    file.write_all(data).unwrap();
}

/// One answer per line, used in order.
fn next(name: &str) -> Option<String> {
    let text = fs::read_to_string(file(name)).ok()?;
    let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
    fs::write(file(name), rest).unwrap();
    Some(first.into())
}

fn send(text: &str) {
    let mut output = std::io::stdout();
    output.write_all(text.as_bytes()).unwrap();
    output.flush().unwrap();
}

/// `pinentry-w32` has no third button, and answers "cancel" like others answer that button.
fn is_w32() -> bool {
    env::var_os("FAKE_FLAVOR").is_some_and(|flavor| flavor == "w32")
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    note("args", args.join("\n").as_bytes());
    // Nobody else can open this while we run.
    #[cfg(windows)]
    let _running = {
        use std::os::windows::fs::OpenOptionsExt as _;
        let mut options = fs::File::options();
        options
            .create(true)
            .append(true)
            .share_mode(0)
            .open(file("running"))
            .unwrap()
    };
    send("OK ready\n");
    let mut input = std::io::stdin().lock();
    let mut line = Vec::new();
    while input.read_until(b'\n', &mut line).unwrap() > 0 {
        note("log", &line);
        let text = String::from_utf8_lossy(&line).trim().to_owned();
        line.clear();
        match text.split(' ').next().unwrap().to_uppercase().as_str() {
            word if word.is_empty() || word.starts_with('#') => {}
            "GETPIN" => match next("pins") {
                Some(pin) => send(&format!("D {pin}\nOK\n")),
                None => send("S STATUS kept\nD a%25b\nOK\n"),
            },
            "CONFIRM" => send(match next("confirms").unwrap().as_str() {
                "ok" => "OK\n",
                "third" => "ERR 83886194 no\n",
                _ if is_w32() => "ERR 83886194 no\n",
                _ => "ERR 83886179 no\n",
            }),
            "GETINFO" if is_w32() => send("D w32\nOK\n"),
            "GETINFO" if text == "GETINFO flavor" => send("D qt\nOK\n"),
            "HANG" => {
                note("hanging", b"x");
                thread::sleep(Duration::from_secs(60));
            }
            "DIE" => process::exit(3),
            "ASK" => {
                send("INQUIRE QUALITY x\n");
                while !line.starts_with(b"END") && !line.starts_with(b"CAN") {
                    line.clear();
                    assert!(input.read_until(b'\n', &mut line).unwrap() > 0);
                    note("log", &line);
                }
                line.clear();
                send("S asked\nOK\n");
            }
            "BYE" => return send("OK closing\n# last words\n"),
            "BAD" => send("ERR 1 no\n"),
            _ => send("OK\n"),
        }
    }
}
