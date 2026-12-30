//! Runs the real program against a scripted normal pinentry.
#![allow(clippy::unwrap_used, reason = "a panic is how a test fails")]
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::mpsc::{Receiver, channel},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(10);

#[cfg(windows)]
#[path = "proxy/hello.rs"]
mod hello;

#[cfg(unix)]
fn fake() -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fakes/pinentry.py").into()
}

/// Also puts the fake Windows Hello beside our program, where Windows finds it first.
#[cfg(windows)]
fn fake() -> String {
    static COPIED: std::sync::Once = std::sync::Once::new();
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_pinentry-bio"));
    let examples = program.with_file_name("examples");
    COPIED.call_once(|| {
        let from = examples.join("webauthn.dll");
        fs::copy(from, program.with_file_name("webauthn.dll")).unwrap();
    });
    let path = examples.join("pinentry.exe");
    path.to_str().unwrap().replace('\\', "/")
}

struct Proxy {
    dir: tempfile::TempDir,
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
}

impl Proxy {
    fn start(config: &str) -> Self {
        Self::start_with(config, &[], &[])
    }

    fn start_with(config: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut proxy = Self::spawn(config, args, env);
        let output = BufReader::new(proxy.child.stdout.take().unwrap());
        let (sender, lines) = channel();
        thread::spawn(move || {
            for line in output.lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        proxy.lines = lines;
        proxy
    }

    /// `FAKE` in the configuration becomes the path of the scripted pinentry. Nothing reads
    /// the output yet.
    fn spawn(config: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        fs::write(&file, config.replace("FAKE", &fake())).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_pinentry-bio"))
            .arg("--config")
            .arg(file)
            .args(args)
            .envs(env.iter().copied())
            .env("FAKE_DIR", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take(),
            dir,
            child,
            lines: channel().1,
        }
    }

    fn ready() -> Self {
        let proxy = Self::start("pinentry = \"FAKE\"");
        assert_eq!(proxy.line(), "OK ready");
        proxy
    }

    fn send(&mut self, bytes: &[u8]) {
        self.input.as_mut().unwrap().write_all(bytes).unwrap();
    }

    fn line(&self) -> String {
        self.lines.recv_timeout(LIMIT).unwrap()
    }

    fn expect(&self, expected: &[&str]) {
        for line in expected {
            assert_eq!(self.line(), *line);
        }
    }

    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    fn wait_for(&self, name: &str) {
        let end = Instant::now() + LIMIT;
        while self.file(name).is_empty() {
            assert!(Instant::now() < end, "no {name}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn exit(&mut self) -> (ExitStatus, String) {
        let end = Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < end, "still running");
            thread::sleep(Duration::from_millis(10));
        };
        let mut errors = String::new();
        let stderr = self.child.stderr.take().unwrap();
        stderr.take(100_000).read_to_string(&mut errors).unwrap();
        (status, errors)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn passes_everything_through_and_exits_cleanly() {
    let mut proxy = Proxy::start_with("pinentry = \"FAKE\"", &["--display", ":7"], &[]);
    proxy.expect(&["OK ready"]);
    proxy.send(b"SETDESC caf\xc3\xa9%0A x \r\n");
    proxy.expect(&["OK"]);
    proxy.send(b"# comment\n\ngetpin\n");
    proxy.expect(&["S STATUS kept", "D a%25b", "OK"]);
    proxy.send(b"BAD\n");
    proxy.expect(&["ERR 1 no"]);
    proxy.send(b"BYE\n");
    proxy.expect(&["OK closing", "# last words"]);
    assert!(proxy.exit().0.success());
    assert_eq!(
        proxy.file("log"),
        "SETDESC café%0A x \r\n# comment\n\ngetpin\nBAD\nBYE\n"
    );
    assert_eq!(proxy.file("args"), "--display\n:7");
}

#[test]
fn relays_inquiries_both_ways() {
    let mut proxy = Proxy::ready();
    for end in ["END", "CAN"] {
        proxy.send(b"ASK\n");
        proxy.expect(&["INQUIRE QUALITY x"]);
        proxy.send(format!("D SETKEYINFO n/A\n{end}\n").as_bytes());
        proxy.expect(&["S asked", "OK"]);
    }
    assert!(proxy.file("log").contains("D SETKEYINFO n/A\nCAN\n"));
    // Answers that are already there before the question.
    proxy.send(b"ASK\nD x\nEND\nASK\nD y\nEND\nBYE\n");
    proxy.expect(&["INQUIRE QUALITY x", "S asked", "OK"].repeat(2));
    proxy.expect(&["OK closing"]);
}

#[test]
fn hides_key_and_cache_from_normal_pinentry() {
    let mut proxy = Proxy::ready();
    proxy.send(
        b"OPTION allow-external-password-cache\nOPTION ttyname=/dev/x\n\
          setkeyinfo n/SECRETID\nCLEARPASSPHRASE n/SECRETID\nNOP\n",
    );
    proxy.expect(&["OK"; 5]);
    assert_eq!(
        proxy.file("log"),
        "OPTION ttyname=/dev/x\nSETKEYINFO --clear\nNOP\n"
    );
}

#[test]
fn disabled_changes_nothing() {
    let mut proxy = Proxy::start("enabled = false\npinentry = \"FAKE\"");
    proxy.expect(&["OK ready"]);
    let lines = "OPTION allow-external-password-cache\nSETKEYINFO n/A\nCLEARPASSPHRASE n/A\n";
    proxy.send(lines.as_bytes());
    proxy.expect(&["OK"; 3]);
    assert_eq!(proxy.file("log"), lines);
}

#[test]
fn disconnect_during_a_prompt_stops_pinentry() {
    for input_stays_open in [false, true] {
        let mut proxy = Proxy::spawn("pinentry = \"FAKE\"", &[], &[]);
        let mut output = BufReader::new(proxy.child.stdout.take().unwrap());
        output.read_line(&mut String::new()).unwrap();
        proxy.send(b"HANG\n");
        proxy.wait_for("hanging");
        drop(output);
        if !input_stays_open {
            proxy.input = None;
        }
        assert!(!proxy.exit().0.success());
        #[cfg(unix)]
        assert_eq!(proxy.file("stopped"), "x");
        #[cfg(windows)]
        assert!(fs::File::open(proxy.dir.path().join("running")).is_ok());
    }
}

/// As `rbw` and scripts do.
#[test]
fn closing_only_the_input_still_gets_the_answer() {
    let mut proxy = Proxy::ready();
    proxy.send(b"ASK\n");
    proxy.input = None;
    proxy.expect(&["INQUIRE QUALITY x", "S asked", "OK"]);
    assert!(proxy.exit().0.success());
}

#[test]
fn disconnect_while_idle_is_clean() {
    let mut proxy = Proxy::ready();
    proxy.input = None;
    assert!(proxy.exit().0.success());
}

/// Runs `script`, where `"$0" --config "$1"` is our program. Kills it all if it hangs.
#[cfg(unix)]
fn in_shell(script: &str) -> (std::process::Output, tempfile::TempDir) {
    use std::{os::unix::process::CommandExt as _, sync::mpsc::RecvTimeoutError};

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    fs::write(&config, format!("pinentry = \"{}\"", fake())).unwrap();
    let child = Command::new("sh")
        .args(["-c", script])
        .arg(env!("CARGO_BIN_EXE_pinentry-bio"))
        .arg(config)
        .env("FAKE_DIR", dir.path())
        .current_dir(dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let group = format!("-{}", child.id());
    let (done, waiting) = channel::<()>();
    let limit = thread::spawn(move || {
        if waiting.recv_timeout(LIMIT) == Err(RecvTimeoutError::Timeout) {
            let _ = Command::new("kill").args(["-KILL", "--", &group]).status();
        }
    });
    let result = child.wait_with_output().unwrap();
    drop(done);
    limit.join().unwrap();
    (result, dir)
}

/// Some systems treat a pipe differently once its other end is closed.
#[cfg(unix)]
#[test]
fn input_that_ended_before_we_started_is_answered() {
    for (command, reply) in [
        ("BYE", "OK closing\n# last words\n"),
        ("GETPIN", "S STATUS kept\nD a%25b\nOK\n"),
    ] {
        let script = format!("echo {command} | (sleep 0.3; \"$0\" --config \"$1\")");
        let (result, _) = in_shell(&script);
        assert!(result.status.success(), "{result:?}");
        assert_eq!(result.stdout, format!("OK ready\n{reply}").as_bytes());
    }
}

#[cfg(unix)]
#[test]
fn files_and_dev_null_work_too() {
    let (result, _) = in_shell(
        "echo GETPIN >in && \"$0\" --config \"$1\" <in >out && cat out &&
         \"$0\" --config \"$1\" <in >/dev/null && \"$0\" --config \"$1\" </dev/null",
    );
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        result.stdout,
        b"OK ready\nS STATUS kept\nD a%25b\nOK\nOK ready\n"
    );
}

#[cfg(unix)]
#[test]
fn signals_stop_pinentry() {
    for signal in ["-INT", "-TERM", "-HUP"] {
        let mut proxy = Proxy::ready();
        proxy.send(b"HANG\n");
        proxy.wait_for("hanging");
        let pid = proxy.child.id().to_string();
        assert!(
            Command::new("kill")
                .args([signal, &pid])
                .status()
                .unwrap()
                .success()
        );
        assert!(!proxy.exit().0.success());
        assert_eq!(proxy.file("stopped"), "x", "{signal}");
    }
}

#[test]
fn pinentry_crash_and_bad_lines_end_the_session() {
    let long = [&[b'x'; 1001][..], b"\n"].concat();
    for bad in [&b"DIE\n"[..], &long] {
        let mut proxy = Proxy::ready();
        proxy.send(bad);
        let (status, errors) = proxy.exit();
        assert_eq!(status.code(), Some(1_i32), "{errors}");
    }
}

#[test]
fn full_length_line_passes() {
    let mut proxy = Proxy::ready();
    let line = format!("SETDESC {}\n", "x".repeat(992));
    proxy.send(line.as_bytes());
    proxy.expect(&["OK"]);
    assert_eq!(proxy.file("log"), line);
}

#[test]
fn no_usable_pinentry_is_reported() {
    let me = format!("pinentry = {:?}", env!("CARGO_BIN_EXE_pinentry-bio"));
    for config in ["pinentry = \"/nonexistent\"", "pinentry = \"true\"", &me] {
        let mut proxy = Proxy::start(config);
        assert!(
            proxy.line().starts_with("ERR 83886165 No pinentry"),
            "{config}"
        );
        assert_eq!(proxy.exit().0.code(), Some(1_i32));
    }
}

#[test]
fn broken_configuration_falls_back_without_quoting_it() {
    let bin = tempfile::tempdir().unwrap();
    let fallback = if cfg!(target_os = "macos") {
        "pinentry-mac"
    } else if cfg!(windows) {
        "pinentry.exe"
    } else {
        "pinentry"
    };
    #[cfg(unix)]
    std::os::unix::fs::symlink(fake(), bin.path().join(fallback)).unwrap();
    #[cfg(windows)]
    fs::copy(fake(), bin.path().join(fallback)).unwrap();
    let search = std::env::var_os("PATH").unwrap();
    let search = std::iter::once(bin.path().into()).chain(std::env::split_paths(&search));
    let search = std::env::join_paths(search).unwrap().into_string().unwrap();
    let mut proxy = Proxy::start_with("PBIOsecret = 1", &[], &[("PATH", &search)]);
    let greeting = proxy.line(); // on Windows from the real one, if GnuPG is installed
    assert!(greeting.starts_with("OK"), "{greeting}");
    proxy.send(b"BYE\n");
    let (status, errors) = proxy.exit();
    assert!(status.success());
    assert!(
        errors.contains("line 1") && !errors.contains("PBIOsecret"),
        "{errors}"
    );
}
