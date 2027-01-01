//! Saving and returning, against the fake Windows Hello in `webauthn.rs`.
use super::*;
use std::path::{Path, PathBuf};

const FAKE: &str = "pinentry = \"FAKE\"";
const SAVE: &str = "Save your passphrase with Windows Hello";
/// The number we give could come from WSL, where it means another program. And no `gpg-agent`
/// started us, whose connections would tell more.
const USE: &str = "GnuPG wants to use your key key";

struct Hello(tempfile::TempDir);

impl Hello {
    /// One request like those of `gpg-agent`. Returns the answer, what normal pinentry saw,
    /// and the texts of our windows.
    fn request(&self, mode: &str, pins: &str, confirms: &str) -> (String, String, Vec<String>) {
        fs::write(self.0.path().join("hello"), mode).unwrap();
        let _ = fs::remove_file(self.0.path().join("hello.log"));
        let folder = self.0.path().to_str().unwrap();
        let flavor = if mode == "w32" { "w32" } else { "qt" };
        let env = [("HELLO_DIR", folder), ("FAKE_FLAVOR", flavor)];
        let finger = format!("{FAKE}\nfingerprint_only = true");
        let config = if mode == "finger" { &finger } else { FAKE };
        let mut proxy = Proxy::start_with(config, &[], &env);
        fs::write(proxy.dir.path().join("pins"), pins).unwrap();
        fs::write(proxy.dir.path().join("confirms"), confirms).unwrap();
        proxy.send(b"OPTION allow-external-password-cache\n");
        proxy.send(format!("OPTION owner={}/0 pc\n", std::process::id()).as_bytes());
        proxy.send(b"SETKEYINFO n/TEST\nSETDESC Unlock%0Akey\nGETPIN\n");
        proxy.expect(&["OK ready", "OK", "OK", "OK", "OK"]);
        let mut answer = proxy.line();
        while !answer.ends_with("OK") {
            answer += " ";
            answer += &proxy.line();
        }
        proxy.send(b"BYE\n");
        assert!(proxy.exit().0.success());
        let windows = fs::read_to_string(self.0.path().join("hello.log")).unwrap_or_default();
        let windows = windows.lines().map(str::to_owned).collect();
        (answer, proxy.file("log"), windows)
    }

    /// Types a passphrase and agrees to save it. Returns the texts of our windows.
    fn save(&self, mode: &str) -> Vec<String> {
        let (answer, log, windows) = self.request(mode, "right", "ok\nok");
        assert_eq!(answer, "D right OK");
        assert!(log.contains("Windows Hello"), "{log}");
        let failed = log.contains("Couldn't save");
        assert_eq!(failed, entries().is_empty(), "{log}");
        windows
    }

    fn saved(&self) {
        let (answer, log, windows) = self.request("", "", "");
        assert_eq!(answer, "D right OK");
        assert!(!log.contains("GETPIN") && !log.contains("CONFIRM"), "{log}");
        assert!(windows.len() == 1 && windows[0] == USE, "{windows:?}");
    }
}

fn folder() -> PathBuf {
    Path::new(&std::env::var_os("LOCALAPPDATA").unwrap()).join("pinentry-bio")
}

fn entries() -> Vec<PathBuf> {
    let files = fs::read_dir(folder())
        .unwrap()
        .map(|file| file.unwrap().path());
    files.filter(|file| !file.ends_with("hello.key")).collect()
}

/// Changes the encrypted passphrase, which the name and one more byte follow.
fn damaged(content: &[u8]) -> Vec<u8> {
    let mut content = content.to_vec();
    let last = content.len() - "\0\x03key\0".len() - 1;
    content[last] ^= 1;
    content
}

#[test]
fn only_hello_opens_what_is_saved() {
    // Somebody's real passphrases could be there.
    assert!(
        !folder().join("hello.key").exists(),
        "run this on a test computer"
    );
    let hello = Hello(tempfile::tempdir().unwrap());
    let keys = hello.0.path().join("keys");
    let count = || fs::read_dir(&keys).map_or(0, Iterator::count);

    // Without a PIN, or on an older Windows, nothing is offered, and --check says why.
    for (mode, advice) in [
        ("missing", "it isn't set up. Add a PIN"),
        ("old", "this Windows is too old"),
    ] {
        let (answer, log, windows) = hello.request(mode, "typed", "");
        assert_eq!((answer.as_str(), windows.len()), ("D typed OK", 0));
        assert!(!log.contains("CONFIRM"), "{log}");
        let mut check = Command::new(env!("CARGO_BIN_EXE_pinentry-bio"));
        let check = check.arg("--check").env("HELLO_DIR", hello.0.path());
        let output = check.output().unwrap().stdout;
        let output = String::from_utf8_lossy(&output);
        let expected = format!("✗ Windows Hello can't ask you, because {advice}");
        assert!(output.contains(&expected), "{output}");
    }

    // `pinentry-w32` takes two questions, and shows a `_` in its buttons.
    for (confirms, kept) in [("cancel\ncancel", 0), ("cancel\nok", 1)] {
        let (_, log, windows) = hello.request("w32", "typed", confirms);
        assert_eq!((log.matches("CONFIRM").count(), windows.len()), (2, 0));
        assert!(log.contains("SETOK Stop asking"), "{log}");
        let never = entries()
            .iter()
            .filter(|file| fs::read(file).unwrap()[5] == 0)
            .count();
        assert_eq!((never, entries().len()), (kept, kept));
    }
    fs::remove_dir_all(folder()).unwrap();

    // Hello must be reliable before anything depends on it.
    assert_eq!(hello.save("random").len(), 3);
    assert!(count() == 0 && !folder().join("hello.key").exists());
    // Cancelling is no error to look into.
    let (_, cancelled, asked) = hello.request("refuse", "typed", "ok");
    assert!(asked.len() == 1 && entries().is_empty());
    assert!(!cancelled.contains("Couldn't save"), "{cancelled}");
    assert_eq!(hello.save("unasked").len(), 2);
    assert_eq!(count(), 0);

    assert_eq!(hello.save("").len(), 3);
    let [entry] = &*entries() else {
        panic!("not one entry")
    };
    let content = fs::read(entry).unwrap();
    assert!(content.starts_with(b"PBIO\x02\x04"));
    assert!(!content.windows(5).any(|part| part == b"right"));
    hello.saved();
    let mut list = Command::new(env!("CARGO_BIN_EXE_pinentry-bio"));
    let output = list.arg("--list").output().unwrap().stdout;
    assert_eq!(
        String::from_utf8_lossy(&output),
        "NAME  TYPE  SAVED  KEYGRIP\nkey   GPG   yes    n/TEST\n"
    );

    // Refused, or a Hello that did not ask: type it. The entry stays, and no question.
    for mode in ["refuse", "unasked"] {
        let (answer, log, windows) = hello.request(mode, "typed", "");
        assert_eq!((answer.as_str(), windows.len()), ("D typed OK", 1));
        assert!(!log.contains("CONFIRM"), "{log}");
        assert_eq!(fs::read(entry).unwrap(), content);
    }

    // Hello would also accept the PIN, so `fingerprint_only` cannot work, and Hello is not asked.
    let (typed, _, shown) = hello.request("finger", "typed", "");
    assert_eq!((typed.as_str(), shown.len()), ("D typed OK", 0));
    assert_eq!(fs::read(entry).unwrap(), content);
    fs::remove_file(entry).unwrap();
    assert!(hello.save("finger").is_empty() && entries().is_empty());
    fs::write(entry, &content).unwrap();

    // A damaged entry, or one whose key is gone, can be saved again.
    fs::write(entry, damaged(&content)).unwrap();
    let windows = hello.save("");
    assert!(windows[0] == USE && windows[1..] == [SAVE], "{windows:?}");
    hello.saved();

    // Without the number of our key, there is a new one. The old one stays and still opens.
    let older = fs::read(entry).unwrap();
    fs::remove_file(folder().join("hello.key")).unwrap();
    fs::write(entry, damaged(&older)).unwrap();
    assert_eq!(hello.save("").len(), 4);
    assert_eq!(count(), 2);
    hello.saved();
    fs::write(entry, older).unwrap();
    hello.saved();

    fs::remove_dir_all(&keys).unwrap();
    let (_, log, _) = hello.request("refuse", "typed", "cancel\ncancel");
    assert!(log.contains("CONFIRM"), "{log}");
    assert_eq!(hello.save("").len(), 5);
    hello.saved();

    let mut proxy = Proxy::start(FAKE);
    proxy.send(b"CLEARPASSPHRASE n/TEST\n");
    proxy.expect(&["OK ready", "OK"]);
    assert_eq!(entries(), [""; 0].map(PathBuf::from));
    fs::remove_dir_all(folder()).unwrap();
}
