//! Assuan lines: limits and parsing. Lines keep their original bytes.
use crate::secret::{Secret, keep_out_of_swap};
use anyhow::{Context as _, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::{Zeroize as _, Zeroizing};

pub const MAX_CONTENT: usize = 1000;
pub const MAX_LINE: usize = MAX_CONTENT + 2; // CR LF

pub struct LineReader<R> {
    inner: R,
    buffer: Box<Zeroizing<[u8; MAX_LINE]>>, // boxed so that moves leave no copies
    filled: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub fn new(inner: R) -> Self {
        let buffer = Box::new(Zeroizing::new([0; MAX_LINE]));
        keep_out_of_swap(&**buffer);
        Self {
            inner,
            buffer,
            filled: 0,
        }
    }

    /// The next line including its ending, or `None` at end of input.
    /// Safe to use in `select!`: a partial line stays in the buffer.
    pub async fn next(&mut self) -> Result<Option<Secret>> {
        loop {
            let parts = self.buffer.split_at_mut_checked(self.filled);
            let (read, free) = parts.context("Assuan line too long")?;
            let mut lines = read.split_inclusive(|byte| *byte == b'\n');
            if let Some(line) = lines.next().filter(|line| line.ends_with(b"\n")) {
                let line = Secret::new(line);
                read.copy_within(line.len().., 0);
                self.filled -= line.len();
                read.iter_mut().skip(self.filled).for_each(u8::zeroize);
                ensure!(content(&line).len() <= MAX_CONTENT, "Assuan line too long");
                return Ok(Some(line));
            }
            ensure!(!free.is_empty(), "Assuan line too long");
            match self.inner.read(free).await? {
                0 if self.filled == 0 => return Ok(None),
                0 => bail!("unterminated Assuan line"),
                count => self.filled += count,
            }
        }
    }
}

fn content(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Splits a line into its first word and the rest.
pub fn parts(line: &[u8]) -> (&[u8], &[u8]) {
    let line = content(line);
    let end = line
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(line.len());
    let (word, rest) = line.split_at_checked(end).unwrap_or((line, b""));
    (word, rest.trim_ascii())
}

pub fn is(line: &[u8], command: &str) -> bool {
    parts(line).0.eq_ignore_ascii_case(command.as_bytes())
}

/// Blank lines and comments get no reply.
pub fn is_silent(line: &[u8]) -> bool {
    content(line).is_empty() || line.starts_with(b"#")
}

/// The bytes in a `D` line, or `None` if it is malformed. Spaces count.
pub fn data(line: &[u8]) -> Option<Secret> {
    unescape(content(line).get(2..)?)
}

/// `None` if malformed.
pub fn unescape(mut rest: &[u8]) -> Option<Secret> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(rest.len()));
    keep_out_of_swap(bytes.spare_capacity_mut());
    while let Some((&first, after)) = rest.split_first() {
        if first == b'%' {
            let (digits, after) = after.split_first_chunk::<2>()?;
            let digits = std::str::from_utf8(digits).ok()?;
            bytes.push(u8::from_str_radix(digits, 16).ok()?);
            rest = after;
        } else {
            bytes.push(first);
            rest = after;
        }
    }
    Some(Secret::new(&bytes))
}

/// `line` needs room for three bytes per input byte, so that it never moves.
pub fn escape_into(bytes: &[u8], line: &mut Vec<u8>) {
    for byte in bytes {
        match byte {
            b'%' => line.extend_from_slice(b"%25"),
            b'\r' => line.extend_from_slice(b"%0D"),
            b'\n' => line.extend_from_slice(b"%0A"),
            _ => line.push(*byte),
        }
    }
}

/// Name and value of `OPTION [--]name [=] [value]`, as libassuan reads it. `None` if it is
/// something else, or if normal pinentry will refuse it.
pub fn option(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let (command, rest) = parts(line);
    if !command.eq_ignore_ascii_case(b"OPTION") {
        return None;
    }
    let rest = rest.strip_prefix(b"--").unwrap_or(rest);
    let end = rest
        .iter()
        .position(|byte| *byte == b'=' || byte.is_ascii_whitespace());
    let (name, value) = rest.split_at_checked(end.unwrap_or(rest.len()))?;
    let value = value.trim_ascii();
    match value.strip_prefix(b"=") {
        Some(b"") => None,
        Some(value) => Some((name, value.trim_ascii())),
        None => Some((name, value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert!(is(b"gEtPiN\t--x\r\n", "GETPIN"));
        assert!(!is(b"GETPINS\n", "GETPIN"));
        assert_eq!(parts(b"SETKEYINFO  n/AB \n").1, b"n/AB");
        for (line, value) in [
            (&b"OPTION allow-x\n"[..], &b""[..]),
            (b"option --allow-x \n", b""),
            (b"OPTION allow-x=1\n", b"1"),
            (b"OPTION allow-x = 1 2\r\n", b"1 2"),
            (b"OPTION allow-x 1\n", b"1"),
        ] {
            assert_eq!(option(line), Some((&b"allow-x"[..], value)));
        }
        for bad in [&b"SETDESC allow-x\n"[..], b"OPTION allow-x =\n"] {
            assert_eq!(option(bad), None);
        }
        assert!(is_silent(b"\r\n") && is_silent(b"# hi\n") && !is_silent(b"NOP\n"));
    }

    #[test]
    fn data_survives_escaping() {
        let original = b" a%b\r\n \xc3\xa9 ";
        let mut line = b"D ".to_vec();
        escape_into(original, &mut line);
        line.push(b'\n');
        assert_eq!(data(&line).as_deref(), Some(&original[..]));
        for bad in [&b"D %"[..], b"D %1", b"D %zz", b"D"] {
            assert!(data(bad).is_none());
        }
    }

    #[tokio::test]
    async fn limits_and_wiping() -> Result<()> {
        let mut input = vec![b'x'; 1000];
        input.extend_from_slice(b"\r\nBYE\n");
        let mut reader = LineReader::new(&*input);
        assert_eq!(reader.next().await?.map(|l| l.len()), Some(1002));
        assert_eq!(reader.next().await?.as_deref(), Some(&b"BYE\n"[..]));
        assert!(reader.buffer.iter().all(|b| *b == 0));
        assert!(reader.next().await?.is_none());

        let long = [&[b'x'; 1001][..], b"\n"].concat();
        for bad in [&b"no newline"[..], &long, &[b'x'; 5000]] {
            assert!(LineReader::new(bad).next().await.is_err());
        }
        Ok(())
    }
}
