//! How `--check` tells what it found.
use anyhow::Result;
use std::{fmt::Display, process::ExitCode};

pub const CANNOT_SAVE: &str = "Can't save passphrases";

/// What `--check` tells. Problems come last, so that nobody overlooks them.
#[derive(Default)]
pub struct Report {
    problems: Vec<String>,
}

impl Report {
    /// `broken` is what to say before the reason if it does not work, as in "`broken`,
    /// because `result`".
    pub fn add(&mut self, broken: &str, result: Result<impl Display>) {
        match result {
            Ok(text) => self.works(&text.to_string()),
            Err(error) => self.problem(&format!("{broken}, because {}", explain(&error))),
        }
    }

    pub fn problem(&mut self, text: &str) {
        self.problems.push(text.into());
    }

    #[expect(clippy::unused_self, reason = "used like `add`")]
    pub fn works(&self, text: &str) {
        println!("✓ {text}");
    }

    /// Worth knowing, but nothing is broken.
    #[expect(clippy::unused_self, reason = "used like `add`")]
    pub fn note(&self, text: &str) {
        println!("• {text}");
    }

    pub fn finish(self) -> ExitCode {
        if self.problems.is_empty() {
            println!("\nEverything works");
            return ExitCode::SUCCESS;
        }
        println!("\nTo fix:");
        for problem in self.problems {
            println!("✗ {problem}");
        }
        ExitCode::FAILURE
    }
}

/// The error and its causes, without those that an earlier one already quotes.
pub fn explain(error: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in error.chain().map(ToString::to_string) {
        if text.is_empty() {
            text = cause;
        } else if !text.contains(&cause) {
            text = format!("{text}: {cause}");
        }
    }
    text
}

pub fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}
