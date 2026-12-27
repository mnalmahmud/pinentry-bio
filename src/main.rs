//! Returns saved `GnuPG` passphrases after approval.
#[cfg(unix)]
mod account;
mod auth;
#[cfg(all(unix, not(target_os = "macos")))]
mod bus;
mod commands;
mod config;
mod privilege;
mod proxy;
mod report;
mod sandbox;
mod secret;
mod store;
#[cfg(windows)]
mod windows;

use clap::{CommandFactory as _, Parser, error::ErrorKind};
use config::Config;
use privilege::Privilege;
use std::{
    ffi::OsString,
    io::{self, IsTerminal as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

/// Unlock your GPG keys with a fingerprint or your login password.
#[derive(Parser)]
#[command(
    // As normal pinentry shows it, for programs that look for its name.
    version = concat!("(pinentry) ", env!("CARGO_PKG_VERSION")),
    override_usage = "pinentry-bio [OPTIONS]",
    after_help = "Other options go to your passphrase window"
)]
struct Options {
    /// See if everything works
    #[arg(long, conflicts_with_all = ["list", "forget"])]
    check: bool,

    /// Show which keys you saved
    #[arg(long, conflicts_with = "forget")]
    list: bool,

    /// Delete everything you saved, or one key's passphrase, by its name or keygrip
    #[arg(long, value_name = "KEY")]
    #[expect(clippy::option_option, reason = "the option, and then its value")]
    forget: Option<Option<OsString>>,

    /// Use other settings
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// From the first option that is not ours, everything is for normal pinentry.
    #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
    others: Vec<OsString>,
}

impl Options {
    /// `GnuPG` may start us with any option, but never from a terminal. A person there, or
    /// one who asked us for something, made a mistake. Without one it goes on like normal
    /// pinentry, and only says so.
    fn refuse_unknown(&self) {
        let is_ours = self.check || self.list || self.forget.is_some();
        let is_by_hand = is_ours || io::stdin().is_terminal();
        if let Some(other) = self.others.first()
            && is_by_hand
        {
            let text = format!("unknown option {}", other.display());
            Self::command()
                .error(ErrorKind::UnknownArgument, text)
                .exit();
        }
        if is_by_hand && !is_ours {
            eprintln!(
                "GnuPG starts this program for you. For help, press Ctrl+C and run: pinentry-bio --help"
            );
        }
    }
}

fn main() -> ExitCode {
    let privilege = match privilege::start() {
        Ok(privilege) => privilege,
        Err(error) => {
            eprintln!("pinentry-bio: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    let options = Options::parse();
    options.refuse_unknown();
    run(options, privilege)
}

#[tokio::main(flavor = "current_thread")]
async fn run(options: Options, privilege: Privilege) -> ExitCode {
    let config = options.config.as_deref();
    if options.check {
        return commands::check(Config::load(config), privilege).await;
    }
    let result = if options.list {
        commands::list(privilege).inspect_err(|error| eprintln!("pinentry-bio: {error:#}"))
    } else if let Some(key) = options.forget {
        commands::forget(key, privilege)
            .await
            .inspect_err(|error| eprintln!("pinentry-bio: {error:#}"))
    } else {
        let config = configure(config);
        proxy::serve(&config, &options.others, privilege)
            .await
            .inspect_err(|error| tracing::error!("{error:#}"))
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Loads the configuration and starts logging. An invalid one must not stop pinentry.
fn configure(path: Option<&Path>) -> Config {
    let (config, problem) = match Config::load(path) {
        Ok(config) => (config, None),
        Err(error) => {
            let config = Config {
                is_broken: true,
                ..Config::default()
            };
            (config, Some(error))
        }
    };
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_max_level(config.log_level)
        .init();
    if let Some(error) = problem {
        tracing::error!("{error:#}; until this is fixed, nothing is saved or returned");
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, clap::Error> {
        Options::try_parse_from(std::iter::once(&"pinentry-bio").chain(args))
    }

    #[test]
    fn options_are_consistent() {
        Options::command().debug_assert();
    }

    #[test]
    fn unknown_options_are_for_normal_pinentry() -> anyhow::Result<()> {
        for others in [
            &["--display", ":0", "--check", "--config", "x"][..],
            &["-D", ":0", "--ttyname=/dev/pts/1"],
            &["--chek"],
            &["--no-global-grab", "--", "-x", ""],
            &[],
        ] {
            for own in [&[][..], &["--config", "ours"]] {
                let options = parse(&[own, others].concat())?;
                assert_eq!(options.others, others);
                assert_eq!(options.config.is_some(), !own.is_empty());
                assert!(!options.check && !options.list && options.forget.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn our_options() -> anyhow::Result<()> {
        assert!(parse(&["--config=x", "--check"])?.check);
        assert!(parse(&["--list"])?.list);
        assert_eq!(parse(&["--forget"])?.forget, Some(None));
        assert_eq!(parse(&["--forget", "AB"])?.forget, Some(Some("AB".into())));
        let both = parse(&["--forget", "--config", "x"])?;
        assert!(both.forget == Some(None) && both.config.is_some());
        for bad in [
            &["--config"][..],
            &["--check", "--forget"],
            &["--check", "--list"],
            &["--list", "--forget"],
        ] {
            assert!(parse(bad).is_err());
        }
        Ok(())
    }
}
