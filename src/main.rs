//! Returns saved `GnuPG` passphrases after approval.
#[cfg(unix)]
mod account;
mod auth;
#[cfg(all(unix, not(target_os = "macos")))]
mod bus;
mod commands;
mod config;
mod key;
mod log;
mod outside;
mod privilege;
mod proxy;
mod report;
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
    #[arg(long, conflicts_with_all = ["list", "forget", "forget_all"])]
    check: bool,

    /// Show which keys you saved
    #[arg(long, conflicts_with_all = ["forget", "forget_all"])]
    list: bool,

    /// Delete one key's passphrase, by its name or keygrip
    #[arg(long, value_name = "KEY", conflicts_with = "forget_all")]
    forget: Option<OsString>,

    /// Delete everything you saved
    #[arg(long)]
    forget_all: bool,

    /// Use other settings
    #[arg(long, value_name = "FILE", conflicts_with_all = ["list", "forget", "forget_all"])]
    config: Option<PathBuf>,

    /// From the first option that is not ours, everything is for normal pinentry.
    #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
    others: Vec<OsString>,
}

impl Options {
    /// Options we don't know are for normal pinentry, which reports wrong ones itself. But
    /// together with one of ours that nobody would see.
    fn refuse_unknown(&self) {
        let is_ours = self.check || self.list || self.forget.is_some() || self.forget_all;
        if let Some(other) = self.others.first()
            && is_ours
        {
            let text = format!("unknown option {}", other.display());
            Self::command()
                .error(ErrorKind::UnknownArgument, text)
                .exit();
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
    run(&options, privilege)
}

#[tokio::main(flavor = "current_thread")]
async fn run(options: &Options, privilege: Privilege) -> ExitCode {
    let config = options.config.as_deref();
    if options.check {
        return commands::check(Config::load(config), privilege).await;
    }
    let result = if options.list {
        commands::list(privilege)
    } else if let Some(key) = &options.forget {
        commands::forget(key, privilege).await
    } else if options.forget_all {
        commands::forget_all(privilege).await
    } else {
        if io::stdin().is_terminal() {
            eprintln!(
                "GnuPG starts this program for you. For help, press Ctrl+C and run: pinentry-bio --help"
            );
        }
        let config = configure(config);
        if let Err(error) = proxy::serve(&config, &options.others, privilege).await {
            crate::log!(Error, "{error:#}");
            return ExitCode::FAILURE;
        }
        Ok(())
    };
    if let Err(error) = result {
        eprintln!("pinentry-bio: {error:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
    let _ = log::LEVEL.set(config.log_level);
    if let Some(error) = problem {
        crate::log!(
            Error,
            "{error:#}; until this is fixed, nothing is saved or returned"
        );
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
                assert!(!options.check && !options.list);
                assert!(options.forget.is_none() && !options.forget_all);
            }
        }
        Ok(())
    }

    #[test]
    fn our_options() -> anyhow::Result<()> {
        assert!(parse(&["--config=x", "--check"])?.check);
        assert!(parse(&["--list"])?.list);
        assert_eq!(parse(&["--forget", "AB"])?.forget, Some("AB".into()));
        assert!(parse(&["--forget-all"])?.forget_all);
        for bad in [
            &["--config"][..],
            // Without a name, never everything.
            &["--forget"],
            &["--forget", "--config", "x"],
            &["--forget", "AB", "--forget-all"],
            &["--check", "--forget-all"],
            &["--check", "--list"],
            &["--list", "--forget", "AB"],
            // It would change nothing.
            &["--list", "--config", "x"],
            &["--forget-all", "--config", "x"],
        ] {
            assert!(parse(bad).is_err());
        }
        Ok(())
    }
}
