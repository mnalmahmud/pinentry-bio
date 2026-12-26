//! Returns saved `GnuPG` passphrases after approval.
mod auth;
#[cfg(not(target_os = "macos"))]
mod bus;
mod commands;
mod config;
mod privilege;
mod proxy;
mod sandbox;
mod secret;
mod store;

use config::Config;
use privilege::Privilege;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};

const HELP: &str = "\
Usage: pinentry-bio [--config FILE] [PINENTRY OPTIONS]

Returns saved GnuPG passphrases after you approve, and otherwise opens your
normal pinentry.

  --config FILE  use this configuration file
  --check        report what works and how to fix what does not
  --forget [KEY] delete everything saved for you, or for one key, given as the
                 keygrip shown by gpg -K --with-keygrip
  --help         show this help
  --version      show the version

Other options go to normal pinentry.";

fn main() -> ExitCode {
    let privilege = match privilege::start() {
        Ok(privilege) => privilege,
        Err(error) => {
            eprintln!("pinentry-bio: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    let mut action = Action::Serve;
    let mut config_path = None;
    let mut native_args = Vec::new();
    let mut args = std::env::args_os().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help") => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            Some("--version") => {
                println!("pinentry-bio {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Some("--check") => action = Action::Check,
            Some("--forget") => {
                let key = args.next_if(|key| !key.as_encoded_bytes().starts_with(b"-"));
                action = Action::Forget(key);
            }
            Some("--config") => {
                let Some(path) = args.next() else {
                    eprintln!("pinentry-bio: --config needs a file");
                    return ExitCode::from(2);
                };
                config_path = Some(PathBuf::from(path));
            }
            _ => native_args.push(arg),
        }
    }
    run(action, config_path.as_deref(), &native_args, privilege)
}

enum Action {
    Serve,
    Check,
    Forget(Option<OsString>),
}

#[tokio::main(flavor = "current_thread")]
async fn run(
    action: Action,
    config: Option<&Path>,
    args: &[OsString],
    privilege: Privilege,
) -> ExitCode {
    let result = match action {
        Action::Check => return commands::check(Config::load(config), privilege).await,
        Action::Forget(key) => commands::forget(key, privilege)
            .await
            .inspect_err(|error| eprintln!("pinentry-bio: {error:#}")),
        Action::Serve => {
            let config = configure(config);
            proxy::serve(&config, args, privilege)
                .await
                .inspect_err(|error| tracing::error!("{error:#}"))
        }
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
        .with_writer(std::io::stderr)
        .with_max_level(config.log_level)
        .init();
    if let Some(error) = problem {
        tracing::error!("{error:#}; until this is fixed, nothing is saved or returned");
    }
    config
}
