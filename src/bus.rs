//! Connections to D-Bus.
use anyhow::{Context as _, Result, anyhow};
use std::{io::ErrorKind, time::Duration};
use zbus::{Connection, DynamicType, Message, Proxy, connection::Builder};

pub const CALL_LIMIT: Duration = Duration::from_secs(5);
/// Fixed on purpose: an address from the environment could lead to a fake Polkit.
const SYSTEM: &str = "unix:path=/var/run/dbus/system_bus_socket";

pub async fn system() -> Result<Connection> {
    connect(SYSTEM)
        .await
        .map_err(|error| match error.downcast_ref() {
            Some(zbus::Error::Connection(why, _)) if why.kind() == ErrorKind::NotFound => {
                anyhow!("D-Bus is not running")
            }
            _ => error.context("the system bus can't be reached"),
        })
}

/// `None` if this user has no session bus.
pub async fn session() -> Result<Option<Connection>> {
    let Some(address) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").filter(|a| !a.is_empty())
    else {
        return Ok(None);
    };
    let address = address.to_str().filter(|address| is_plain(address));
    let address = address.context("only plain socket addresses are allowed for the session bus")?;
    let bus = connect(address).await;
    Ok(Some(bus.context("the session bus can't be reached")?))
}

async fn connect(address: &str) -> Result<Connection> {
    let builder = Builder::address(address);
    #[cfg(target_os = "freebsd")]
    let builder = match socket(address).and_then(crate::sandbox::connect) {
        Some(Ok(stream)) => Builder::unix_stream(stream),
        Some(Err(why)) => {
            let address = Box::new(address.try_into()?);
            return Err(zbus::Error::Connection(why.into(), address).into());
        }
        None => builder, // no sandbox
    };
    let connecting = tokio::time::timeout(CALL_LIMIT, builder.build());
    Ok(connecting.await.context("nothing answered")??)
}

pub async fn call<B>(object: &Proxy<'_>, method: &'static str, body: &B) -> Result<Message>
where
    B: serde::Serialize + DynamicType + Sync,
{
    tokio::time::timeout(CALL_LIMIT, object.call_method(method, body))
        .await
        .with_context(|| format!("{method} got no answer"))?
        .with_context(|| format!("{method} failed"))
}

#[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
fn socket(address: &str) -> Option<&std::path::Path> {
    let path = address.strip_prefix("unix:path=")?.split(',').next()?;
    Some(path.as_ref())
}

/// Where the two buses listen, for a sandbox that has to know before it starts.
#[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
pub fn sockets() -> Vec<std::path::PathBuf> {
    let session = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    [SYSTEM, &session]
        .into_iter()
        .filter_map(socket)
        .map(Into::into)
        .collect()
}

/// Other kinds of address can run a command.
fn is_plain(address: &str) -> bool {
    (address.starts_with("unix:path=") || address.starts_with("unix:abstract="))
        && !address.contains(';')
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_plain_addresses() {
        for good in [
            "unix:path=/run/user/1/bus",
            "unix:abstract=/tmp/dbus-x,guid=1",
        ] {
            assert!(super::is_plain(good));
        }
        for bad in [
            "unixexec:path=/bin/sh",
            "autolaunch:",
            "tcp:host=localhost,port=1",
            "unix:path=/x;unixexec:path=/bin/sh",
            "unix:runtime=yes",
        ] {
            assert!(!super::is_plain(bad));
        }
    }
}
