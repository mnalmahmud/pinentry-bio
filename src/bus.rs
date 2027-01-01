//! Connections to D-Bus.
use anyhow::{Context as _, Result, anyhow};
use std::{io::ErrorKind, time::Duration};
use zbus::{
    Connection, DynamicType, Message, OwnedObjectPath, OwnedVariant, Proxy, connection::Builder,
};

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
    let connecting = tokio::time::timeout(CALL_LIMIT, Builder::address(address).build());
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

pub async fn property(
    bus: &Connection,
    service: &str,
    path: &OwnedObjectPath,
    interface: &str,
    name: &str,
) -> Result<OwnedVariant> {
    let object = Proxy::new(bus, service, path, "org.freedesktop.DBus.Properties").await?;
    let reply = call(&object, "Get", &(interface, name)).await?;
    Ok(reply.body().deserialize()?)
}

/// Whether somebody offers this service now. Asking the service itself could start it.
pub async fn is_running(bus: &Connection, service: &str) -> Result<bool> {
    let name = "org.freedesktop.DBus";
    let daemon = Proxy::new(bus, name, "/org/freedesktop/DBus", name).await?;
    let reply = call(&daemon, "NameHasOwner", &(service,)).await?;
    Ok(reply.body().deserialize()?)
}

/// Whether the bus would start this service when it is needed.
pub async fn can_start(bus: &Connection, service: &str) -> Result<bool> {
    let name = "org.freedesktop.DBus";
    let daemon = Proxy::new(bus, name, "/org/freedesktop/DBus", name).await?;
    let reply = call(&daemon, "ListActivatableNames", &()).await?;
    let names: Vec<String> = reply.body().deserialize()?;
    Ok(names.iter().any(|known| known == service))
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
