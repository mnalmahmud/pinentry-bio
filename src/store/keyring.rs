//! The desktop keyring, through the Secret Service interface. It only ever receives
//! encrypted passphrases, so the connection itself needs no encryption.
use super::is_storable;
use crate::{
    bus::{self, CALL_LIMIT},
    secret::Secret,
};
use anyhow::{Context as _, Result, bail, ensure};
use futures_util::StreamExt as _;
use std::{collections::HashMap, time::Duration};
use tokio::time::timeout;
use zbus::{
    Connection, DynamicType, OwnedObjectPath, OwnedVariant, Proxy, Variant,
    wire::DynamicDeserialize,
};
use zeroize::Zeroizing;

const SERVICE: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const SCHEMA: &str = "io.github.mnalmahmud.pinentry-bio";
/// Under which normal pinentry saves passphrases itself, readable for every program.
const OLD_SCHEMA: &str = "org.gnupg.Passphrase";
/// How long the person has to unlock the keyring. Shorter in debug builds, for the tests.
const UNLOCK_LIMIT: Duration = Duration::from_secs(if cfg!(debug_assertions) { 8 } else { 60 });

type Attributes<'a> = HashMap<&'a str, &'a str>;
/// Session, parameters, value and content type.
type Item = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

pub struct Keyring {
    bus: Connection,
    session: OwnedObjectPath,
}

impl Keyring {
    /// `None` if no keyring is running. With `start`, the system may start one.
    pub async fn connect(start: bool) -> Result<Option<Self>> {
        let Some(bus) = bus::session().await? else {
            return Ok(None);
        };
        if !start && !is_running(&bus).await? {
            return Ok(None);
        }
        let input = Variant::from("");
        let (_, session): (OwnedVariant, OwnedObjectPath) =
            call(&bus, ROOT, "Service", "OpenSession", &("plain", input)).await?;
        Ok(Some(Self { bus, session }))
    }

    /// `None` if the keyring is open but has no such item.
    pub async fn load(&self, entry: &str, version: &str) -> Result<Option<Vec<u8>>> {
        let attributes = attributes(Some(entry), Some(version));
        let target = match self.search(&attributes).await?.into_iter().next() {
            Some(item) => item,
            // Some keyrings cannot search while locked.
            None => self.default_collection().await?,
        };
        self.unlock(&target).await?;
        // Again, because unlocking can give items new paths.
        let Some(item) = self.search(&attributes).await?.into_iter().next() else {
            return Ok(None);
        };
        let value = self.secret(&item).await?;
        if value.is_empty() {
            // KDE can report a cancelled unlock as a success and then return nothing.
            // If it is unlocked, it lost the value, as in a crash soon after saving.
            let proxy =
                Proxy::new(&self.bus, SERVICE, &item, "org.freedesktop.Secret.Item").await?;
            let locked: bool = timeout(CALL_LIMIT, proxy.get_property("Locked")).await??;
            ensure!(!locked, "the keyring is still locked");
            return Ok(None);
        }
        Ok(Some(value))
    }

    pub async fn save(&self, entry: &str, version: &str, value: &[u8]) -> Result<()> {
        let collection = self.default_collection().await?;
        self.unlock(&collection).await?;
        let attributes = attributes(Some(entry), Some(version));
        let properties = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Variant::from("pinentry-bio"),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(attributes),
            ),
        ]);
        let secret = (&self.session, &b""[..], value, "application/octet-stream");
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = call(
            &self.bus,
            &collection,
            "Collection",
            "CreateItem",
            &(properties, secret, false),
        )
        .await?;
        self.prompt(&prompt).await?;
        // Reading it back proves that it was really stored, and unchanged.
        ensure!(
            self.load(entry, version).await?.as_deref() == Some(value),
            "the keyring did not keep the passphrase"
        );
        Ok(())
    }

    /// Deletes one version or all of them, for one entry or all. Never shows a prompt:
    /// without our key a leftover item is useless. `false` if a prompt would be needed.
    pub async fn delete(&self, entry: Option<&str>, version: Option<&str>) -> Result<bool> {
        let items = self.search(&attributes(entry, version)).await?;
        self.delete_items(items).await
    }

    async fn delete_items(&self, items: Vec<OwnedObjectPath>) -> Result<bool> {
        let mut gone = true;
        for item in items {
            let (prompt,): (OwnedObjectPath,) =
                call(&self.bus, &item, "Item", "Delete", &()).await?;
            gone &= prompt.as_str() == "/";
        }
        Ok(gone)
    }

    async fn search(&self, attributes: &Attributes<'_>) -> Result<Vec<OwnedObjectPath>> {
        let (mut unlocked, locked) = self.search_both(attributes).await?;
        unlocked.extend(locked);
        Ok(unlocked)
    }

    /// The items that are unlocked, and those that are not.
    async fn search_both(
        &self,
        attributes: &Attributes<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        call(&self.bus, ROOT, "Service", "SearchItems", &(attributes,)).await
    }

    /// What normal pinentry saved for this key, or for all. Only if that is unlocked, because
    /// nobody expects a question about it.
    async fn search_old(&self, id: Option<&str>) -> Result<Vec<OwnedObjectPath>> {
        let mut attributes = HashMap::from([("xdg:schema", OLD_SCHEMA)]);
        attributes.extend(id.map(|id| ("keygrip", id)));
        Ok(self.search_both(&attributes).await?.0)
    }

    pub async fn count_old(&self, id: Option<&str>) -> Result<usize> {
        Ok(self.search_old(id).await?.len())
    }

    pub async fn load_old(&self, id: &str) -> Result<Option<Secret>> {
        let Some(item) = self.search_old(Some(id)).await?.into_iter().next() else {
            return Ok(None);
        };
        let value = Zeroizing::new(self.secret(&item).await?);
        Ok(is_storable(&value).then(|| Secret::new(&value)))
    }

    /// Never shows a prompt. `false` if one would be needed.
    pub async fn delete_old(&self, id: &str) -> Result<bool> {
        let items = self.search_old(Some(id)).await?;
        self.delete_items(items).await
    }

    async fn secret(&self, item: &OwnedObjectPath) -> Result<Vec<u8>> {
        let ((_, _, value, _),): (Item,) =
            call(&self.bus, item, "Item", "GetSecret", &(&self.session,)).await?;
        Ok(value)
    }

    async fn default_collection(&self) -> Result<OwnedObjectPath> {
        let (path,): (OwnedObjectPath,) =
            call(&self.bus, ROOT, "Service", "ReadAlias", &("default",)).await?;
        ensure!(
            path.as_str() != "/",
            "the keyring has no default collection"
        );
        Ok(path)
    }

    /// Always asks the keyring, because KDE's own "locked" state can be wrong.
    async fn unlock(&self, object: &OwnedObjectPath) -> Result<()> {
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            call(&self.bus, ROOT, "Service", "Unlock", &(vec![object],)).await?;
        self.prompt(&prompt).await
    }

    async fn prompt(&self, path: &OwnedObjectPath) -> Result<()> {
        if path.as_str() == "/" {
            return Ok(());
        }
        let prompt = Proxy::new(&self.bus, SERVICE, path, "org.freedesktop.Secret.Prompt").await?;
        let mut completed = prompt.receive_signal("Completed").await?;
        // One limit for both, because a keyring may answer the call only after the person did.
        let asking = async {
            prompt.call_method("Prompt", &("",)).await?;
            completed.next().await.context("the keyring disconnected")
        };
        let Ok(signal) = timeout(UNLOCK_LIMIT, asking).await else {
            let _ = timeout(CALL_LIMIT, prompt.call_method("Dismiss", &())).await;
            bail!("the keyring was not unlocked in time");
        };
        let signal = signal?;
        let (dismissed, _): (bool, OwnedVariant) = signal.body().deserialize()?;
        ensure!(!dismissed, "unlocking the keyring was cancelled");
        Ok(())
    }
}

/// For `--check`.
pub async fn describe() -> Result<&'static str> {
    let running = match bus::session().await? {
        Some(bus) => is_running(&bus).await?,
        None => false,
    };
    Ok(if running {
        "New passphrases are saved in your desktop keyring"
    } else {
        "New passphrases are saved in a folder only pinentry-bio can open. Encrypt your disk, or a \
         thief could read them."
    })
}

fn attributes<'a>(entry: Option<&'a str>, version: Option<&'a str>) -> Attributes<'a> {
    let mut attributes = HashMap::from([("xdg:schema", SCHEMA)]);
    attributes.extend(entry.map(|entry| ("entry", entry)));
    attributes.extend(version.map(|version| ("version", version)));
    attributes
}

async fn is_running(bus: &Connection) -> Result<bool> {
    let name = "org.freedesktop.DBus";
    let daemon = Proxy::new(bus, name, "/org/freedesktop/DBus", name).await?;
    let reply = bus::call(&daemon, "NameHasOwner", &(SERVICE,)).await?;
    Ok(reply.body().deserialize()?)
}

async fn call<B, R>(
    bus: &Connection,
    path: &str,
    interface: &str,
    method: &'static str,
    body: &B,
) -> Result<R>
where
    B: serde::Serialize + DynamicType + Sync,
    R: for<'d> DynamicDeserialize<'d>,
{
    let interface = format!("org.freedesktop.Secret.{interface}");
    let object = Proxy::new(bus, SERVICE, path, interface).await?;
    let reply = bus::call(&object, method, body).await;
    Ok(reply.context("the keyring")?.body().deserialize()?)
}
