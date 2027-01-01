//! The desktop keyring, through the Secret Service interface. It only ever receives
//! encrypted passphrases, so the connection itself needs no encryption.
use super::is_storable;
use crate::{
    bus::{self, CALL_LIMIT},
    key::KeyIdentifier,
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

const NO_PLACE: &str =
    "it has no place for new passphrases. In KeePassXC, open a database and share a group.";

type Attributes<'a> = HashMap<&'a str, &'a str>;
/// Session, parameters, value and content type.
type Item = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// Which of our own items.
#[derive(Clone, Copy)]
pub enum Items<'a> {
    All,
    /// Every version of this entry.
    Entry(&'a str),
    Version(&'a str, &'a str),
}

pub struct Keyring {
    bus: Connection,
    session: OwnedObjectPath,
}

impl Keyring {
    /// `None` if no keyring is running. With `start`, also one that the system can start counts.
    pub async fn connect(start: bool) -> Result<Option<Self>> {
        let Some(bus) = bus::session().await? else {
            return Ok(None);
        };
        let is_there = bus::is_running(&bus, SERVICE).await?
            || (start && bus::can_start(&bus, SERVICE).await?);
        if !is_there {
            return Ok(None);
        }
        let input = Variant::from("");
        let (_, session): (OwnedVariant, OwnedObjectPath) =
            call(&bus, ROOT, "Service", "OpenSession", &("plain", input)).await?;
        Ok(Some(Self { bus, session }))
    }

    /// `None` if the keyring is open but has no such item.
    pub async fn load(&self, entry: &str, version: &str) -> Result<Option<Vec<u8>>> {
        let attributes = attributes(Items::Version(entry, version));
        // KeePassXC lets the person unlock it before it answers.
        let found = self.search(&attributes, UNLOCK_LIMIT).await?;
        let target = match found.into_iter().next() {
            Some(item) => item,
            // Some keyrings cannot search while locked.
            None => self.default_collection().await?.context(NO_PLACE)?,
        };
        self.unlock(&target).await?;
        // Again, because unlocking can give items new paths.
        let Some(item) = self
            .search(&attributes, CALL_LIMIT)
            .await?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        // KeePassXC asks for each item too, and before it was unlocked we had none to ask for.
        self.unlock(&item).await?;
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
        let collection = match self.default_collection().await? {
            Some(collection) => collection,
            None => self.set_up().await?,
        };
        self.unlock(&collection).await?;
        let attributes = attributes(Items::Version(entry, version));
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

    /// Never asks the person. An error if that is needed: without our key a leftover item is
    /// useless.
    pub async fn delete(&self, items: Items<'_>) -> Result<()> {
        for item in self.find(items).await? {
            let prompt = self.delete_item(&item).await?;
            ensure!(prompt.as_str() == "/", "the keyring wants to ask first");
        }
        Ok(())
    }

    /// The keyring may ask the person before each one.
    pub async fn ask_to_delete(&self, items: Items<'_>) -> Result<()> {
        for item in self.find(items).await? {
            self.prompt(&self.delete_item(&item).await?).await?;
        }
        Ok(())
    }

    /// An error if the keyring is locked.
    async fn find(&self, items: Items<'_>) -> Result<Vec<OwnedObjectPath>> {
        ensure!(self.is_open().await?, "the keyring is locked");
        self.search(&attributes(items), CALL_LIMIT).await
    }

    /// The question that the person must answer first, or `/`.
    async fn delete_item(&self, item: &OwnedObjectPath) -> Result<OwnedObjectPath> {
        let (prompt,) = call(&self.bus, item, "Item", "Delete", &()).await?;
        Ok(prompt)
    }

    /// Whether anything in it is unlocked. If not, `KeePassXC` would ask the person to unlock
    /// it at every search, so only search when they expect that.
    async fn is_open(&self) -> Result<bool> {
        let property = async |path: &OwnedObjectPath, interface, name| {
            let interface = format!("org.freedesktop.Secret.{interface}");
            bus::property(&self.bus, SERVICE, path, &interface, name).await
        };
        let root = OwnedObjectPath::try_from(ROOT)?;
        let all = property(&root, "Service", "Collections").await?;
        for collection in Vec::<OwnedObjectPath>::try_from(all)? {
            if *property(&collection, "Collection", "Locked").await? == Variant::from(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn search(
        &self,
        attributes: &Attributes<'_>,
        limit: Duration,
    ) -> Result<Vec<OwnedObjectPath>> {
        let (mut unlocked, locked) = self.search_both(attributes, limit).await?;
        unlocked.extend(locked);
        Ok(unlocked)
    }

    /// The items that are unlocked, and those that are not.
    async fn search_both(
        &self,
        attributes: &Attributes<'_>,
        limit: Duration,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        let interface = "org.freedesktop.Secret.Service";
        let service = Proxy::new(&self.bus, SERVICE, ROOT, interface).await?;
        let reply = timeout(limit, service.call_method("SearchItems", &(attributes,))).await;
        let reply = reply.context("the keyring took too long to search")?;
        Ok(reply.context("the keyring")?.body().deserialize()?)
    }

    /// What normal pinentry saved for this key, or for all. Only if that is unlocked, because
    /// nobody expects a question about it.
    async fn search_old(&self, id: Option<&KeyIdentifier>) -> Result<Vec<OwnedObjectPath>> {
        if !self.is_open().await? {
            return Ok(Vec::new());
        }
        let mut attributes = HashMap::from([("xdg:schema", OLD_SCHEMA)]);
        attributes.extend(id.map(|id| ("keygrip", id.as_str())));
        Ok(self.search_both(&attributes, CALL_LIMIT).await?.0)
    }

    pub async fn count_old(&self, id: Option<&KeyIdentifier>) -> Result<usize> {
        Ok(self.search_old(id).await?.len())
    }

    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        let Some(item) = self.search_old(Some(id)).await?.into_iter().next() else {
            return Ok(None);
        };
        let value = Zeroizing::new(self.secret(&item).await?);
        Ok(is_storable(&value).then(|| Secret::new(&value)))
    }

    /// The keyring may ask the person first.
    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        for item in self.search_old(Some(id)).await? {
            self.prompt(&self.delete_item(&item).await?).await?;
        }
        Ok(())
    }

    async fn secret(&self, item: &OwnedObjectPath) -> Result<Vec<u8>> {
        let ((_, _, value, _),): (Item,) =
            call(&self.bus, item, "Item", "GetSecret", &(&self.session,)).await?;
        Ok(value)
    }

    /// Where new passphrases go. `None` if nobody has used this keyring yet.
    async fn default_collection(&self) -> Result<Option<OwnedObjectPath>> {
        let (path,): (OwnedObjectPath,) =
            call(&self.bus, ROOT, "Service", "ReadAlias", &("default",)).await?;
        Ok((path.as_str() != "/").then_some(path))
    }

    /// Lets the keyring ask the person to set it up, as other programs do that save in it.
    async fn set_up(&self) -> Result<OwnedObjectPath> {
        let label = Variant::from("Default keyring");
        let properties = HashMap::from([("org.freedesktop.Secret.Collection.Label", label)]);
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = call(
            &self.bus,
            ROOT,
            "Service",
            "CreateCollection",
            &(properties, "default"),
        )
        .await?;
        self.prompt(&prompt).await?;
        self.default_collection().await?.context(NO_PLACE)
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
    Ok(if let Some(keyring) = Keyring::connect(true).await? {
        if keyring.default_collection().await?.is_some() {
            "New passphrases are saved in your desktop keyring"
        } else {
            "New passphrases are saved in your desktop keyring, which will ask you to set it up \
             first. In KeePassXC, open a database and share a group instead."
        }
    } else {
        "New passphrases are saved in a folder only pinentry-bio can open. Encrypt your disk, or a \
         thief could read them."
    })
}

fn attributes(items: Items<'_>) -> Attributes<'_> {
    let mut attributes = HashMap::from([("xdg:schema", SCHEMA)]);
    match items {
        Items::All => {}
        Items::Entry(entry) => attributes.extend([("entry", entry)]),
        Items::Version(entry, version) => {
            attributes.extend([("entry", entry), ("version", version)]);
        }
    }
    attributes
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
