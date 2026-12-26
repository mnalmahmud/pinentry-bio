//! Asking the fingerprint reader directly, for desktops without a Polkit dialog
//! program. It can only be used from this user's active session: fprintd checks that.
use crate::{
    bus::{self, call},
    commands::counted,
};
use anyhow::{Context as _, Result, bail, ensure};
use futures_util::StreamExt as _;
use std::{collections::HashMap, time::Duration};
use zbus::{Connection, OwnedObjectPath, Proxy, Variant, proxy::SignalStream};

const SERVICE: &str = "net.reactivated.Fprint";
const TRIES: u8 = 3;
/// fprintd names the caller's own user this way.
const ME: &str = "";

/// `Ok(false)` means that no try matched. Dropping this future closes our connection,
/// and fprintd then frees the reader.
pub async fn verify(request: &str, limit: Duration) -> Result<bool> {
    let bus = bus::system().await?;
    let (reader, _) = find(&bus).await?;
    call(&reader, "Claim", &(ME,)).await?;
    let result = scan(&reader, request, limit).await;
    let _ = call(&reader, "Release", &()).await;
    result
}

async fn scan(reader: &Proxy<'_>, request: &str, limit: Duration) -> Result<bool> {
    // The proxy only accepts signals sent by fprintd itself. Listening starts after the
    // claim, so none can be about somebody else's finger.
    let mut results = reader.receive_signal("VerifyStatus").await?;
    let mut notice = Notice::show(request, limit).await?;
    for _ in 0..TRIES {
        call(reader, "VerifyStart", &("any",)).await?;
        let matched = wait(&mut results, &mut notice).await;
        let _ = call(reader, "VerifyStop", &()).await; // fprintd expects it after errors too
        if matched? {
            return Ok(true);
        }
        notice.update(AGAIN).await?;
    }
    Ok(false)
}

/// Whether this try matched.
async fn wait(results: &mut SignalStream<'_>, notice: &mut Notice<'_>) -> Result<bool> {
    loop {
        let signal = results.next().await.context("fprintd disconnected")?;
        let body = signal.body();
        let (result, done): (&str, bool) = body.deserialize()?;
        match result {
            "verify-match" => return Ok(true),
            "verify-no-match" => return Ok(false),
            // Too fast, not centered and so on: the reader keeps waiting.
            _ if !done => notice.update(AGAIN).await?,
            _ => bail!("the reader reported {result}"),
        }
    }
}

/// The reader, and how many of this user's fingers it knows.
async fn find(bus: &Connection) -> Result<(Proxy<'static>, usize)> {
    let manager = Proxy::new(
        bus,
        SERVICE,
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
    )
    .await?;
    let device = call(&manager, "GetDefaultDevice", &()).await?;
    let path: OwnedObjectPath = device.body().deserialize()?;
    let reader = Proxy::new(bus, SERVICE, path, "net.reactivated.Fprint.Device").await?;
    let enrolled = call(&reader, "ListEnrolledFingers", &(ME,)).await?;
    let fingers: Vec<String> = enrolled.body().deserialize()?;
    ensure!(!fingers.is_empty(), "no finger is enrolled");
    Ok((reader, fingers.len()))
}

/// For `--check`.
pub async fn describe() -> Result<String> {
    let (_, count) = find(&bus::system().await?).await?;
    let fingers = counted(count, "finger");
    Ok(format!("Fingerprint reader found, with {fingers} enrolled"))
}

const TOUCH: &str = "Touch the fingerprint reader";
const AGAIN: &str = "Not recognized. Try again.";

/// Tells the person what their finger is for. Closed on drop, also when cancelled.
struct Notice<'a> {
    request: &'a str,
    desktop: Proxy<'static>,
    id: u32,
    limit: Duration,
}

impl<'a> Notice<'a> {
    async fn show(request: &'a str, limit: Duration) -> Result<Self> {
        let bus = bus::session().await?.context("no session bus")?;
        let name = "org.freedesktop.Notifications";
        let path = "/org/freedesktop/Notifications";
        let desktop = Proxy::new(&bus, name, path, name).await?;
        let mut notice = Self {
            request,
            desktop,
            id: 0,
            limit,
        };
        let shown = notice.update(TOUCH).await;
        shown.context("cannot show a notification, and an unexplained scan would be unsafe")?;
        Ok(notice)
    }

    async fn update(&mut self, title: &str) -> Result<()> {
        let hints = HashMap::from([
            ("urgency", Variant::from(2_u8)), // shown even in "do not disturb"
            ("transient", Variant::from(true)),
        ]);
        let expires = i32::try_from(self.limit.as_millis())?;
        let actions: [&str; 0] = [];
        let body = (
            "pinentry-bio",
            self.id,
            "fingerprint",
            title,
            self.request,
            &actions[..],
            hints,
            expires,
        );
        let reply = call(&self.desktop, "Notify", &body).await?;
        self.id = reply.body().deserialize()?;
        Ok(())
    }
}

impl Drop for Notice<'_> {
    fn drop(&mut self) {
        let (desktop, id) = (self.desktop.clone(), self.id);
        if id != 0 {
            tokio::spawn(async move { call(&desktop, "CloseNotification", &(id,)).await });
        }
    }
}
