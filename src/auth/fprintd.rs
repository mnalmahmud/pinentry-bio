//! Asking the fingerprint reader directly, for desktops without a Polkit dialog
//! program. It can only be used from this user's active session: fprintd checks that.
use crate::bus::{self, call};
use anyhow::{Context as _, Error, Result, bail, ensure};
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
    let reader = find(&bus).await?;
    ensure!(count_fingers(&reader).await? > 0, "no finger is enrolled");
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

async fn find(bus: &Connection) -> Result<Proxy<'static>> {
    let manager = Proxy::new(
        bus,
        SERVICE,
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
    )
    .await?;
    let device = call(&manager, "GetDefaultDevice", &()).await?;
    let path: OwnedObjectPath = device.body().deserialize()?;
    Ok(Proxy::new(bus, SERVICE, path, "net.reactivated.Fprint.Device").await?)
}

/// How many of this user's fingers the reader knows.
async fn count_fingers(reader: &Proxy<'_>) -> Result<usize> {
    let enrolled = match call(reader, "ListEnrolledFingers", &(ME,)).await {
        Err(error) if is_none_enrolled(&error) => return Ok(0),
        enrolled => enrolled?,
    };
    let fingers: Vec<String> = enrolled.body().deserialize()?;
    Ok(fingers.len())
}

/// fprintd reports this as an error, not as an empty list.
fn is_none_enrolled(error: &Error) -> bool {
    matches!(error.downcast_ref(), Some(zbus::Error::MethodError(name, ..))
        if name.as_str() == "net.reactivated.Fprint.Error.NoEnrolledPrints")
}

/// For `--check`: how many fingers it knows, or an error if there is no reader.
pub async fn check() -> Result<usize> {
    count_fingers(&find(&bus::system().await?).await?).await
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
