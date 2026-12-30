//! Asking the fingerprint reader directly, for desktops without a Polkit dialog
//! program. It can only be used from this user's active session: fprintd checks that.
use crate::bus::{self, call};
use anyhow::{Context as _, Error, Result, anyhow, bail, ensure};
use futures_util::StreamExt as _;
use std::{collections::HashMap, time::Duration};
use zbus::{Connection, OwnedObjectPath, Proxy, Variant, names::MemberName, proxy::SignalStream};

const SERVICE: &str = "net.reactivated.Fprint";
const DEVICE: &str = "net.reactivated.Fprint.Device";
const TRIES: u8 = 3;
/// fprintd names the caller's own user this way.
const ME: &str = "";

/// `Ok(false)` means that no try matched. Dropping this future closes our connection,
/// and fprintd then frees the reader.
pub async fn verify(request: &str, limit: Duration) -> Result<bool> {
    let bus = bus::system().await?;
    let (reader, fingers) = find(&bus).await?;
    ensure!(fingers > 0, "no finger is enrolled");
    let title = if swipes(&bus, &reader.path().to_owned().into()).await {
        "Swipe your finger over the fingerprint reader"
    } else {
        "Touch the fingerprint reader"
    };
    call(&reader, "Claim", &(ME,)).await?;
    let result = scan(&reader, title, request, limit).await;
    let _ = call(&reader, "Release", &()).await;
    result
}

async fn scan(
    reader: &Proxy<'_>,
    title: &'static str,
    request: &str,
    limit: Duration,
) -> Result<bool> {
    // The proxy only accepts signals sent by fprintd itself. Listening starts after the
    // claim, so none can be about somebody else's finger.
    let mut results = reader.receive_all_signals().await?;
    let mut notice = Notice::show(title, request, limit).await?;
    let result = async {
        for attempt in 0..TRIES {
            call(reader, "VerifyStart", &("any",)).await?;
            let matched = wait(&mut results, &mut notice).await;
            let _ = call(reader, "VerifyStop", &()).await; // fprintd expects it after errors too
            if matched? {
                return Ok(true);
            }
            if attempt + 1 < TRIES {
                notice.update("Not recognized. Try again.").await?;
            }
        }
        Ok(false)
    }
    .await;
    notice.close().await;
    result
}

/// Whether this try matched.
async fn wait(results: &mut SignalStream<'_>, notice: &mut Notice<'_>) -> Result<bool> {
    loop {
        let signal = tokio::select! {
            signal = results.next() => signal.context("fprintd disconnected")?,
            () = notice.dismissed() => bail!("the notification was closed"),
        };
        let (header, body) = (signal.header(), signal.body());
        match header.member().map(MemberName::as_str) {
            Some("VerifyStatus") => {}
            // Some readers can only check one finger at a time.
            Some("VerifyFingerSelected") => {
                notice.ask_for(body.deserialize()?).await?;
                continue;
            }
            _ => continue,
        }
        let (result, done): (&str, bool) = body.deserialize()?;
        match result {
            "verify-match" => return Ok(true),
            "verify-no-match" => return Ok(false),
            _ if !done => notice.update(why_again(result)).await?, // the reader keeps waiting
            _ => bail!("the reader reported {result}"),
        }
    }
}

fn why_again(result: &str) -> &'static str {
    match result {
        "verify-too-fast" => "Too fast. Try again.",
        "verify-swipe-too-short" => "Too short. Try again.",
        "verify-finger-not-centered" => "Not centered. Try again.",
        "verify-remove-and-retry" => "Lift your finger, then try again.",
        _ => "That didn't work. Try again.",
    }
}

/// The reader that knows the most of this user's fingers, and how many.
async fn find(bus: &Connection) -> Result<(Proxy<'static>, usize)> {
    let manager = Proxy::new(
        bus,
        SERVICE,
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
    )
    .await?;
    let devices = call(&manager, "GetDevices", &()).await?;
    let paths: Vec<OwnedObjectPath> = devices.body().deserialize()?;
    let mut best = Err(anyhow!("there is none"));
    for path in paths {
        let reader = Proxy::new(bus, SERVICE, path, DEVICE).await?;
        let most = best.as_ref().ok().map(|(_, count)| *count);
        match count_fingers(&reader).await {
            Ok(count) if most.is_none_or(|most| count > most) => best = Ok((reader, count)),
            Err(error) if most.is_none() => best = Err(error),
            _ => {}
        }
    }
    best
}

/// Whether a finger must move over the reader. It only changes our words, so errors mean no.
async fn swipes(bus: &Connection, reader: &OwnedObjectPath) -> bool {
    let kind = bus::property(bus, SERVICE, reader, DEVICE, "scan-type").await;
    kind.is_ok_and(|kind| *kind == Variant::from("swipe"))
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
    Ok(find(&bus::system().await?).await?.1)
}

/// Whether `verify` can work, without asking anybody.
pub async fn can_ask() -> Result<&'static str> {
    let fingers = check().await;
    let fingers = fingers.inspect_err(|error| crate::log!(Debug, "fingerprint reader: {error:#}"));
    ensure!(fingers.is_ok(), "there is no fingerprint reader");
    ensure!(fingers? > 0, "you haven't added a finger yet");
    let shown = async { call(&desktop().await?, "GetServerInformation", &()).await }.await;
    shown.context("no program here shows notifications")?;
    Ok("Only your fingerprint can approve")
}

/// The name of our button.
const TYPE: &str = "type";
/// Why a notification closed: the person did it.
const DISMISSED: u32 = 2;

async fn desktop() -> Result<Proxy<'static>> {
    let bus = bus::session().await?.context("no session bus")?;
    let name = "org.freedesktop.Notifications";
    Ok(Proxy::new(&bus, name, "/org/freedesktop/Notifications", name).await?)
}

/// Tells the person what their finger is for. Closed on drop, also when cancelled.
struct Notice<'a> {
    title: &'static str,
    request: &'a str,
    /// Such as "right-thumb", if only that one can approve.
    finger: String,
    desktop: Proxy<'static>,
    signals: SignalStream<'static>,
    id: u32,
    limit: Duration,
}

impl<'a> Notice<'a> {
    async fn show(title: &'static str, request: &'a str, limit: Duration) -> Result<Self> {
        let desktop = desktop().await?;
        let mut notice = Self {
            title,
            request,
            finger: String::new(),
            signals: desktop.receive_all_signals().await?,
            desktop,
            id: 0,
            limit,
        };
        let shown = notice.update(title).await;
        shown.context("cannot show a notification, and an unexplained scan would be unsafe")?;
        Ok(notice)
    }

    async fn ask_for(&mut self, finger: &str) -> Result<()> {
        if finger == "any" || finger == self.finger {
            return Ok(());
        }
        self.finger = finger.into();
        self.update(self.title).await
    }

    async fn update(&mut self, title: &'static str) -> Result<()> {
        self.title = title;
        let hints = HashMap::from([
            ("urgency", Variant::from(2_u8)), // shown even in "do not disturb"
            ("transient", Variant::from(true)),
            // The one of KDE's Polkit window. Themes without it play `dialog-warning`.
            ("sound-name", Variant::from("dialog-warning-auth")),
        ]);
        let expires = i32::try_from(self.limit.as_millis())?;
        let actions = [TYPE, "Type passphrase"];
        let finger = match &*self.finger {
            "" => String::new(),
            finger => format!("\nUse your {}.", finger.replace('-', " ")),
        };
        // Not every desktop shows the button.
        let text = format!(
            "{}{finger}\n\nTo type the passphrase instead, close this.",
            self.request
        );
        let body = (
            "pinentry-bio",
            self.id,
            "fingerprint",
            title,
            text,
            &actions[..],
            hints,
            expires,
        );
        let reply = call(&self.desktop, "Notify", &body).await?;
        self.id = reply.body().deserialize()?;
        Ok(())
    }

    /// Waits until the person closes it or presses the button.
    async fn dismissed(&mut self) {
        while let Some(signal) = self.signals.next().await {
            let body = signal.body();
            let closed: zbus::Result<(u32, u32)> = body.deserialize();
            let pressed: zbus::Result<(u32, &str)> = body.deserialize();
            if closed.is_ok_and(|closed| closed == (self.id, DISMISSED))
                || pressed.is_ok_and(|pressed| pressed == (self.id, TYPE))
            {
                return;
            }
        }
        std::future::pending::<()>().await;
    }

    async fn close(&mut self) {
        let id = std::mem::take(&mut self.id);
        if id != 0 {
            let _ = call(&self.desktop, "CloseNotification", &(id,)).await;
        }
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
