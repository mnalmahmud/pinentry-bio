//! Whether the screen is locked. Somebody who comes back and touches the fingerprint reader
//! wants to unlock it, and must not approve a request that nobody can see. This prevents
//! accidents: malware can fake the answers.
use crate::bus;
use anyhow::{Context as _, Result};
use nix::unistd::getuid;
use std::time::Duration;
use zbus::{Connection, OwnedObjectPath, Proxy, Variant};

const LOGIN: &str = "org.freedesktop.login1";
const SAVER: &str = "org.freedesktop.ScreenSaver";
/// shortcut: a lock is noticed up to this late. Listen for signals if that is ever too long.
const PAUSE: Duration = Duration::from_millis(500);

/// Those who may know. Without any, the screen counts as unlocked.
pub struct Screen {
    session: Option<(Connection, OwnedObjectPath)>,
    saver: Option<Proxy<'static>>,
}

impl Screen {
    pub async fn find() -> Self {
        let (session, saver) = tokio::join!(session(), saver());
        for error in session
            .as_ref()
            .err()
            .into_iter()
            .chain(saver.as_ref().err())
        {
            crate::log!(Debug, "cannot ask whether the screen is locked: {error:#}");
        }
        Self {
            session: session.ok(),
            saver: saver.ok(),
        }
    }

    pub async fn is_locked(&self) -> bool {
        if let Some((bus, path)) = &self.session
            && let Ok(locked) =
                bus::property(bus, LOGIN, path, &format!("{LOGIN}.Session"), "LockedHint").await
            && *locked == Variant::from(true)
        {
            return true;
        }
        if let Some(saver) = &self.saver
            && let Ok(reply) = bus::call(saver, "GetActive", &()).await
        {
            return reply.body().deserialize().unwrap_or(false);
        }
        false
    }

    /// Waits until it is locked.
    pub async fn locked(&self) {
        while !self.is_locked().await {
            tokio::time::sleep(PAUSE).await;
        }
    }
}

/// The user's session on a screen, from systemd or elogind. Not our own: `gpg-agent` can belong
/// to another or to none.
async fn session() -> Result<(Connection, OwnedObjectPath)> {
    let bus = bus::system().await?;
    let manager = format!("{LOGIN}.Manager");
    let manager = Proxy::new(&bus, LOGIN, "/org/freedesktop/login1", manager).await?;
    let user = bus::call(&manager, "GetUser", &(getuid().as_raw(),)).await?;
    let user: OwnedObjectPath = user.body().deserialize()?;
    let display = bus::property(&bus, LOGIN, &user, &format!("{LOGIN}.User"), "Display").await?;
    let (_, session): (String, OwnedObjectPath) = display.try_into()?;
    anyhow::ensure!(session.as_str() != "/", "no session on a screen");
    Ok((bus, session))
}

/// The desktop's lock screen, for the BSDs.
async fn saver() -> Result<Proxy<'static>> {
    let bus = bus::session().await?.context("no session bus")?;
    anyhow::ensure!(bus::is_running(&bus, SAVER).await?, "no screen saver");
    Ok(Proxy::new(&bus, SAVER, "/org/freedesktop/ScreenSaver", SAVER).await?)
}
