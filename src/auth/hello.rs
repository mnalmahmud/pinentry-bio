//! Windows Hello: a fingerprint, a face or a PIN. It does more than say yes. After approval,
//! and only then, it gives a key made from a random `salt`, always the same one. Whatever is
//! encrypted with that key stays closed without approval.
use super::{NotApproved, Outcome, Rule};
use crate::{
    report::Report,
    secret::{Secret, fill_with_random},
    windows::wide,
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use std::{ptr, slice, sync::mpsc, thread, time::Duration};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_CANCELLED, ERROR_TIMEOUT, HWND, NTE_NO_KEY, NTE_NOT_FOUND, NTE_USER_CANCELLED,
            RECT,
        },
        Graphics::Gdi::{
            CreateFontW, DT_CALCRECT, DT_NOPREFIX, DT_WORDBREAK, DrawTextW, GetDC, ReleaseDC,
            SelectObject,
        },
        Networking::WindowsWebServices::{
            WEBAUTHN_ASSERTION, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
            WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, WEBAUTHN_CLIENT_DATA,
            WEBAUTHN_COSE_CREDENTIAL_PARAMETER, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
            WEBAUTHN_CRED_PROTECT_EXTENSION_IN, WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIALS,
            WEBAUTHN_EXTENSION, WEBAUTHN_EXTENSIONS, WEBAUTHN_GET_CREDENTIALS_OPTIONS,
            WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES,
            WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION,
            WebAuthNAuthenticatorGetAssertion, WebAuthNAuthenticatorMakeCredential,
            WebAuthNDeletePlatformCredential, WebAuthNFreeAssertion,
            WebAuthNFreeCredentialAttestation, WebAuthNFreePlatformCredentialList,
            WebAuthNGetApiVersionNumber, WebAuthNGetPlatformCredentialList,
            WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
        },
        System::Threading::GetCurrentThreadId,
        UI::HiDpi::{
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
            SetThreadDpiAwarenessContext,
        },
        UI::Input::KeyboardAndMouse::{INPUT, INPUT_MOUSE, SendInput},
        UI::WindowsAndMessaging::{
            ASFW_ANY, AllowSetForegroundWindow, CreateWindowExW, DestroyWindow, DispatchMessageW,
            GetMessageW, GetSystemMetrics, HWND_TOPMOST, MSG, PostThreadMessageW, SM_CXSCREEN,
            SM_CYSCREEN, SWP_SHOWWINDOW, SendMessageW, SetForegroundWindow, SetWindowPos, WM_QUIT,
            WM_SETFONT, WS_BORDER, WS_EX_TOPMOST, WS_POPUP,
        },
    },
    core::HRESULT,
};
use zeroize::Zeroize as _;

/// Of a key, and of the `salt` it is made from.
const KEY_SIZE: usize = 32;
/// Of what we pass to Windows.
const VERSION: u32 = 6;
/// Of Windows' side. Hello gives keys since the update of February 2026.
const GIVES_KEYS: u32 = 8;
/// Hello keeps its keys apart by the website they are for. This one is only a name.
const SITE: &str = "pinentry-bio.mnalmahmud.github.io";
/// The bit that says that the person was really asked.
const VERIFIED: u8 = 4;

/// For `--check`. Asks nobody.
#[allow(clippy::unused_async, reason = "as on other systems")]
pub async fn check(report: &mut Report, fingerprint_only: bool) {
    let works = "Windows Hello can ask for your fingerprint, face or PIN";
    report.add("Windows Hello can't ask you", available().map(|()| works));
    if fingerprint_only {
        let kept = can_keep_to(Rule::Finger).map(|()| "Only your fingerprint can approve");
        report.add("`fingerprint_only` can't work", kept);
    }
}

/// An error if the rule is stricter than Hello.
pub fn can_keep_to(rule: Rule) -> Result<()> {
    ensure!(
        rule != Rule::Finger,
        "Windows Hello always accepts its PIN too. Remove it from your settings, and use --forget \
         for what you saved with it."
    );
    Ok(())
}

pub fn available() -> Result<()> {
    let mut ready = 0_i32;
    // SAFETY: the calls only write to `ready`.
    let (version, result) = unsafe {
        let result = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&raw mut ready);
        (WebAuthNGetApiVersionNumber(), result)
    };
    ensure!(
        version >= GIVES_KEYS,
        "this Windows is too old. It needs Windows 11 24H2 with the update of February 2026."
    );
    ensure!(
        !result.is_negative() && ready != 0_i32,
        "it isn't set up. Add a PIN in Settings > Accounts > Sign-in options."
    );
    Ok(())
}

/// Makes a new key in Hello, and returns its number.
pub fn ask_to_create(limit: Duration) -> Result<Vec<u8>> {
    let text = "Setting up pinentry-bio, step 1 of 3";
    in_window(text, move |window| create_in(window, limit))?
}

fn create_in(window: HWND, limit: Duration) -> Result<Vec<u8>> {
    let (site, name, kind) = (wide(SITE), wide("pinentry-bio"), wide("public-key"));
    let (hash, secret, protect) = (wide("SHA-256"), wide("hmac-secret"), wide("credProtect"));
    // A new one each time: for a user that it knows, Hello replaces the old key, and with it goes
    // whatever was saved.
    let mut user = [0; 32];
    fill_with_random(&mut user)?;
    let mut client = client_data("webauthn.create")?;
    let mut enabled = 1_i32;
    // Never without asking the person.
    let mut always = WEBAUTHN_CRED_PROTECT_EXTENSION_IN {
        dwCredProtect: 3,
        bRequireCredProtect: 1,
    };
    let mut extensions = [
        WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: secret.as_ptr(),
            cbExtension: size(&enabled),
            pvExtension: (&raw mut enabled).cast(),
        },
        WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: protect.as_ptr(),
            cbExtension: size(&always),
            pvExtension: (&raw mut always).cast(),
        },
    ];
    let mut algorithm = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: 1,
        pwszCredentialType: kind.as_ptr(),
        lAlg: -7,
    };
    let mut made = ptr::null_mut();
    // SAFETY: all of this lives until the call returns. The rest is zero, which means unset.
    // What we get is ours until we free it once.
    unsafe {
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: VERSION,
            dwTimeoutMilliseconds: milliseconds(limit),
            Extensions: WEBAUTHN_EXTENSIONS {
                cExtensions: 2,
                pExtensions: extensions.as_mut_ptr(),
            },
            dwAuthenticatorAttachment: 1, // this computer's, not a security key
            bRequireResidentKey: 1,
            dwUserVerificationRequirement: 1,
            bEnablePrf: 1, // the same as the first extension, but Chromium sets both
            ..std::mem::zeroed()
        };
        let result = WebAuthNAuthenticatorMakeCredential(
            window,
            &WEBAUTHN_RP_ENTITY_INFORMATION {
                dwVersion: 1,
                pwszId: site.as_ptr(),
                pwszName: name.as_ptr(),
                pwszIcon: ptr::null(),
            },
            &WEBAUTHN_USER_ENTITY_INFORMATION {
                dwVersion: 1,
                cbId: size(&user),
                pbId: user.as_mut_ptr(),
                pwszName: name.as_ptr(),
                pwszIcon: ptr::null(),
                pwszDisplayName: name.as_ptr(),
            },
            &WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
                cCredentialParameters: 1,
                pCredentialParameters: &raw mut algorithm,
            },
            &client_struct(&mut client, &hash)?,
            &raw const options,
            &raw mut made,
        );
        check_approved(result)?;
        let made_ref = made.as_ref().context("Windows Hello gave nothing")?;
        let id = bytes(made_ref.pbCredentialId, made_ref.cbCredentialId).map(<[u8]>::to_vec);
        WebAuthNFreeCredentialAttestation(made);
        id.context("Windows Hello gave nothing")
    }
}

/// Asks the person, and then returns the key that belongs to `salt`. Unreadable if Hello no
/// longer has our key, for example because the person deleted it.
pub fn ask_for_key(
    id: &[u8],
    salt: [u8; KEY_SIZE],
    text: &str,
    limit: Duration,
) -> Result<Outcome> {
    let id = id.to_vec();
    in_window(text, move |window| ask_in(window, id, salt, limit))?
}

fn ask_in(
    window: HWND,
    mut id: Vec<u8>,
    mut salt: [u8; KEY_SIZE],
    limit: Duration,
) -> Result<Outcome> {
    let (site, kind, hash) = (wide(SITE), wide("public-key"), wide("SHA-256"));
    let mut client = client_data("webauthn.get")?;
    let mut credential = WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: u32::try_from(id.len())?,
        pbId: id.as_mut_ptr(),
        pwszCredentialType: kind.as_ptr(),
    };
    let mut first = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: size(&salt),
        pbFirst: salt.as_mut_ptr(),
        cbSecond: 0,
        pbSecond: ptr::null_mut(),
    };
    let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &raw mut first,
        cCredWithHmacSecretSaltList: 0,
        pCredWithHmacSecretSaltList: ptr::null_mut(),
    };
    let mut answer = ptr::null_mut();
    // SAFETY: as in `create_in`.
    unsafe {
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: VERSION,
            dwTimeoutMilliseconds: milliseconds(limit),
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: 1,
                pCredentials: &raw mut credential,
            },
            dwAuthenticatorAttachment: 1,
            dwUserVerificationRequirement: 1,
            pHmacSecretSaltValues: &raw mut salts,
            ..std::mem::zeroed()
        };
        let result = WebAuthNAuthenticatorGetAssertion(
            window,
            site.as_ptr(),
            &client_struct(&mut client, &hash)?,
            &raw const options,
            &raw mut answer,
        );
        if [NTE_NOT_FOUND, NTE_NO_KEY].contains(&result) {
            return Ok(gone());
        }
        if let Err(error) = check_approved(result) {
            // Without our key, Windows may ask for another device, and people close that.
            ensure!(error.is::<NotApproved>() && is_gone(&id), error);
            return Ok(gone());
        }
        let given = answer.as_ref().context("Windows Hello gave nothing")?;
        let key = read_key(given);
        WebAuthNFreeAssertion(answer);
        key.map(Outcome::Secret)
    }
}

fn gone() -> Outcome {
    Outcome::Unreadable(anyhow!("its key was deleted from Windows Hello"))
}

/// Whether Hello says that it does not have our key. Asks nobody.
fn is_gone(id: &[u8]) -> bool {
    keys().is_some_and(|keys| !keys.iter().any(|key| key == id))
}

/// The numbers of all our keys, or nothing if Hello does not say. Asks nobody.
fn keys() -> Option<Vec<Vec<u8>>> {
    let site = wide(SITE);
    let options = WEBAUTHN_GET_CREDENTIALS_OPTIONS {
        dwVersion: 1,
        pwszRpId: site.as_ptr(),
        bBrowserInPrivateMode: 0,
    };
    let mut list = ptr::null_mut();
    // SAFETY: Windows fills in the list with its length, and we free it once.
    unsafe {
        let result = WebAuthNGetPlatformCredentialList(&raw const options, &raw mut list);
        let Some(found) = list.as_ref().filter(|_| !result.is_negative()) else {
            return (result == NTE_NOT_FOUND).then(Vec::new);
        };
        let keys = (0..found.cCredentialDetails as usize).filter_map(|at| {
            let known = &**found.ppCredentialDetails.add(at);
            bytes(known.pbCredentialID, known.cbCredentialID).map(<[u8]>::to_vec)
        });
        let keys = keys.collect();
        WebAuthNFreePlatformCredentialList(list);
        Some(keys)
    }
}

/// Only a key that the person approved. Wipes Windows' own copy.
///
/// # Safety
/// `given` is an answer from Windows that is not freed yet.
unsafe fn read_key(given: &WEBAUTHN_ASSERTION) -> Result<Secret> {
    // SAFETY: Windows filled in the pointers and their lengths. Its copy is ours to change.
    unsafe {
        let data = bytes(given.pbAuthenticatorData, given.cbAuthenticatorData);
        let flags = data.and_then(|data| data.get(32));
        ensure!(given.dwVersion >= 3, "this Windows cannot give keys");
        let secret = given.pHmacSecret.as_ref().context("Hello gave no key")?;
        let key = bytes(secret.pbFirst, secret.cbFirst).context("Hello gave no key")?;
        let copy = Secret::new(key);
        slice::from_raw_parts_mut(secret.pbFirst, key.len()).zeroize();
        ensure!(copy.len() == KEY_SIZE, "Hello gave a key of the wrong size");
        ensure!(
            flags.is_some_and(|flags| flags & VERIFIED != 0),
            "Hello did not ask you"
        );
        Ok(copy)
    }
}

/// Also those that a lost `hello.key` left behind.
pub fn delete_all() {
    for key in keys().unwrap_or_default() {
        let _ = delete(&key);
    }
}

pub fn delete(id: &[u8]) -> Result<()> {
    // SAFETY: the pointer and length belong together.
    let result = unsafe { WebAuthNDeletePlatformCredential(u32::try_from(id.len())?, id.as_ptr()) };
    ensure!(
        !result.is_negative(),
        "Windows Hello kept its key ({result:#x})"
    );
    Ok(())
}

fn check_approved(result: HRESULT) -> Result<()> {
    let from_win32 = |code: u32| (code | 0x8007_0000).cast_signed();
    if !result.is_negative() {
        return Ok(());
    }
    let refusals = [
        NTE_USER_CANCELLED,
        from_win32(ERROR_CANCELLED),
        from_win32(ERROR_TIMEOUT),
    ];
    ensure!(!refusals.contains(&result), NotApproved);
    bail!("Windows Hello failed ({result:#x})")
}

/// What a website would send. Nobody checks it here, but Hello wants it.
fn client_data(kind: &str) -> Result<Vec<u8>> {
    let mut random = [0; 8];
    fill_with_random(&mut random)?;
    // Letters and digits are valid here as they are.
    let challenge = format!("{:032x}", u64::from_ne_bytes(random));
    Ok(format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{SITE}","crossOrigin":false}}"#
    )
    .into())
}

fn client_struct(data: &mut [u8], hash: &[u16]) -> Result<WEBAUTHN_CLIENT_DATA> {
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: u32::try_from(data.len())?,
        pbClientDataJSON: data.as_mut_ptr(),
        pwszHashAlgId: hash.as_ptr(),
    })
}

/// # Safety
/// `start` is null, or has `count` readable bytes for as long as the result is used.
unsafe fn bytes<'a>(start: *const u8, count: u32) -> Option<&'a [u8]> {
    // SAFETY: the caller promises it.
    (!start.is_null()).then(|| unsafe { slice::from_raw_parts(start, count as usize) })
}

#[expect(clippy::cast_possible_truncation, reason = "a few bytes")]
const fn size<T>(value: &T) -> u32 {
    size_of_val(value) as u32
}

fn milliseconds(limit: Duration) -> u32 {
    u32::try_from(limit.as_millis()).unwrap_or(u32::MAX)
}

/// Hello's own window cannot say who asks, so ours above it does. It also brings Hello to the
/// front, because Hello belongs to it. Windows keep working only while their thread listens,
/// so `action` runs in another one.
fn in_window<T: Send + 'static>(
    text: &str,
    action: impl FnOnce(HWND) -> T + Send + 'static,
) -> Result<T> {
    /// The most, and the space around the text, both together. For a screen without scaling.
    const WIDTH: i32 = 900;
    const SPACE: i32 = 32;
    /// Below more than one line, as much as the empty one above them.
    const BELOW: i32 = 26;
    /// `SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS`
    const ONE_LINE: u32 = 0x1 | 0x200 | 0x80 | 0x4000;
    /// `SS_CENTER | SS_NOPREFIX`
    const MORE_LINES: u32 = 0x1 | 0x80;
    // What git is about to sign comes on a line of its own.
    let mut text = text.replace("\n\n", "\r\n");
    let (style, format, below) = if text.contains('\n') {
        // Windows only centers one line vertically. So above more, an empty one is the space.
        text.insert_str(0, "\r\n");
        (MORE_LINES, DT_CALCRECT | DT_NOPREFIX | DT_WORDBREAK, BELOW)
    } else {
        (ONE_LINE, DT_CALCRECT | DT_NOPREFIX, SPACE)
    };
    let (class, text, font) = (wide("STATIC"), wide(&text), wide("Segoe UI"));
    // SAFETY: the texts live until the window is gone. This thread makes, serves and destroys
    // it. `action` only names it.
    unsafe {
        // Otherwise Windows enlarges a picture of the window, which is blurry.
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let window = CreateWindowExW(
            WS_EX_TOPMOST,
            class.as_ptr(),
            text.as_ptr(),
            WS_POPUP | WS_BORDER | style,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        ensure!(!window.is_null(), "no window can be shown here");
        let dpi = GetDpiForWindow(window).cast_signed();
        let scaled = |size: i32| size * dpi / 96_i32;
        // The old font of Windows 3 is still the default. Ending the program frees this one.
        let font = font.as_ptr();
        let font = CreateFontW(scaled(22), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, font);
        SendMessageW(window, WM_SETFONT, font as usize, 0);
        let (screen, space) = (GetSystemMetrics(SM_CXSCREEN), scaled(SPACE));
        let most = scaled(WIDTH).min(screen);
        let mut needed = RECT {
            right: most - space,
            ..std::mem::zeroed()
        };
        let canvas = GetDC(window);
        SelectObject(canvas, font);
        DrawTextW(canvas, text.as_ptr(), -1, &raw mut needed, format);
        ReleaseDC(window, canvas);
        let width = (needed.right + space).min(most);
        let (left, top) = ((screen - width) / 2, GetSystemMetrics(SM_CYSCREEN) / 8);
        let height = needed.bottom + scaled(below);
        // The agent wants its helpers hidden, and Windows applies that to our first window.
        SetWindowPos(
            window,
            HWND_TOPMOST,
            left,
            top,
            width,
            height,
            SWP_SHOWWINDOW,
        );
        // Windows lets only the program with the latest input come to the front. Without it, Hello
        // opens behind the others. So this is a mouse move by nothing, as in Microsoft's PowerToys.
        let nothing = INPUT {
            r#type: INPUT_MOUSE,
            ..std::mem::zeroed()
        };
        SendInput(1, &raw const nothing, size(&nothing).cast_signed());
        SetForegroundWindow(window);
        let (sender, answer) = mpsc::channel();
        let (this, window_number) = (GetCurrentThreadId(), window as usize);
        thread::spawn(move || {
            let _ = sender.send(action(window_number as HWND));
            PostThreadMessageW(this, WM_QUIT, 0, 0);
        });
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&raw mut message, ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&raw const message);
        }
        // Normal pinentry may be next.
        AllowSetForegroundWindow(ASFW_ANY);
        DestroyWindow(window);
        answer
            .recv()
            .context("Windows Hello ended without an answer")
    }
}
