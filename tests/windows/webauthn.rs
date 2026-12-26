//! A Windows Hello for the tests, where nobody can approve. Windows takes a library beside the
//! program first. It keeps its files in `HELLO_DIR`: "hello" says how it behaves, and
//! "hello.log" gets the text of the window that asks.
#![cfg(windows)]
#![allow(
    non_snake_case,
    clippy::missing_safety_doc,
    clippy::missing_panics_doc,
    clippy::cast_sign_loss,
    clippy::default_numeric_fallback,
    clippy::wildcard_imports,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    reason = "only for tests, and a crash is how one fails"
)]
use sha2::{Digest as _, Sha256};
use std::{env, fs, io::Write as _, path::PathBuf, ptr, slice};
use windows_sys::{
    Win32::{
        Foundation::{HWND, NTE_NOT_FOUND, NTE_USER_CANCELLED},
        Networking::WindowsWebServices::*,
        UI::WindowsAndMessaging::{GetWindowTextW, IsWindowVisible},
    },
    core::{BOOL, HRESULT, PCWSTR},
};

fn file(name: &str) -> PathBuf {
    PathBuf::from(env::var_os("HELLO_DIR").unwrap()).join(name)
}

fn mode() -> String {
    fs::read_to_string(file("hello")).unwrap_or_default()
}

unsafe fn text(start: PCWSTR) -> String {
    let length = (0..200)
        .take_while(|at| unsafe { *start.add(*at) } != 0)
        .count();
    String::from_utf16(unsafe { slice::from_raw_parts(start, length) }).unwrap()
}

/// Notes who asks. Our window must be on the screen.
unsafe fn note(window: HWND) {
    let mut title = [0; 200];
    let length = unsafe {
        assert_ne!(IsWindowVisible(window), 0);
        GetWindowTextW(window, title.as_mut_ptr(), 200)
    };
    if let Some(shot) = env::var_os("HELLO_SHOT") {
        let _ = std::process::Command::new("powershell").args(["-Command", "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=New-Object Drawing.Bitmap 1024,300; [Drawing.Graphics]::FromImage($b).CopyFromScreen(0,0,0,0,$b.Size); $b.Save($env:HELLO_SHOT)"]).env("HELLO_SHOT", shot).status();
    }
    let title = String::from_utf16(&title[..length as usize]).unwrap();
    let mut log = fs::File::options()
        .create(true)
        .append(true)
        .open(file("hello.log"))
        .unwrap();
    writeln!(log, "{title}").unwrap();
}

#[unsafe(no_mangle)]
pub extern "system" fn WebAuthNGetApiVersionNumber() -> u32 {
    if mode() == "old" { 3 } else { 9 }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(
    ready: *mut BOOL,
) -> HRESULT {
    unsafe { *ready = BOOL::from(mode() != "missing") };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNAuthenticatorMakeCredential(
    window: HWND,
    site: *const WEBAUTHN_RP_ENTITY_INFORMATION,
    user: *const WEBAUTHN_USER_ENTITY_INFORMATION,
    kinds: *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    client: *const WEBAUTHN_CLIENT_DATA,
    options: *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    made: *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT {
    unsafe {
        note(window);
        if mode() == "refuse" {
            return NTE_USER_CANCELLED;
        }
        let options = &*options;
        assert_eq!(text((*site).pwszId), "pinentry-bio.mnalmahmud.github.io");
        assert!((1..=64).contains(&(*user).cbId));
        assert_eq!((*(*kinds).pCredentialParameters).lAlg, -7);
        assert!((*client).cbClientDataJSON > 0);
        assert_eq!(options.dwUserVerificationRequirement, 1);
        let extensions = &options.Extensions;
        let extensions =
            slice::from_raw_parts(extensions.pExtensions, extensions.cExtensions as usize);
        let names = extensions.iter().map(|it| text(it.pwszExtensionIdentifier));
        assert_eq!(names.collect::<Vec<_>>(), ["hmac-secret", "credProtect"]);
        let id = b"number of the key";
        fs::write(file("credential"), id).unwrap();
        *made = Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_ATTESTATION {
            dwVersion: 6,
            cbCredentialId: id.len() as u32,
            pbCredentialId: id.as_ptr().cast_mut(),
            ..std::mem::zeroed()
        }));
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNAuthenticatorGetAssertion(
    window: HWND,
    site: PCWSTR,
    _: *const WEBAUTHN_CLIENT_DATA,
    options: *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    answer: *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT {
    unsafe {
        note(window);
        assert_eq!(text(site), "pinentry-bio.mnalmahmud.github.io");
        let options = &*options;
        assert_eq!(options.dwUserVerificationRequirement, 1);
        assert_eq!(options.CredentialList.cCredentials, 1);
        let wanted = &*options.CredentialList.pCredentials;
        let wanted = slice::from_raw_parts(wanted.pbId, wanted.cbId as usize);
        if fs::read(file("credential")).ok().as_deref() != Some(wanted) {
            // In truth it depends on the person, who may first be asked for another device.
            return if mode() == "refuse" {
                NTE_USER_CANCELLED
            } else {
                NTE_NOT_FOUND
            };
        }
        if mode() == "refuse" {
            return NTE_USER_CANCELLED;
        }
        let salt = &*(*options.pHmacSecretSaltValues).pGlobalHmacSalt;
        assert_eq!(salt.cbFirst, 32);
        let salt = slice::from_raw_parts(salt.pbFirst, 32);
        let changing = if mode() == "random" {
            fs::metadata(file("hello.log")).unwrap().len()
        } else {
            0
        };
        let key = Sha256::digest([wanted, salt, &changing.to_ne_bytes()].concat()).to_vec();
        let mut data = vec![0_u8; 37];
        data[32] = if mode() == "unasked" { 1 } else { 5 };
        *answer = Box::into_raw(Box::new(WEBAUTHN_ASSERTION {
            dwVersion: 3,
            cbAuthenticatorData: 37,
            pbAuthenticatorData: Box::leak(data.into_boxed_slice()).as_mut_ptr(),
            pHmacSecret: Box::into_raw(Box::new(WEBAUTHN_HMAC_SECRET_SALT {
                cbFirst: 32,
                pbFirst: Box::leak(key.into_boxed_slice()).as_mut_ptr(),
                cbSecond: 0,
                pbSecond: ptr::null_mut(),
            })),
            ..std::mem::zeroed()
        }));
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNGetPlatformCredentialList(
    _: *const WEBAUTHN_GET_CREDENTIALS_OPTIONS,
    list: *mut *mut WEBAUTHN_CREDENTIAL_DETAILS_LIST,
) -> HRESULT {
    let Ok(id) = fs::read(file("credential")) else {
        return NTE_NOT_FOUND;
    };
    unsafe {
        let known = Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_DETAILS {
            cbCredentialID: id.len() as u32,
            pbCredentialID: Box::leak(id.into_boxed_slice()).as_mut_ptr(),
            ..std::mem::zeroed()
        }));
        *list = Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_DETAILS_LIST {
            cCredentialDetails: 1,
            ppCredentialDetails: Box::into_raw(Box::new(known)),
        }));
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNFreePlatformCredentialList(
    list: *const WEBAUTHN_CREDENTIAL_DETAILS_LIST,
) {
    drop(unsafe { Box::from_raw(list.cast_mut()) });
}

#[unsafe(no_mangle)]
pub extern "system" fn WebAuthNDeletePlatformCredential(_: u32, _: *const u8) -> HRESULT {
    fs::remove_file(file("credential")).map_or(NTE_NOT_FOUND, |()| 0)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNFreeAssertion(answer: *const WEBAUTHN_ASSERTION) {
    drop(unsafe { Box::from_raw(answer.cast_mut()) });
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WebAuthNFreeCredentialAttestation(
    made: *const WEBAUTHN_CREDENTIAL_ATTESTATION,
) {
    drop(unsafe { Box::from_raw(made.cast_mut()) });
}
