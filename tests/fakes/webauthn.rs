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
        UI::WindowsAndMessaging::{GetWindowRect, GetWindowTextW, IsWindowVisible},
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

/// The numbers of all keys. As in Windows, there is one for each user, and a new one replaces it.
fn keys() -> Vec<(PathBuf, Vec<u8>)> {
    let files = fs::read_dir(file("keys")).into_iter().flatten();
    let paths = files.map(|file| file.unwrap().path());
    paths
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect()
}

/// Notes who asks. Our window must be on the screen, with room for its text.
unsafe fn note(window: HWND) {
    let mut title = [0; 200];
    let length = unsafe {
        assert_ne!(IsWindowVisible(window), 0);
        let mut place = std::mem::zeroed();
        assert_ne!(GetWindowRect(window, &raw mut place), 0);
        assert!(place.right - place.left > 100 && place.bottom - place.top > 30);
        GetWindowTextW(window, title.as_mut_ptr(), 200)
    };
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
    if mode() == "old" { 7 } else { 9 }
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
        let user = slice::from_raw_parts((*user).pbId, (*user).cbId as usize);
        let id = Sha256::digest(format!("{user:?} {:?}", std::time::SystemTime::now())).to_vec();
        let name = u64::from_ne_bytes(Sha256::digest(user)[..8].try_into().unwrap());
        fs::create_dir_all(file("keys")).unwrap();
        fs::write(file("keys").join(name.to_string()), &id).unwrap();
        *made = Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_ATTESTATION {
            dwVersion: 6,
            cbCredentialId: 32,
            pbCredentialId: Box::leak(id.into_boxed_slice()).as_mut_ptr(),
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
        if !keys().iter().any(|(_, id)| id == wanted) {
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
    let known = keys().into_iter().map(|(_, id)| {
        Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_DETAILS {
            cbCredentialID: id.len() as u32,
            pbCredentialID: Box::leak(id.into_boxed_slice()).as_mut_ptr(),
            ..unsafe { std::mem::zeroed() }
        }))
    });
    let known: Vec<_> = known.collect();
    if known.is_empty() {
        return NTE_NOT_FOUND;
    }
    unsafe {
        *list = Box::into_raw(Box::new(WEBAUTHN_CREDENTIAL_DETAILS_LIST {
            cCredentialDetails: known.len() as u32,
            ppCredentialDetails: Box::leak(known.into_boxed_slice()).as_mut_ptr(),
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
pub unsafe extern "system" fn WebAuthNDeletePlatformCredential(
    size: u32,
    id: *const u8,
) -> HRESULT {
    let wanted = unsafe { slice::from_raw_parts(id, size as usize) };
    let Some((file, _)) = keys().into_iter().find(|(_, key)| key == wanted) else {
        return NTE_NOT_FOUND;
    };
    fs::remove_file(file).unwrap();
    0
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
