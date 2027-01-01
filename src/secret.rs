#[cfg(not(target_os = "macos"))]
use anyhow::{Result, anyhow};
use zeroize::Zeroizing;

/// Bytes wiped on drop. Deliberately neither `Clone` nor `Debug`.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: &[u8]) -> Self {
        let copy = Zeroizing::new(bytes.to_vec());
        keep_out_of_swap(&copy);
        Self(copy)
    }

    #[cfg(any(all(unix, not(target_os = "macos")), all(windows, test)))]
    pub fn random(size: usize) -> Result<Self> {
        let mut secret = Self::new(&vec![0; size]);
        fill_with_random(&mut secret.0)?;
        Ok(secret)
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(not(target_os = "macos"))]
pub fn fill_with_random(bytes: &mut [u8]) -> Result<()> {
    chacha20poly1305::aead::common::getrandom::fill(bytes)
        .map_err(|error| anyhow!("no random numbers: {error}"))
}

/// Best effort: systems limit how much may be locked. Never unlocked, because that
/// would also unlock other secrets on the same page, and we exit soon anyway.
pub fn keep_out_of_swap<T>(memory: &[T]) {
    let size = size_of_val(memory);
    if size == 0 {
        return;
    }
    // SAFETY: the range is valid memory, and locking does not access or change it.
    #[cfg(unix)]
    let _ = unsafe { nix::sys::mman::mlock(std::ptr::NonNull::from(memory).cast(), size) };
    // SAFETY: as above.
    #[cfg(windows)]
    let _ =
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(memory.as_ptr().cast(), size) };
}
