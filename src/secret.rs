use zeroize::Zeroizing;

/// Bytes wiped on drop. Deliberately neither `Clone` nor `Debug`.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: &[u8]) -> Self {
        let copy = Zeroizing::new(bytes.to_vec());
        keep_out_of_swap(&copy);
        Self(copy)
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Best effort: systems limit how much may be locked. Never unlocked, because that
/// would also unlock other secrets on the same page, and we exit soon anyway.
pub fn keep_out_of_swap<T>(memory: &[T]) {
    let size = size_of_val(memory);
    // SAFETY: the range is valid memory, and locking does not access or change it.
    #[cfg(unix)]
    let _ = unsafe { nix::sys::mman::mlock(std::ptr::NonNull::from(memory).cast(), size) };
    // SAFETY: as above.
    #[cfg(windows)]
    let _ =
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(memory.as_ptr().cast(), size) };
}
