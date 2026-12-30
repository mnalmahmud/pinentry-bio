//! Protections applied before anything else, and the rights that installing gave us.
cfg_select! {
    windows => {
        mod windows;
        pub use windows::{Privilege, start};
    }
    _ => {
        mod unix;
        pub use unix::{Privilege, start};
    }
}
