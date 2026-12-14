//! OS-specific behaviour lives behind this module so a Linux backend can be
//! added later without changing the rest of the app.

/// A change Windows reports as it happens, rather than one found by polling.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SystemEvent {
    /// The user left: the session locked, the PC went to sleep or the screen
    /// turned off.
    Away,
    /// The user may be back: the session unlocked, the PC woke or the screen
    /// turned back on.
    Back,
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;

#[cfg(not(windows))]
mod unsupported;
#[cfg(not(windows))]
pub use self::unsupported::*;
