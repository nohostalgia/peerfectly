//! The Win32 message loop the tray icon needs.
//!
//! A tray icon on Windows is a window, and a window without a thread pumping its
//! messages stops responding — the icon stays on screen and its menu never
//! opens, which reads to a person as the daemon having hung rather than as a
//! threading mistake.
//!
//! `tray-icon` requires a Win32 event loop on the thread that created the icon.
//! There are two ways to have one:
//!
//! - **`winit`**, which wraps the loop safely and brings a windowing toolkit,
//!   its rendering backends and their transitive tree into a process that runs as
//!   Administrator.
//! - **These three calls.**
//!
//! The same reasoning that rejected shelling out to `netsh` applies in reverse
//! here: what matters is the surface, not the count of `unsafe` keywords. Three
//! documented Win32 calls are a smaller thing to review — and a smaller thing to
//! run elevated — than a windowing toolkit imported for an icon.
//!
//! And one window of the program's own, never shown, through which Windows
//! asks it to close: an installer replacing it, or the session ending
//! ([`listen_for_closing`]).
//!
//! # What is not tested here
//!
//! A message loop needs a message queue and a desktop session. `VERIFICATION.md`
//! records that the icon responded on a real machine; nothing here is covered by
//! the automated suite.

#![allow(
    unsafe_code,
    reason = "a Win32 message loop, and a window to be asked to close through, have no safe \
              wrapper outside a windowing toolkit; none of these calls touches this daemon's own \
              state"
)]

use core::mem;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Recovery::{
    RESTART_NO_CRASH, RESTART_NO_HANG, RESTART_NO_REBOOT, RegisterApplicationRestart,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, MSG, PM_REMOVE, PeekMessageW,
    RegisterClassExW, TranslateMessage, WM_CLOSE, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSEXW,
};

/// How long to wait when the queue is empty.
///
/// The loop polls rather than blocking in `GetMessage`, so the caller's stop
/// condition is checked on a bounded delay without another thread having to post
/// a message to wake it. Short enough that quitting feels immediate.
const IDLE: Duration = Duration::from_millis(50);

/// Delivers pending window messages once.
///
/// Returns how many were handled, so a caller can tell a busy loop from an idle
/// one.
pub fn drain() -> usize {
    let mut handled = 0usize;

    loop {
        // SAFETY: `message` is a valid, writable allocation of exactly `MSG`,
        // which is a plain-old-data structure for which an all-zero bit pattern
        // is valid. A null window handle asks for messages belonging to any
        // window on this thread, which is what a tray icon's messages are.
        let mut message: MSG = unsafe { mem::zeroed() };
        let present =
            unsafe { PeekMessageW(&raw mut message, core::ptr::null_mut(), 0, 0, PM_REMOVE) };

        if present == 0 {
            return handled;
        }

        // SAFETY: `message` was filled in by the call above and is not read
        // after being dispatched.
        unsafe {
            TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
        handled = handled.saturating_add(1);
    }
}

/// Pumps messages until the caller says to stop, or Windows asks the program
/// to close ([`listen_for_closing`]).
///
/// Blocking, and meant for the thread that owns the tray icon. Everything else
/// in this daemon runs on the async runtime's own threads.
pub fn run_until(stop: impl Fn() -> bool) {
    while !stop() && !CLOSING.load(Ordering::SeqCst) {
        if drain() == 0 {
            std::thread::sleep(IDLE);
        }
    }
}

/// Whether Windows asked this program to close.
static CLOSING: AtomicBool = AtomicBool::new(false);

/// The class of the window Windows asks through.
const CLOSING_CLASS: &str = "peerfectly-tray-closing";

/// Lets Windows close this program, and open it again after an upgrade.
///
/// An installer replacing the program asks every top-level window of the
/// process to close, through the end-session messages and then `WM_CLOSE`, and
/// waits for the process to go. The icon's own window belongs to `tray-icon`,
/// which closes the window and leaves the process running: the installer gave
/// up, and asked the person to close the icon by hand. This window is the
/// program's own, never shown, and stops the pump when asked.
///
/// Registered for restart only after an update, not after a crash, a hang or a
/// reboot: the installer opens it again once the new program is in place.
///
/// Best effort, said as whether the window exists: a tray that cannot hear the
/// question runs as before, and is closed by hand.
pub fn listen_for_closing() -> bool {
    let class: Vec<u16> = CLOSING_CLASS.encode_utf16().chain(core::iter::once(0)).collect();
    // SAFETY: a null module name asks for this program's own module, which
    // lives as long as the process.
    let instance = unsafe { GetModuleHandleW(core::ptr::null()) };
    let description = WNDCLASSEXW {
        cbSize: u32::try_from(mem::size_of::<WNDCLASSEXW>()).unwrap_or(u32::MAX),
        lpfnWndProc: Some(asked),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        ..WNDCLASSEXW::default()
    };
    // SAFETY: `description` is a whole `WNDCLASSEXW` whose class name is a
    // null-terminated wide string, alive for the call; Windows copies it.
    if unsafe { RegisterClassExW(&raw const description) } == 0 {
        return false;
    }
    // SAFETY: the class was registered above; no parent, so the window is
    // top-level, which is what an installer asks. Never shown: no style makes
    // it visible, and nothing calls `ShowWindow`.
    let window = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            instance,
            core::ptr::null(),
        )
    };
    if window.is_null() {
        return false;
    }
    // SAFETY: no command line, so the program is opened again as it was.
    let _registered = unsafe {
        RegisterApplicationRestart(
            core::ptr::null(),
            RESTART_NO_CRASH | RESTART_NO_HANG | RESTART_NO_REBOOT,
        )
    };
    true
}

/// The window's answers: yes to ending, and the pump stopped once it is asked
/// to close or the session ends. Everything else is Windows' default.
unsafe extern "system" fn asked(window: HWND, message: u32, wide: WPARAM, long: LPARAM) -> LRESULT {
    match message {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wide != 0 {
                CLOSING.store(true, Ordering::SeqCst);
            }
            0
        }
        WM_CLOSE => {
            CLOSING.store(true, Ordering::SeqCst);
            0
        }
        // SAFETY: the arguments Windows passed, handed back unchanged.
        _ => unsafe { DefWindowProcW(window, message, wide, long) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Draining an empty queue is not an error and does not block. This is the
    /// one thing about the loop that can be checked without a desktop session.
    #[test]
    fn draining_an_empty_queue_returns() {
        let handled = drain();
        assert!(handled < 10_000, "a test thread has no flood of window messages");
    }

    #[test]
    fn a_stop_condition_that_is_already_true_pumps_nothing() {
        run_until(|| true);
    }

    /// Nothing about the daemon's state is reachable from here. A message loop
    /// that could change the tunnel would be a second way to change it, on a
    /// thread with different rules.
    #[test]
    fn the_pump_touches_no_daemon_state() {
        let code = crate::code_of(include_str!("pump.rs"));
        for forbidden in ["Node", "Lifecycle", "RosterState", "Machine", "Tunnel"] {
            assert!(!code.contains(forbidden), "`{forbidden}` has no business in a message loop");
        }
    }
}
