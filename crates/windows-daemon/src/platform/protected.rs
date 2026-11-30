//! A directory only the system and administrators may touch.
//!
//! Where the machine keeps its networks. A service reads it with nobody logged
//! in, so what protects the material inside cannot be a sealing bound to a
//! person — it is this.
//!
//! # Why an access control here, when one was refused before
//!
//! `platform::pipe` records an explicit DACL being **considered and rejected**:
//! *"SID lookup and ACE ordering are fiddly, and a subtly wrong access control is
//! worse than none, because it claims a protection it does not deliver."*
//!
//! That objection is right and it is answered rather than ignored:
//!
//! - **Nothing is assembled by hand.** One SDDL string, parsed by the platform.
//!   No ACEs built in Rust, no ordering to get wrong.
//! - **No SIDs are looked up.** `SY` and `BA` are well-known and resolve without
//!   asking a domain anything, so the string means the same on every machine and
//!   cannot fail on one that is offline.
//! - **It is read back.** The tests create a real directory, ask Windows for the
//!   descriptor it ended up with, and compare. An access control nobody verified
//!   is exactly what the objection warns about; one that is read back is not.
//!
//! # What the string says
//!
//! ```text
//! D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)
//!  │ │ │ │    │     └── to: SY = Local System, BA = Builtin Administrators
//!  │ │ │ │    └──────── generic all
//!  │ │ │ └───────────── inherited by files and directories inside
//!  │ │ └─────────────── allow
//!  │ └───────────────── protected: inherits nothing from the parent
//!  └─────────────────── this is the DACL
//! ```
//!
//! `P` is what makes it a floor rather than an addition: whatever `%ProgramData%`
//! grants — and it grants ordinary users the right to create things — stops at
//! this directory. The inheritance flags are what carry it to every network's own
//! directory, so the portable half goes on creating those the way it always has.

#![cfg(windows)]
#![allow(
    unsafe_code,
    reason = "creating a directory, or setting a service's descriptor, with a chosen access \
              control has no safe wrapper; confined to this module"
)]

use std::path::Path;

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SE_FILE_OBJECT, SE_SERVICE,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Services::{SC_HANDLE, SetServiceObjectSecurity};

/// What went wrong, in words a person can act on.
pub type Refusal = String;

/// The access control the machine's own state carries.
///
/// Read by the tests as well as used, so that what is asserted is what is
/// applied rather than a second copy of it.
pub const ONLY_THE_SYSTEM_AND_ADMINISTRATORS: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

/// Who may do what to the service.
///
/// ```text
/// (A;;CCLCSWRPWPDTLOCRRC;;;SY)        the system: what the default gives it
/// (A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA) administrators: the same
/// (A;;CCLCSWRPLOCRRC;;;IU)            a person at the machine: query, and RP, start
/// ```
///
/// **Start, and not stop.** Starting brings up only what each network's owner
/// last chose, so it harms nobody; stopping takes every person's networks off the
/// machine at once, so it stays an administrator's. Interactive users rather
/// than authenticated ones: a service account or a network logon has no business
/// starting it, and a person at the machine or over a remote desktop does.
pub const WHO_MAY_START_THE_SERVICE: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)";

/// Gives the service [`WHO_MAY_START_THE_SERVICE`].
///
/// Takes the service as the control manager opened it, with `WRITE_DAC`.
///
/// # Errors
///
/// When the descriptor will not parse or the control manager refuses it.
pub fn protect_service(service: &windows_service::service::Service) -> Result<(), Refusal> {
    let handle: SC_HANDLE = service.raw_handle();
    let sddl = Wide::new(WHO_MAY_START_THE_SERVICE);
    let mut descriptor: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: `sddl` outlives the call; the out parameter is ours, freed by `Owned`.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            core::ptr::null_mut(),
        )
    };
    let held = Owned(descriptor);
    if parsed == 0 {
        return Err("the service's access control did not parse".to_owned());
    }
    // SAFETY: the handle is the caller's and open for the call; the descriptor is
    // alive in `held` until after it returns.
    let set = unsafe { SetServiceObjectSecurity(handle, DACL_SECURITY_INFORMATION, held.0) };
    if set == 0 {
        return Err(format!(
            "who may start the service could not be set: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The access control a service carries, as SDDL, read back from Windows.
///
/// Takes the service as the control manager opened it, with `READ_CONTROL`.
///
/// # Errors
///
/// When the descriptor cannot be read or rendered.
pub fn describe_service(service: &windows_service::service::Service) -> Result<String, Refusal> {
    let handle: SC_HANDLE = service.raw_handle();
    let mut descriptor: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: the handle is the caller's and open for the call; every pointer we
    // do not want is null, and the descriptor is ours to free from here.
    let read = unsafe {
        GetSecurityInfo(
            handle,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    let held = Owned(descriptor);
    if read != 0 {
        return Err(format!("the service would not say who may use it: {read}"));
    }
    rendered(&held, DACL_SECURITY_INFORMATION)
}

/// A descriptor as SDDL.
fn rendered(held: &Owned, what: u32) -> Result<String, Refusal> {
    let mut text: windows_sys::core::PWSTR = core::ptr::null_mut();
    let mut length: u32 = 0;
    // SAFETY: `held` is a valid descriptor for the call; the out pointer is ours
    // to free.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            held.0,
            1,
            what,
            &raw mut text,
            &raw mut length,
        )
    };
    if ok == 0 || text.is_null() {
        return Err("an access control would not render".to_owned());
    }
    // SAFETY: the platform wrote `length` units at `text`, terminated.
    let units = unsafe { core::slice::from_raw_parts(text, length as usize) };
    let said = String::from_utf16_lossy(units);
    // SAFETY: allocated by the call above, freed exactly once.
    unsafe { LocalFree(text.cast::<core::ffi::c_void>() as HLOCAL) };
    Ok(said.trim_end_matches('\0').to_owned())
}

/// A null-terminated wide string, alive while a call borrows it.
struct Wide(Vec<u16>);

impl Wide {
    fn new(text: &str) -> Self {
        Self(text.encode_utf16().chain(core::iter::once(0)).collect())
    }

    fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

/// A descriptor the platform allocated, freed when it goes.
struct Owned(PSECURITY_DESCRIPTOR);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Convert… call, which allocates
            // with `LocalAlloc`, and is freed exactly once here.
            unsafe { LocalFree(self.0.cast::<core::ffi::c_void>() as HLOCAL) };
        }
    }
}

/// Creates `path` carrying the access control, or verifies the one already there.
///
/// **Created carrying it, never created and then tightened.** However brief, a
/// directory that exists unprotected is a directory somebody can be waiting for.
///
/// **One already there is verified, never trusted and never repaired**
/// ([`verify_protected`]). `%ProgramData%` lets any account create a directory
/// in it and own it, so a directory found at this path may be somebody else's,
/// made before the product was installed, with an access control of their
/// choosing and files of their choosing inside. Taking it over quietly would
/// launder that tree into one the service trusts; using it as found would hand
/// the service's state to its maker. So it is refused, and the person is told
/// how to remove it.
///
/// # Errors
///
/// When the descriptor will not parse, the directory cannot be created, or the
/// one already there is not what this would have made.
pub fn create_protected(path: &Path) -> Result<(), Refusal> {
    match std::fs::symlink_metadata(path) {
        // Asked of the path itself, not of what a link there points at: a
        // junction is exactly what must not be followed here.
        Ok(_) => return verify_protected(path),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
        Err(cause) => return Err(format!("{} could not be looked at: {cause}", path.display())),
    }
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .map_err(|cause| format!("{} could not be made: {cause}", parent.display()))?;
    }

    let sddl = Wide::new(ONLY_THE_SYSTEM_AND_ADMINISTRATORS);
    let mut descriptor: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: `sddl` outlives the call; the out parameter is a pointer we own
    // from here, and `Owned` frees it.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            core::ptr::null_mut(),
        )
    };
    let held = Owned(descriptor);
    if parsed == 0 {
        return Err("the access control for the machine's own state did not parse".to_owned());
    }

    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: held.0,
        bInheritHandle: 0,
    };
    let wide_path = Wide::new(&path.display().to_string());
    // SAFETY: both pointers are valid for the call, and the descriptor is alive
    // in `held` until after it returns.
    let made = unsafe { CreateDirectoryW(wide_path.as_ptr(), &raw const attributes) };
    if made == 0 {
        return Err(format!(
            "{} could not be made with an access control of its own: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The SID of `NT AUTHORITY\SYSTEM`.
const SYSTEM: &str = "S-1-5-18";

/// The SID of `BUILTIN\Administrators`.
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// Verifies that the directory at `path` is one [`create_protected`] would
/// have made: a real directory, not a link to one; owned by the system, by
/// administrators, or by the account this process runs as; and carrying
/// exactly [`ONLY_THE_SYSTEM_AND_ADMINISTRATORS`].
///
/// **The owner is what an attacker cannot forge.** Whoever owns a directory may
/// always rewrite its access control, so a directory made by another account
/// with this very DACL is still that account's. An account that is not an
/// administrator cannot give a directory to the system or to administrators.
///
/// **This process's own account is accepted** for the daemon run in the
/// foreground by a person, and for the tests, which run as one. The service
/// runs as the system, so for the service that is the system again and widens
/// nothing; a directory a person made is still refused by the service.
///
/// # Errors
///
/// A sentence naming the path, what was found, and the remedy.
pub fn verify_protected(path: &Path) -> Result<(), Refusal> {
    let remedy = "Nothing under it is used until it is. An administrator should delete it and \
                  reinstall peerfectly or, only if it is known to hold this machine's own \
                  networks, give it back to the system as the windows-daemon README says \
                  (\"When the service refuses its data directory\")";
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|cause| format!("{} could not be looked at: {cause}", path.display()))?;
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "{} is a junction or a link to somewhere else, which peerfectly did not make \
                 and will not follow. {remedy}.",
                path.display()
            ));
        }
    }
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory. {remedy}.", path.display()));
    }

    let owner = owner_of(path)?;
    let this = super::who::who_runs(std::process::id())?;
    if owner != SYSTEM && owner != ADMINISTRATORS && owner != this {
        return Err(format!(
            "{} belongs to the account {owner}, not to the system or administrators: another \
             account made it, and may have put anything in it. {remedy}.",
            path.display()
        ));
    }

    let carried = describe(path)?;
    judge_access(&carried).map_err(|wrong| {
        format!(
            "{} carries an access control peerfectly did not give it ({wrong}): {carried}. \
             {remedy}.",
            path.display()
        )
    })
}

/// Whether `carried`, a DACL as SDDL, is [`ONLY_THE_SYSTEM_AND_ADMINISTRATORS`]
/// as Windows renders it back: protected, and one entry allowing full control
/// to each of the system and administrators, inherited onward, and nothing else.
///
/// Pure, so the rule is exercised on descriptors no test could make without
/// being an administrator.
fn judge_access(carried: &str) -> Result<(), &'static str> {
    // As read back, the rendering may end in the terminator it was written with.
    let carried = carried.trim_end_matches('\0');
    let Some(rest) = carried.strip_prefix("D:") else { return Err("no DACL") };
    let (flags, entries) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
    if !flags.contains('P') {
        return Err("it inherits from its parent");
    }
    let mut seen = Vec::new();
    for entry in entries.split_terminator(')') {
        let Some(entry) = entry.strip_prefix('(') else { return Err("an entry did not read") };
        let fields: Vec<&str> = entry.split(';').collect();
        let [kind, inherit, rights, "", "", who] = fields.as_slice() else {
            return Err("an entry not of the kind peerfectly gives");
        };
        if *kind != "A" {
            return Err("an entry that is not an allowance");
        }
        if *inherit != "OICI" {
            return Err("an entry not inherited by what is inside");
        }
        if *rights != "FA" && *rights != "GA" {
            return Err("an entry granting less or other than full control");
        }
        if *who != "SY" && *who != "BA" {
            return Err("an entry for an account other than the system and administrators");
        }
        if seen.contains(who) {
            return Err("an account named twice");
        }
        seen.push(*who);
    }
    if seen.len() != 2 {
        return Err("not both the system and administrators");
    }
    Ok(())
}

/// The owner of `path`, as a SID.
fn owner_of(path: &Path) -> Result<String, Refusal> {
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};

    let wide_path = Wide::new(&path.display().to_string());
    let mut owner: PSID = core::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: the path outlives the call; the owner points into the descriptor,
    // which is ours to free from here and outlives its use below.
    let read = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    let held = Owned(descriptor);
    if read != 0 || owner.is_null() {
        return Err(format!("{} would not say who owns it: {read}", path.display()));
    }
    let rendered = super::who::rendered_sid(owner);
    drop(held);
    rendered
}

/// What to ask for about the control channel: who may use it, and how far up it
/// may be written to.
///
/// **Both, because either alone is a descriptor half read.** The channel's DACL
/// admits the people who may speak on it and its label admits the integrity they
/// may speak from, and a daemon running as the system creates it at the system's
/// own integrity unless it says otherwise — which no DACL can undo.
pub const WHAT_THE_CHANNEL_CARRIES: u32 = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;

/// The access control `path` actually carries, as SDDL.
///
/// **This is what makes the protection checkable.** Applying a descriptor and
/// believing it was applied is the failure this module exists to avoid.
///
/// # Errors
///
/// When the descriptor cannot be read or rendered.
pub fn describe(path: &Path) -> Result<String, Refusal> {
    describe_including(path, DACL_SECURITY_INFORMATION)
}

/// What the object carries, and what kind of information to ask for.
///
/// The directory this module makes cares about the DACL alone. **The control
/// channel also carries an integrity label**, which is a different part of the
/// same descriptor and is invisible to a reader that asked only for the DACL —
/// so a check of the channel that used `describe` would report a descriptor it
/// had not read, and report it as correct.
///
/// [`WHAT_THE_CHANNEL_CARRIES`] is the pairing for that case.
///
/// # Errors
///
/// When the descriptor cannot be read or rendered.
pub fn describe_including(path: &Path, what: u32) -> Result<String, Refusal> {
    let wide_path = Wide::new(&path.display().to_string());
    let mut descriptor: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
    // SAFETY: the path outlives the call; every pointer we do not want is null,
    // and the descriptor is ours to free from here.
    let read = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            what,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    let held = Owned(descriptor);
    if read != 0 {
        return Err(format!("{} would not say what protects it: {read}", path.display()));
    }

    let mut rendered: windows_sys::core::PWSTR = core::ptr::null_mut();
    let mut length: u32 = 0;
    // SAFETY: `held` is a valid descriptor for the call; the out pointer is ours
    // to free.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            held.0,
            1,
            what,
            &raw mut rendered,
            &raw mut length,
        )
    };
    if ok == 0 || rendered.is_null() {
        return Err(format!("{}'s access control would not render", path.display()));
    }
    // SAFETY: the platform wrote `length` units at `rendered`, terminated.
    let text = unsafe { core::slice::from_raw_parts(rendered, length as usize) };
    let text = String::from_utf16_lossy(text);
    // SAFETY: allocated by the call above, freed exactly once.
    unsafe { LocalFree(rendered.cast::<core::ffi::c_void>() as HLOCAL) };
    Ok(text)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;

    /// **The test the design says this stands or falls on.**
    ///
    /// The directory is made, and then Windows is asked what protects it. What
    /// comes back must be the two entries that were asked for and nothing else,
    /// and it must be protected — a descriptor that merely *added* these to what
    /// `%ProgramData%` already grants would let an ordinary person in while
    /// looking correct in a diff.
    #[test]
    fn what_was_asked_for_is_what_the_directory_carries() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("peerfectly-state");
        create_protected(&path).expect("makes it");

        let carried = describe(&path).expect("says what protects it");

        assert!(carried.starts_with("D:P"), "it inherits nothing from its parent: {carried}");
        assert!(carried.contains(";;;SY)"), "the system may use it: {carried}");
        assert!(carried.contains(";;;BA)"), "administrators may use it: {carried}");

        // And nobody else. Two entries, counted, so an added one fails this.
        assert_eq!(2, carried.matches("(A;").count(), "two entries and no others: {carried}");
        assert_eq!(0, carried.matches("(D;").count(), "and nothing denied: {carried}");
    }

    /// **Written because the first version of it was refused, which was the
    /// answer.**
    ///
    /// It tried to create a directory inside and assert the protection was
    /// inherited. Run as an ordinary person it was denied — which is the whole
    /// property, arriving as a failure instead of as an assertion. So it asserts
    /// that instead.
    ///
    /// Both branches say something true, and which one runs says what this
    /// process is:
    ///
    /// - refused, and an ordinary person cannot put anything in the machine's
    ///   state, which is the point of the directory;
    /// - allowed, so this is privileged — and then what it made must carry the
    ///   protection onward, because the service creates each network's directory
    ///   inside this one and the portable half knows nothing about any of it.
    #[test]
    fn an_ordinary_process_is_kept_out_and_a_privileged_one_passes_it_on() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("peerfectly-state");
        create_protected(&path).expect("makes it");

        let inside = path.join("casa");
        match std::fs::create_dir(&inside) {
            Err(refused) => assert_eq!(
                std::io::ErrorKind::PermissionDenied,
                refused.kind(),
                "an ordinary process is kept out, and for that reason: {refused}"
            ),
            Ok(()) => {
                let carried = describe(&inside).expect("says what protects it");
                assert!(carried.contains(";;;SY)"), "carried onward: {carried}");
                assert!(carried.contains(";;;BA)"), "carried onward: {carried}");
                assert_eq!(0, carried.matches("(D;").count(), "nothing denied: {carried}");
            }
        }
    }

    /// **A person at the machine may start the service and not stop it**; the
    /// system and administrators keep what the default gives them.
    #[test]
    fn a_person_may_start_the_service_and_not_stop_it() {
        let entries: Vec<&str> = WHO_MAY_START_THE_SERVICE
            .trim_start_matches("D:")
            .split(')')
            .filter(|entry| !entry.is_empty())
            .collect();
        let rights = |who: &str| -> Vec<String> {
            let entry = entries.iter().find(|entry| entry.ends_with(&format!(";;;{who}"))).unwrap();
            let granted = entry.split(';').nth(2).unwrap();
            granted.as_bytes().chunks(2).map(|pair| String::from_utf8_lossy(pair).into()).collect()
        };

        let person = rights("IU");
        assert!(person.contains(&"RP".to_owned()), "start: {person:?}");
        for never in ["WP", "DC", "SD", "WD", "WO", "DT"] {
            assert!(!person.contains(&never.to_owned()), "`{never}` is not a person's: {person:?}");
        }
        assert!(rights("BA").contains(&"WP".to_owned()), "administrators may stop it");
        assert!(rights("SY").contains(&"WP".to_owned()), "and the system");
        assert_eq!(3, entries.len(), "and nobody else: {entries:?}");
    }

    /// Reading a service's descriptor back works, on one every machine has and
    /// anybody may read.
    #[test]
    fn a_services_access_control_is_read_back() {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).unwrap();
        let dns = manager.open_service("Dnscache", ServiceAccess::READ_CONTROL).unwrap();
        let carried = describe_service(&dns).unwrap();

        assert!(carried.starts_with("D:"), "{carried}");
        assert!(carried.contains(";;;SY)"), "{carried}");
    }

    /// Making it twice is not an error, and does not quietly change what is there.
    #[test]
    fn making_it_again_changes_nothing() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("peerfectly-state");
        create_protected(&path).expect("makes it");
        let first = describe(&path).expect("reads");

        create_protected(&path).expect("is content that it exists");
        assert_eq!(first, describe(&path).expect("reads"), "nothing was rewritten");
    }

    /// **A directory already there is judged, and only this module's own passes.**
    #[test]
    fn only_the_access_control_this_gives_is_accepted() {
        assert_eq!(Ok(()), judge_access("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert_eq!(Ok(()), judge_access("D:PAI(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)"), "either order");

        for (wrong, carried) in [
            ("inherits", "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("a third", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)"),
            ("users", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)"),
            ("a denial", "D:P(D;OICI;FA;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("one missing", "D:P(A;OICI;FA;;;SY)"),
            ("twice", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;SY)"),
            ("less", "D:P(A;OICI;0x1200a9;;;SY)(A;OICI;FA;;;BA)"),
            ("not onward", "D:P(A;;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("an object entry", "D:P(OA;OICI;FA;;abc;;SY)(A;OICI;FA;;;BA)"),
            ("no DACL", "O:SY"),
        ] {
            assert!(judge_access(carried).is_err(), "{wrong} must be refused: {carried}");
        }
    }

    /// **A directory made the ordinary way is refused**: it inherits whatever
    /// its parent grants, which in `%ProgramData%` lets every account in.
    #[test]
    fn a_directory_made_otherwise_is_refused_and_left_alone() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("peerfectly-state");
        std::fs::create_dir(&path).unwrap();
        let before = describe(&path).unwrap();

        let refused = create_protected(&path).expect_err("not one this made");
        assert!(refused.contains("access control peerfectly did not give it"), "{refused}");
        assert!(refused.contains("delete it and reinstall"), "the remedy is said: {refused}");
        assert!(refused.contains("give it back to the system"), "and the other: {refused}");
        assert_eq!(before, describe(&path).unwrap(), "and it was not repaired");
    }

    /// **A junction is not followed**, whatever it points at: a directory this
    /// module made included.
    #[test]
    fn a_junction_is_refused_even_to_a_protected_directory() {
        let scratch = tempfile::tempdir().unwrap();
        let target = scratch.path().join("elsewhere");
        create_protected(&target).unwrap();
        let link = scratch.path().join("peerfectly-state");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));

        let refused = create_protected(&link).expect_err("a junction");
        assert!(refused.contains("junction or a link"), "{refused}");
    }

    /// **The installer makes the directory with this very access control**, and
    /// with no owner of its own choosing, which would hand a directory somebody
    /// else made first to the system.
    #[test]
    fn the_installer_makes_it_as_the_service_would() {
        let package = include_str!("../../../../deploy/windows/peerfectly.wxs");
        let sddl = format!("<PermissionEx Sddl=\"{ONLY_THE_SYSTEM_AND_ADMINISTRATORS}\" />");
        assert!(package.contains(&sddl), "the MSI carries {ONLY_THE_SYSTEM_AND_ADMINISTRATORS}");
        assert!(!package.contains("Sddl=\"O:"), "and sets no owner");
        assert!(package.contains("<Directory Id=\"STATEFOLDER\" Name=\"peerfectly\" />"));
    }

    /// **A directory another account owns is refused**, read from a directory
    /// every machine has and nobody running this owns.
    #[test]
    fn a_directory_another_account_owns_is_refused() {
        let windows = std::env::var_os("SystemRoot").unwrap();
        let refused = verify_protected(Path::new(&windows)).expect_err("not ours");
        assert!(refused.contains("belongs to the account"), "{refused}");
    }

    /// **It is created carrying the protection, never created and then tightened.**
    ///
    /// A behavioural test cannot see the difference: a directory made permissive
    /// and fixed a microsecond later reads the same afterwards as one made right.
    /// The difference is a window somebody can wait for, and the only place it is
    /// visible is the code. So the code is what is asserted.
    #[test]
    fn nothing_here_tightens_a_directory_after_making_it() {
        // Up to the tests, because below this line the forbidden names appear in
        // the list that forbids them.
        let source = include_str!("protected.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("the file has a first part");

        for afterwards in ["set_permissions", "SetNamedSecurityInfo", "SetFileSecurity"] {
            assert!(
                !source.contains(afterwards),
                "`{afterwards}` would change an access control after the thing exists, which \
                 leaves a window. The descriptor goes in at creation."
            );
        }
        assert!(
            source.contains("CreateDirectoryW(wide_path.as_ptr(), &raw const attributes)"),
            "the directory is made with the descriptor, in one call"
        );
        assert!(
            !source.contains("std::fs::create_dir(&path)"),
            "the ordinary create would make it with whatever the parent grants"
        );
    }
}
