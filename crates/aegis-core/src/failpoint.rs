//! Fault injection for crash-safety tests (rotation, backup, restore).
//!
//! * Unit tests set a failpoint on the current thread; the code returns an error at that
//!   point and does no clean-up, which leaves the on-disk state exactly as a crash would.
//! * Debug builds also honour `AEGIS_FAILPOINT=<name>` and `abort()` the process there, so
//!   integration tests can kill a real `aegis` process mid-operation.
//! * Release builds compile both out: the function always returns `Ok(())`.

#[cfg(test)]
use crate::error::Error;
use crate::error::Result;

#[cfg(test)]
thread_local! {
    static FAIL_AT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Arm a failpoint for the current thread (tests only).
#[cfg(test)]
pub fn set(name: Option<&str>) {
    FAIL_AT.with(|f| *f.borrow_mut() = name.map(str::to_string));
}

#[allow(unused_variables)]
pub(crate) fn hit(name: &str) -> Result<()> {
    #[cfg(test)]
    if FAIL_AT.with(|f| f.borrow().as_deref() == Some(name)) {
        return Err(Error::internal(format!("failpoint {name}")));
    }
    #[cfg(debug_assertions)]
    if std::env::var("AEGIS_FAILPOINT").ok().as_deref() == Some(name) {
        eprintln!("AEGIS_FAILPOINT {name}: aborting");
        std::process::abort();
    }
    Ok(())
}
