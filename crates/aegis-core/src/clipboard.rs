//! Owner clipboard: put a value on the system clipboard so that clipboard managers and
//! history skip it, and clear it after a timeout if it is still there.
//!
//! macOS marks the item `org.nspasteboard.ConcealedType` and transient; Linux sets the
//! `x-kde-passwordManagerHint` used by clipboard managers. Nothing here is a boundary: any
//! process of the same user may read the clipboard while the value is on it.

use crate::error::{Code, Error, Result};
use crate::secret::SecretValue;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DEFAULT_CLEAR_AFTER: Duration = Duration::from_secs(30);
pub const MAX_CLEAR_AFTER: Duration = Duration::from_secs(300);

fn err(e: arboard::Error) -> Error {
    // arboard errors describe the clipboard, never its content.
    Error::new(Code::Io, format!("clipboard unavailable: {e}"))
}

/// A value on the clipboard. Keep it alive until [`Copied::finish`]: on Linux the process
/// that copied serves the content.
pub struct Copied {
    cb: arboard::Clipboard,
    value: Zeroizing<String>,
    pub expires: Instant,
}

/// Copy a text value. Binary values cannot go on the clipboard.
pub fn copy(v: &SecretValue, clear_after: Duration) -> Result<Copied> {
    let text = v.expose_str().ok_or_else(|| {
        Error::invalid("binary values cannot be copied; use `aegis run` with `as: file`")
    })?;
    if clear_after.is_zero() || clear_after > MAX_CLEAR_AFTER {
        return Err(Error::invalid(
            "the clipboard is cleared after 1 to 300 seconds",
        ));
    }
    let mut cb = arboard::Clipboard::new().map_err(err)?;
    let set = cb.set();
    #[cfg(target_os = "macos")]
    let set = {
        use arboard::SetExtApple;
        set.exclude_from_history()
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let set = {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    };
    set.text(text.to_string()).map_err(err)?;
    Ok(Copied {
        cb,
        value: Zeroizing::new(text.to_string()),
        expires: Instant::now() + clear_after,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The clipboard still held the value and was cleared.
    Cleared,
    /// Something else was copied since: left alone.
    Replaced,
}

impl Copied {
    /// Clear the clipboard now if it still holds the value.
    pub fn finish(mut self) -> Result<Outcome> {
        let current = Zeroizing::new(self.cb.get_text().unwrap_or_default());
        if *current == *self.value {
            self.cb.clear().map_err(err)?;
            Ok(Outcome::Cleared)
        } else {
            Ok(Outcome::Replaced)
        }
    }

    /// Wait until the timeout, or until `stop()` returns true, then clear.
    pub fn wait_and_clear(self, stop: impl Fn() -> bool) -> Result<Outcome> {
        while Instant::now() < self.expires && !stop() {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.finish()
    }
}
