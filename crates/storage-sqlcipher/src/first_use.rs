//! Orders the first use of the process-wide SQLCipher library.
//!
//! The library sets itself up when a process first opens a database. Until that
//! finishes, other callers here wait before they touch a store path. This is a
//! mitigation for a rare refusal whose cause is not confirmed. It cannot order
//! code that uses the library directly.

use std::sync::{Mutex, OnceLock, PoisonError};

use rusqlite::Connection;

use crate::{StoreError, VaultKey};

#[cfg(test)]
#[path = "../tests/unit/first_use.rs"]
mod tests;

static LIBRARY: FirstUse = FirstUse::new();

struct FirstUse {
    ready: OnceLock<()>,
    setup: Mutex<()>,
}

impl FirstUse {
    const fn new() -> Self {
        Self {
            ready: OnceLock::new(),
            setup: Mutex::new(()),
        }
    }

    fn admit(&self, setup: impl FnOnce() -> Result<(), StoreError>) -> Result<(), StoreError> {
        // The usual path once ready. It takes no lock.
        if self.ready.get().is_some() {
            return Ok(());
        }
        self.admit_in_turn(setup)
    }

    /// Continues for a caller that saw the process not ready. Another caller may
    /// have finished since, so it must look again once it has its turn.
    fn admit_in_turn(
        &self,
        setup: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        // The lock holds no data, so a panic in setup leaves nothing to distrust.
        let _turn = self.setup.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ready.get().is_some() {
            return Ok(());
        }
        // A failure is returned, not remembered or retried.
        setup()?;
        self.ready.get_or_init(|| ());
        Ok(())
    }
}

/// Returns once this process has opened and keyed one database.
pub(crate) fn admit() -> Result<(), StoreError> {
    LIBRARY.admit(|| {
        // In memory, so no path, vault key or named VFS is involved.
        let connection = Connection::open_in_memory()?;
        // SQLite reports itself ready even if SQLCipher's setup then failed, so
        // an open alone proves nothing. Keying returns that failure. The key is
        // public and protects nothing.
        connection.execute_batch(&VaultKey::new([1; 32])?.raw_key_pragma())?;
        require_cipher(&connection)
    })
}

/// Checks that keying attached a working cipher to this connection.
fn require_cipher(connection: &Connection) -> Result<(), StoreError> {
    let status: String = connection.query_row("PRAGMA cipher_status;", [], |row| row.get(0))?;
    if status == "1" {
        Ok(())
    } else {
        Err(StoreError::Rejected)
    }
}
