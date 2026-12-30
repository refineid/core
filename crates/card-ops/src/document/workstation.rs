// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DocumentRegistry, LocalDocumentReader};
impl LocalDocumentReader<refineid_pcsc::PcscBackend> {
    /// Share physical insertion identities across operations in one native host.
    /// Return an owned selection before prompting or doing network I/O.
    /// A failed observation cannot authorize a subsequent operation.
    pub fn with_workstation<T>(observe: impl FnOnce(&mut Self) -> T) -> T {
        use refineid_pcsc::PcscBackend;
        use std::sync::{LazyLock, Mutex};

        static READER: LazyLock<Mutex<LocalDocumentReader<PcscBackend>>> =
            LazyLock::new(|| Mutex::new(LocalDocumentReader::new(PcscBackend)));
        let mut reader = READER.lock().unwrap_or_else(|poisoned| {
            let mut reader = poisoned.into_inner();
            *reader = Self::new(PcscBackend);
            READER.clear_poison();
            reader
        });
        observe(&mut reader)
    }

    /// Run a registry operation against this reader's own backend.
    pub fn operate<T>(
        &mut self,
        operation: impl FnOnce(&mut DocumentRegistry, &refineid_pcsc::PcscBackend) -> T,
    ) -> T {
        operation(&mut self.registry, &self.backend)
    }
}
