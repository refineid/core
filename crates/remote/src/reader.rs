// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One-shot document operations. The two transports share dispatch,
//! without importing PC/SC into a phone-only build.

/// A selected reader defines the request it can accept. Local readers
/// own any access to a credential source. A remote request carries only
/// the typed inputs for the operation the holder will approve.
pub trait DocumentReader: Sized {
    /// Input specific to the reader and operation.
    type Request;
    /// Result ready for its consumer.
    type Output;
    /// Failure reported without switching readers or retrying.
    type Error;

    /// Bind one request to this reader for the lifetime of the operation.
    fn bind(self, request: Self::Request) -> ReaderOperation<Self> {
        ReaderOperation {
            reader: self,
            request,
        }
    }

    /// Perform one operation with the selected transport.
    ///
    /// # Errors
    /// The reader's refusal or a failure to verify the response.
    fn execute(&mut self, request: Self::Request) -> Result<Self::Output, Self::Error>;
}

/// A request and its selected reader travel together across the interval
/// in which the caller must release its session lock.
#[must_use]
pub struct ReaderOperation<R: DocumentReader> {
    reader: R,
    request: R::Request,
}

impl<R: DocumentReader> ReaderOperation<R> {
    /// Run once when the reader owns all continuity checks.
    ///
    /// # Errors
    /// The reader's error.
    pub fn run(mut self) -> Result<R::Output, R::Error> {
        self.reader.execute(self.request)
    }

    /// Check a session-bound selection around unlocked I/O. Drop the
    /// first guard before calling the reader. Return the second with the
    /// answer so publication is atomic with the last check.
    ///
    /// # Errors
    /// A failed initial check prevents I/O. A failed final check drops
    /// the answer. Neither error can reissue the operation.
    pub fn run_checked<G>(
        mut self,
        mut current: impl FnMut(&R) -> Result<G, R::Error>,
    ) -> Result<(R::Output, G), R::Error> {
        drop(current(&self.reader)?);
        let answer = self.reader.execute(self.request)?;
        let guard = current(&self.reader)?;
        Ok((answer, guard))
    }
}
