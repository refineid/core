// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{CardTransport, TransportOutcome};

use super::{SmError, SmTransport};

impl<T: CardTransport> SmTransport<T, crate::OpenedByCan> {
    /// Send one explicit extended READ BINARY on a case 4E capable reader.
    /// The secure channel authenticates the two-octet DO97 and processes
    /// the response with the same checks as a short protected read.
    ///
    /// # Errors
    /// Fails closed on a broken channel or a framing or transport fault.
    pub fn read_binary_extended(
        &mut self,
        command: refineid_apdu::iso7816::ExtendedReadBinary,
    ) -> Result<TransportOutcome, SmError<T::Error>> {
        if self.poisoned {
            return Err(SmError::Poisoned);
        }
        self.ssc.increment();
        let tag = self.command_mac(command.header(), &[], &command.protected_le());
        let Ok(mac) = tag.as_bytes().try_into() else {
            self.poison();
            return Err(SmError::Malformed("command MAC length"));
        };
        self.transmit_wrapped(&command.into_apdu(mac))
    }
}
