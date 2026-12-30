// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ACR1581U DualBoost III reader configuration. These are CCID reader
//! controls, never document APDUs. One access object binds each request
//! and its readback to a single physical reader.
//!
//! [ACS reference manual, §§6.4.1.10.7–8 and 6.4.2](https://www.acs.com.hk/download-manual/13436/REF-ACR1581U-1.03.pdf#page=110).

/// The two public interfaces of one reader. The SAM is never a target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interface {
    /// Contact slot (ICC).
    Contact,
    /// Contactless pad (PICC).
    Contactless,
}

impl Interface {
    /// Recognize the model and slot in the PC/SC name. This is a hint for
    /// discovery, never authority to modify a device or a driver setting.
    #[must_use]
    pub fn from_reader(name: &str) -> Option<Self> {
        let words = name.split(|c: char| !c.is_ascii_alphanumeric());
        if !words.clone().any(|w| matches!(w, "ACR1581" | "ACR1581U")) {
            return None;
        }
        let mut found = None;
        for word in words {
            match word {
                "ICC" if found.is_none() => found = Some(Self::Contact),
                "PICC" if found.is_none() => found = Some(Self::Contactless),
                "ICC" | "PICC" | "SAM" => return None,
                _ => {}
            }
        }
        found
    }
}

/// The operating system adapter holds the physical device selection.
/// Use a reader-control channel. A failed transfer must never be replayed.
pub trait ReaderControl {
    /// Platform transport error.
    type Error;

    /// Exchange exactly one escape command. Return the number of bytes written.
    ///
    /// # Errors
    /// Return an error if the selected device changed or the exchange failed.
    fn exchange(
        &mut self,
        interface: Interface,
        request: &[u8],
        reply: &mut [u8],
    ) -> Result<usize, Self::Error>;
}

/// Only modes retaining CCID connectivity can be requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Setting {
    /// Disable contactless polling while a contact card is inserted.
    ContactPriority,
    /// Offer a USB keyboard in addition to the smart-card reader.
    UsbKeyboard,
}

/// A single on/off choice. A failed read is never an off state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Feature disabled.
    Off,
    /// Feature enabled.
    On,
}

/// Failure to obtain a verified setting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// A read failed before any write.
    Read(E),
    /// Malformed, reserved or unsupported mode, including keyboard only.
    InvalidReport,
    /// The observed mode changed since the user saw it.
    Changed,
    /// A write was attempted but the acknowledgement or readback failed.
    /// Rediscover the device before offering another operation.
    Unconfirmed,
}

/// An observation parsed from a complete, supported firmware reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    setting: Setting,
    state: State,
}

// ACS escape command header and a single mode octet.
const REPORT_SIZE: usize = 6;
const GET_PRIORITY: &[u8] = &[0xe0, 0, 0, 0x2b, 0];
const SHARED: &[u8] = &[0xe0, 0, 0, 0x2b, 1, 0];
const EXCLUSIVE: &[u8] = &[0xe0, 0, 0, 0x2b, 1, 1];
const GET_HOST: &[u8] = &[0xe0, 0, 0, 0x93, 0];
const READER: &[u8] = &[0xe0, 0, 0, 0x93, 1, 1];
const READER_AND_KEYBOARD: &[u8] = &[0xe0, 0, 0, 0x93, 1, 2];
const SHARED_REPORT: [u8; REPORT_SIZE] = [0xe1, 0, 0, 0, 1, 0];
const EXCLUSIVE_REPORT: [u8; REPORT_SIZE] = [0xe1, 0, 0, 0, 1, 1];
const READER_REPORT: [u8; REPORT_SIZE] = [0xe1, 0, 0, 0, 1, 1];
const DUAL_REPORT: [u8; REPORT_SIZE] = [0xe1, 0, 0, 0, 1, 2];

impl Setting {
    /// The reader interface responsible for this setting.
    #[must_use]
    pub const fn interface(self) -> Interface {
        match self {
            Self::ContactPriority => Interface::Contact,
            Self::UsbKeyboard => Interface::Contactless,
        }
    }

    /// Read and validate a setting without changing it.
    ///
    /// # Errors
    /// Reject a transport failure or unsupported report.
    pub fn read<T: ReaderControl>(self, io: &mut T) -> Result<Observation, Error<T::Error>> {
        let command = match self {
            Self::ContactPriority => GET_PRIORITY,
            Self::UsbKeyboard => GET_HOST,
        };
        self.request(io, command)
    }

    fn request<T: ReaderControl>(
        self,
        io: &mut T,
        command: &[u8],
    ) -> Result<Observation, Error<T::Error>> {
        let mut reply = [0; REPORT_SIZE];
        let count = io
            .exchange(self.interface(), command, &mut reply)
            .map_err(Error::Read)?;
        if count != REPORT_SIZE {
            return Err(Error::InvalidReport);
        }
        let state = match (self, reply) {
            (Self::ContactPriority, SHARED_REPORT) | (Self::UsbKeyboard, READER_REPORT) => {
                State::Off
            }
            (Self::ContactPriority, EXCLUSIVE_REPORT) | (Self::UsbKeyboard, DUAL_REPORT) => {
                State::On
            }
            _ => return Err(Error::InvalidReport),
        };
        Ok(Observation {
            setting: self,
            state,
        })
    }
}

impl Observation {
    /// The value verified on the device.
    #[must_use]
    pub const fn state(self) -> State {
        self.state
    }

    /// Recheck the observed setting, change it once if needed, and confirm
    /// both the immediate report and the following independent readback.
    /// The adapter must keep the original device bound throughout.
    ///
    /// # Errors
    /// Refuse stale input and never retry a write with an uncertain result.
    pub fn change<T: ReaderControl>(
        self,
        io: &mut T,
        desired: State,
    ) -> Result<Self, Error<T::Error>> {
        if self.setting.read(io)? != self {
            return Err(Error::Changed);
        }
        if self.state == desired {
            return Ok(self);
        }
        let command = match (self.setting, desired) {
            (Setting::ContactPriority, State::Off) => SHARED,
            (Setting::ContactPriority, State::On) => EXCLUSIVE,
            (Setting::UsbKeyboard, State::Off) => READER,
            (Setting::UsbKeyboard, State::On) => READER_AND_KEYBOARD,
        };
        let report = self
            .setting
            .request(io, command)
            .map_err(|_| Error::Unconfirmed)?;
        if report.state != desired || self.setting.read(io).ok() != Some(report) {
            return Err(Error::Unconfirmed);
        }
        Ok(report)
    }
}

#[cfg(any(unix, test))]
mod connection;

#[cfg(test)]
mod tests;
