//! What root acknowledged of the swap of the host (Story 11.4, D202), as the audit log has it.

use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// How the memory of Vilicus can reach swap that is not encrypted on this host, as root accepted it. The areas are counted
/// and not named: the path of a swap file can have the name of a person in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptedSwap {
    /// When the host hibernates.
    pub hibernation: bool,
    /// At any time, since the kernel does not hold it back.
    pub unbounded: bool,
    /// How many of its swap areas are devices.
    pub devices: u64,
    /// How many of them are files.
    pub files: u64,
}

impl Wire for AcceptedSwap {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("hibernation", self.hibernation.to_cbor()),
            ("unbounded", self.unbounded.to_cbor()),
            ("devices", self.devices.to_cbor()),
            ("files", self.files.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AcceptedSwap")?;
        let accepted = Self {
            hibernation: fields.required("hibernation")?,
            unbounded: fields.required("unbounded")?,
            devices: fields.required("devices")?,
            files: fields.required("files")?,
        };
        fields.finish()?;
        Ok(accepted)
    }
}
