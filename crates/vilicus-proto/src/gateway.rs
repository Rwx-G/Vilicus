//! What the Gateway asks of the Core over its peer socket, and what the Core answers (spine AD-14, AD-55;
//! Story 7.1). A story that adds a route of the client API adds its request here.
//!
//! The Gateway decides nothing for the household: it learns here which connections it may take, and
//! relays the rest.

use std::fmt;
use std::net::IpAddr;

use crate::message::{Message, RequestBody};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The most addresses the setup listener is served on, and so the most in
/// [`GatewayRequest::Listeners`]. `[ASSUMPTION]`: a host has fewer.
pub const MAX_SETUP_ADDRESSES: usize = 256;

/// Every message of the Gateway's peer socket after the handshake.
pub type GatewayMessage = Message<GatewayRequest, GatewayReply>;

/// What the Gateway asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayRequest {
    /// Whom it may serve, and with which certificate on the setup listener.
    Listeners {
        /// Where the setup listener is, at most [`MAX_SETUP_ADDRESSES`]: the temporary certificate names
        /// these addresses. None when it is closed.
        setup: Vec<ListenerAddress>,
    },
    /// What a client may know of the instance before anybody signed in.
    Instance,
}

impl RequestBody for GatewayRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Listeners { .. } | Self::Instance => false,
        }
    }
}

impl Wire for GatewayRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners { setup } => {
                wire::tagged("listeners", wire::record([("setup", setup.to_cbor())]))
            }
            Self::Instance => Cbor::from("instance"),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "listeners" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let setup: Vec<ListenerAddress> = fields.required("setup")?;
                fields.finish()?;
                if setup.len() > MAX_SETUP_ADDRESSES {
                    return Err(DecodeError::Invalid {
                        type_name: TYPE,
                        reason: "too many addresses",
                    });
                }
                Ok(Self::Listeners { setup })
            }
            "instance" => read.no_payload(TYPE).map(|()| Self::Instance),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// An address and a port of this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenerAddress {
    /// The address.
    pub address: IpAddr,
    /// The port.
    pub port: u16,
}

impl Wire for ListenerAddress {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("address", Octets(self.address).to_cbor()),
            ("port", self.port.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "ListenerAddress";
        let mut fields = Fields::open(value, TYPE)?;
        let Octets(address) = fields.required("address")?;
        let port = fields.required("port")?;
        fields.finish()?;
        Ok(Self { address, port })
    }
}

/// An address as its octets: 4, or 16.
struct Octets(IpAddr);

impl Wire for Octets {
    fn to_cbor(&self) -> Cbor {
        match self.0 {
            IpAddr::V4(address) => Cbor::Bytes(address.octets().to_vec()),
            IpAddr::V6(address) => Cbor::Bytes(address.octets().to_vec()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "an address";
        match value {
            Cbor::Bytes(bytes) if bytes.len() == 4 => {
                wire::fixed_bytes::<4>(value, TYPE).map(|octets| Self(octets.into()))
            }
            _ => wire::fixed_bytes::<16>(value, TYPE).map(|octets| Self(octets.into())),
        }
    }
}

/// What a [`GatewayRequest`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayReply {
    /// To [`GatewayRequest::Listeners`].
    Listeners(ListenerState),
    /// To [`GatewayRequest::Instance`].
    Instance(InstanceState),
}

impl Wire for GatewayReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners(state) => wire::tagged("listeners", state.to_cbor()),
            Self::Instance(state) => wire::tagged("instance", state.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayReply";
        let read = wire::variant(value, TYPE)?;
        let payload = read.payload(TYPE)?;
        match read.name {
            "listeners" => ListenerState::from_cbor(payload).map(Self::Listeners),
            "instance" => InstanceState::from_cbor(payload).map(Self::Instance),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Whom the Gateway may serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerState {
    /// Whether the instance has its first administrator. Until then only private addresses are served
    /// (PRD FR-4).
    pub bootstrap_complete: bool,
    /// The certificate of the setup listener; `None` once the instance certificate is installed, and the
    /// listener then ends (D138).
    pub temporary: Option<TemporaryCertificate>,
}

impl Wire for ListenerState {
    fn to_cbor(&self) -> Cbor {
        let temporary = self.temporary.as_ref();
        wire::record(
            [("bootstrap_complete", self.bootstrap_complete.to_cbor())]
                .into_iter()
                .chain(temporary.map(|made| ("temporary", made.to_cbor()))),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ListenerState")?;
        let state = Self {
            bootstrap_complete: fields.required("bootstrap_complete")?,
            temporary: fields.optional("temporary")?,
        };
        fields.finish()?;
        Ok(state)
    }
}

/// The temporary certificate and its private key, which `Debug` leaves out. It is the one message that
/// carries a private key: that of the setup page, for the process that ends its TLS.
#[derive(Clone, PartialEq, Eq)]
pub struct TemporaryCertificate {
    /// The certificate, in DER.
    pub certificate: Vec<u8>,
    /// Its private key, an RFC 5915 `ECPrivateKey` in DER.
    pub private_key: Vec<u8>,
}

impl fmt::Debug for TemporaryCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TemporaryCertificate")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

/// Bytes of any length.
struct ByteString(Vec<u8>);

impl Wire for ByteString {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.clone())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        match value {
            Cbor::Bytes(bytes) => Ok(Self(bytes.clone())),
            _ => Err(DecodeError::Expected {
                type_name: "TemporaryCertificate",
                expected: "a byte string",
            }),
        }
    }
}

impl Wire for TemporaryCertificate {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("certificate", Cbor::Bytes(self.certificate.clone())),
            ("private_key", Cbor::Bytes(self.private_key.clone())),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "TemporaryCertificate")?;
        let ByteString(certificate) = fields.required("certificate")?;
        let ByteString(private_key) = fields.required("private_key")?;
        fields.finish()?;
        Ok(Self {
            certificate,
            private_key,
        })
    }
}

/// What anybody who reaches the Gateway may know of the instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstanceState {
    /// Whether it has its first administrator: a client shows the setup page until then.
    pub bootstrap_complete: bool,
}

impl Wire for InstanceState {
    fn to_cbor(&self) -> Cbor {
        wire::record([("bootstrap_complete", self.bootstrap_complete.to_cbor())])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "InstanceState")?;
        let state = Self {
            bootstrap_complete: fields.required("bootstrap_complete")?,
        };
        fields.finish()?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};

    fn addresses(count: usize) -> Vec<ListenerAddress> {
        (0..count)
            .map(|index| ListenerAddress {
                address: if index % 2 == 0 {
                    [10, 0, 0, 1].into()
                } else {
                    [0xfd00, 0, 0, 0, 0, 0, 0, 1].into()
                },
                port: 8444,
            })
            .collect()
    }

    #[test]
    fn every_request_round_trips_and_none_writes() {
        let listeners = [0, 1, 2, MAX_SETUP_ADDRESSES].map(|count| GatewayRequest::Listeners {
            setup: addresses(count),
        });
        for request in listeners.into_iter().chain([GatewayRequest::Instance]) {
            let bytes = encode(&request).expect("in the profile");
            assert!(!request.writes());
            assert_eq!(decode::<GatewayRequest>(&bytes), Ok(request));
        }
    }

    #[test]
    fn more_addresses_than_the_bound_are_refused() {
        let request = GatewayRequest::Listeners {
            setup: addresses(MAX_SETUP_ADDRESSES + 1),
        };
        let bytes = encode(&request).expect("in the profile");
        assert!(matches!(
            decode::<GatewayRequest>(&bytes),
            Err(DecodeError::Invalid { .. })
        ));
    }

    #[test]
    fn an_address_has_four_octets_or_sixteen() {
        for len in 0..=17 {
            let value = wire::record([
                ("address", Cbor::Bytes(vec![1; len])),
                ("port", 443_u16.to_cbor()),
            ]);
            let read = ListenerAddress::from_cbor(&value);
            assert_eq!(read.is_ok(), [4, 16].contains(&len), "{len}");
        }
    }

    fn temporary() -> TemporaryCertificate {
        TemporaryCertificate {
            certificate: vec![0x30, 0x01],
            private_key: vec![0xc9, 0xaf],
        }
    }

    #[test]
    fn every_reply_round_trips() {
        let states = [false, true].into_iter().flat_map(|bootstrap_complete| {
            let listeners = [None, Some(temporary())].map(|temporary| {
                GatewayReply::Listeners(ListenerState {
                    bootstrap_complete,
                    temporary,
                })
            });
            let instance = GatewayReply::Instance(InstanceState { bootstrap_complete });
            listeners.into_iter().chain([instance])
        });
        for reply in states {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<GatewayReply>(&bytes), Ok(reply));
        }
    }

    #[test]
    fn the_private_key_is_not_in_the_debug_form() {
        let shown = format!("{:?}", temporary());
        assert!(shown.contains("certificate: [48, 1]"), "{shown}");
        assert!(!shown.contains("201") && !shown.contains("175"), "{shown}");
    }
}
