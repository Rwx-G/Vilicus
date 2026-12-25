//! What the Gateway asks of the Core over its peer socket, and what the Core answers (spine AD-14, AD-55;
//! Story 7.1). A story that adds a route to [`crate::client::ROUTES`] adds its request here.
//!
//! The Gateway decides nothing for the household: it learns here which connections it may take, and
//! relays the rest.

use std::fmt;
use std::net::IpAddr;

use vilicus_types::Id;

use crate::client::InstanceState;
use crate::message::{Message, RequestBody};
use crate::session::SessionSecret;
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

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
    /// The external content of the record `id`, for a client that asks to see it. The id says which record, and
    /// never that the client may read it: that is for the Core to find out, by the session.
    ExternalContent {
        /// The session of the client.
        session: SessionSecret,
        /// The record.
        id: Id,
    },
}

impl RequestBody for GatewayRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Listeners { .. } | Self::Instance | Self::ExternalContent { .. } => false,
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
            Self::ExternalContent { session, id } => wire::tagged(
                "external_content",
                wire::record([("id", id.to_cbor()), ("session", session.to_cbor())]),
            ),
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
            "external_content" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ExternalContent {
                    session: fields.required("session")?,
                    id: fields.required("id")?,
                };
                fields.finish()?;
                Ok(request)
            }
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
    /// To [`GatewayRequest::ExternalContent`].
    ExternalContent(ExternalContent),
}

impl Wire for GatewayReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners(state) => wire::tagged("listeners", state.to_cbor()),
            Self::Instance(state) => wire::tagged("instance", state.to_cbor()),
            Self::ExternalContent(content) => wire::tagged("external_content", content.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayReply";
        let read = wire::variant(value, TYPE)?;
        let payload = read.payload(TYPE)?;
        match read.name {
            "listeners" => ListenerState::from_cbor(payload).map(Self::Listeners),
            "instance" => InstanceState::from_cbor(payload).map(Self::Instance),
            "external_content" => ExternalContent::from_cbor(payload).map(Self::ExternalContent),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Content from outside the household as its record holds it, such as the body of a message: whoever wrote it may
/// mean harm. The Gateway alone reads it as HTML, since the Core reads none (D182).
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalContent {
    /// The HTML, as it came but for NFC, the form that every text of the protocol has.
    pub html: String,
    /// Whether the record had more, which the Core left out: no message holds more than some.
    pub is_cut: bool,
}

impl fmt::Debug for ExternalContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalContent")
            .finish_non_exhaustive()
    }
}

impl Wire for ExternalContent {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("html", self.html.to_cbor()),
            ("is_cut", self.is_cut.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ExternalContent")?;
        let content = Self {
            html: fields.required("html")?,
            is_cut: fields.required("is_cut")?,
        };
        fields.finish()?;
        Ok(content)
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
        let others = [
            GatewayRequest::Instance,
            GatewayRequest::ExternalContent {
                session: crate::client::sample::session(),
                id: crate::client::sample::id(),
            },
        ];
        for request in listeners.into_iter().chain(others) {
            let bytes = encode(&request).expect("in the profile");
            assert!(!request.writes());
            assert_eq!(decode::<GatewayRequest>(&bytes), Ok(request));
        }
    }

    /// Story 7.6 gives the session: a request that shows none is no request.
    #[test]
    fn external_content_is_asked_for_in_a_session_alone() {
        let id = crate::client::sample::id();
        let request = wire::tagged("external_content", wire::record([("id", id.to_cbor())]));
        let refused = GatewayRequest::from_cbor(&request);
        assert!(
            matches!(refused, Err(DecodeError::MissingField { .. })),
            "{refused:?}"
        );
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
        let contents = [false, true].map(|is_cut| {
            GatewayReply::ExternalContent(ExternalContent {
                html: "<p>".to_owned(),
                is_cut,
            })
        });
        for reply in states.chain(contents) {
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
