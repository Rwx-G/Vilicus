//! Where the Gateway listens, as root says it at the host's CLI (PRD FR-6, D137; Story 11.2). The CLI writes the socket
//! units, which are root's; the Core decides whether it may, records it and tells every adult.

use std::net::IpAddr;

use vilicus_types::{InterfaceName, is_private_address, is_shared_address};

use crate::gateway::{MAX_SETUP_ADDRESSES, Octets};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The address of this host on the one overlay network that root named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayAddress {
    interface: InterfaceName,
    address: IpAddr,
}

impl OverlayAddress {
    /// `address` on `interface`; `None` unless it is of the shared address space. Any other address of an overlay
    /// network is private already, or public.
    pub fn new(interface: InterfaceName, address: IpAddr) -> Option<Self> {
        is_shared_address(address).then_some(Self { interface, address })
    }

    /// The interface.
    pub fn interface(&self) -> &InterfaceName {
        &self.interface
    }

    /// The address.
    pub fn address(&self) -> IpAddr {
        self.address
    }
}

impl Wire for OverlayAddress {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("interface", self.interface.to_cbor()),
            ("address", Octets(self.address).to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "OverlayAddress";
        let mut fields = Fields::open(value, TYPE)?;
        let interface = fields.required("interface")?;
        let Octets(address) = fields.required("address")?;
        fields.finish()?;
        Self::new(interface, address).ok_or(DecodeError::Invalid {
            type_name: TYPE,
            reason: "it is not of the shared address space",
        })
    }
}

/// Where the Gateway is to listen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposure {
    /// On these addresses of the host, at most [`MAX_SETUP_ADDRESSES`]. With none, on every private address that the
    /// host has each time Vilicus starts, which is how it is before root said anything.
    pub addresses: Vec<IpAddr>,
    /// And on this one, for who comes through its interface.
    pub overlay: Option<OverlayAddress>,
}

impl Exposure {
    /// The addresses that are not private, for which root has to acknowledge that they are public. One of the shared
    /// address space is among them: it is private on the interface of [`Self::overlay`] alone. So is the one that stands
    /// for every address of the host.
    pub fn public(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let addresses = self.addresses.iter().copied();
        addresses.filter(|address| !is_private_address(*address))
    }
}

impl Wire for Exposure {
    fn to_cbor(&self) -> Cbor {
        let addresses = self.addresses.iter().copied().map(Octets);
        let addresses = addresses.collect::<Vec<_>>().to_cbor();
        let overlay = self.overlay.as_ref();
        let overlay = overlay.map(|overlay| ("overlay", overlay.to_cbor()));
        wire::record([("addresses", addresses)].into_iter().chain(overlay))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "Exposure";
        let mut fields = Fields::open(value, TYPE)?;
        let addresses: Vec<Octets> = fields.required("addresses")?;
        let overlay = fields.optional("overlay")?;
        fields.finish()?;
        if addresses.len() > MAX_SETUP_ADDRESSES {
            return Err(DecodeError::Invalid {
                type_name: TYPE,
                reason: "it has more addresses than the Gateway serves",
            });
        }
        let addresses = addresses.into_iter().map(|Octets(address)| address);
        Ok(Self {
            addresses: addresses.collect(),
            overlay,
        })
    }
}

/// How a change of where the Gateway listens ended, when it is not the Core that refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenEnd {
    /// The host cannot, and nothing was begun.
    Refused,
    /// The Gateway listens as root said, and nowhere else.
    Held,
    /// It did not hold, and the setting from before is in its place again.
    PutBack,
    /// Neither is so, or it could not be looked at.
    InDoubt,
}

impl ListenEnd {
    /// All of them.
    pub const ALL: [Self; 4] = [Self::Refused, Self::Held, Self::PutBack, Self::InDoubt];

    const fn name(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Held => "held",
            Self::PutBack => "put_back",
            Self::InDoubt => "in_doubt",
        }
    }
}

impl Wire for ListenEnd {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(self.name())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "ListenEnd";
        let read = wire::variant(value, TYPE)?;
        let end = Self::ALL.into_iter().find(|end| end.name() == read.name);
        let end = end.ok_or_else(|| read.unknown(TYPE))?;
        read.no_payload(TYPE).map(|()| end)
    }
}

/// Where the Gateway listens, by what the kernel has open for it and never by what was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listening {
    /// An address of it is public ([`Exposure::public`]).
    pub is_public: bool,
    /// It is reached through an overlay network too.
    pub has_overlay: bool,
}

impl Wire for Listening {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("is_public", self.is_public.to_cbor()),
            ("has_overlay", self.has_overlay.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Listening")?;
        let listening = Self {
            is_public: fields.required("is_public")?,
            has_overlay: fields.required("has_overlay")?,
        };
        fields.finish()?;
        Ok(listening)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};

    fn ip(address: &str) -> IpAddr {
        address.parse().expect("an address")
    }

    fn overlay(address: &str) -> Option<OverlayAddress> {
        let interface = InterfaceName::new("tailscale0").expect("a name");
        OverlayAddress::new(interface, ip(address))
    }

    #[test]
    fn an_exposure_round_trips() {
        for overlay in [None, overlay("100.64.0.7")] {
            for addresses in [vec![], vec![ip("192.168.1.10"), ip("2001:db8::10")]] {
                let exposure = Exposure {
                    addresses,
                    overlay: overlay.clone(),
                };
                let bytes = encode(&exposure).expect("in the profile");
                assert_eq!(decode(&bytes), Ok(exposure));
            }
        }
        for end in ListenEnd::ALL {
            let bytes = encode(&end).expect("in the profile");
            assert_eq!(decode(&bytes), Ok(end));
        }
        for (is_public, has_overlay) in [(false, true), (true, false)] {
            let listening = Listening {
                is_public,
                has_overlay,
            };
            let bytes = encode(&listening).expect("in the profile");
            assert_eq!(decode(&bytes), Ok(listening));
        }
    }

    /// AC2 and AC5: what root has to acknowledge.
    #[test]
    fn whatever_is_not_private_is_public() {
        for (address, is_public) in [
            ("127.0.0.1", false),
            ("10.0.0.10", false),
            ("fd00::10", false),
            ("169.254.1.1", false),
            ("198.51.100.7", true),
            ("2001:db8::10", true),
            ("0.0.0.0", true),
            ("::", true),
            ("100.64.0.7", true),
            ("::ffff:198.51.100.7", true),
        ] {
            let exposure = Exposure {
                addresses: vec![ip("192.168.1.10"), ip(address)],
                // It makes no address of the list private.
                overlay: overlay("100.64.0.7"),
            };
            let public: Vec<IpAddr> = exposure.public().collect();
            let expected: Vec<IpAddr> = is_public.then(|| ip(address)).into_iter().collect();
            assert_eq!(public, expected, "{address}");
        }
    }

    #[test]
    fn an_overlay_has_an_address_of_the_shared_space() {
        for address in [
            "100.63.255.255",
            "100.128.0.0",
            "10.0.0.10",
            "198.51.100.7",
            "fd00::10",
        ] {
            assert_eq!(overlay(address), None, "{address}");
            let mut of_wire = overlay("100.64.0.7").expect("one");
            of_wire.address = ip(address);
            assert!(OverlayAddress::from_cbor(&of_wire.to_cbor()).is_err());
        }
    }

    #[test]
    fn an_exposure_has_no_more_addresses_than_the_gateway_serves() {
        let of = |count| Exposure {
            addresses: vec![ip("10.0.0.10"); count],
            overlay: None,
        };
        assert!(Exposure::from_cbor(&of(MAX_SETUP_ADDRESSES).to_cbor()).is_ok());
        assert!(Exposure::from_cbor(&of(MAX_SETUP_ADDRESSES + 1).to_cbor()).is_err());
    }
}
