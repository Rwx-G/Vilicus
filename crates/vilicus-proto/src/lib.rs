//! Wire and client API types of Vilicus, CBOR framing and the canonical encoding of anything
//! hashed or signed.
//!
//! Every process that talks to the Core over its Unix sockets goes through these types, and the
//! error enums of each crate boundary live here (`doc/architecture-spine.md`, AD-12, AD-13,
//! AD-14 and Consistency Conventions). It holds no key and computes no hash: the Core hashes the
//! [`CanonicalBytes`] of this crate through `vilicus-crypto` (AD-3).
//!
//! - [`value`]: the values canonical CBOR can hold, and no other.
//! - [`profile`]: the D130 profile over `minicbor`, the only decoder and encoder of canonical CBOR.
//! - [`wire`]: the closed-type check, and the [`Wire`] mapping every type implements, by hand but for those of [`client`].
//! - [`frame`]: length-prefixed frames with a maximum per socket kind.
//! - [`message`]: `Hello`, version negotiation, requests, responses, `Cancel` and `Ping`.
//! - [`admin`]: the commands of the host's CLI.
//! - [`secret`]: the frame that carries a passphrase.
//! - [`egress`]: what the Core tells the egress proxy.
//! - [`gateway`]: what the Gateway asks the Core.
//! - [`exposure`]: where the Gateway listens, as root says it.
//! - [`client`]: the client API, its JSON and its routes.
//! - [`audit`]: the entries of the audit log, and what its writer is asked.
//! - [`audit_sink`]: what the remote audit sink is sent.
//! - [`mcp`]: what an AI process asks the Core, in JSON.
//! - [`pairing`]: the code that pairs a further browser, and the number of its key.
//! - [`plugin`]: what a plugin asks the Core.
//! - [`plugin_state`]: what a plugin asks of its own state store.
//! - [`capability_token`]: what either shows with each request.
//! - [`session`]: the secret of a web session.
//! - [`signed`]: what a paired device signs.
//! - [`step_up`]: the request a member confirms.
//! - [`webauthn`]: what a browser hands back from a passkey ceremony.
//! - [`canonical`]: the bytes that are hashed or signed.
//! - [`swap`]: what root acknowledged of the swap of the host.
//!
//! ```
//! use vilicus_proto::{SocketKind, frame};
//! use vilicus_proto::message::{Hello, HelloReply, first_frame, negotiate};
//!
//! let hello = Hello {
//!     protocol: "vilicus.peer".to_owned(),
//!     versions: vec![1],
//!     unit: "vilicus-gateway.service".to_owned(),
//!     build: "0.0.0".to_owned(),
//! };
//! let mut socket = Vec::new();
//! frame::write_message(&mut socket, SocketKind::Control, &hello).unwrap();
//! let received = frame::read_frame(&mut socket.as_slice(), SocketKind::Control).unwrap();
//! let hello = first_frame(&received, SocketKind::Control).unwrap();
//! assert_eq!(negotiate(&hello, "vilicus.peer", &[1]), HelloReply::Accepted(1));
//! ```

pub mod admin;
pub mod audit;
pub mod audit_sink;
pub mod canonical;
pub mod capability_token;
pub mod changes;
pub mod client;
pub mod egress;
pub mod exposure;
pub mod frame;
pub mod gateway;
pub mod health;
pub mod mcp;
pub mod message;
pub mod one_time_token;
pub mod pairing;
pub mod plugin;
pub mod plugin_state;
pub mod profile;
pub mod secret;
pub mod session;
pub mod signed;
pub mod step_up;
pub mod swap;
pub mod value;
mod vocabulary;
pub mod webauthn;
pub mod wire;

pub use canonical::CanonicalBytes;
pub use frame::{FrameError, SocketKind};
pub use value::Cbor;
pub use wire::{DecodeError, Wire};
