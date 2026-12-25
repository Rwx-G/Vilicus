//! What the Gateway asks of the Core over its peer socket, and what the Core answers (spine AD-14, AD-55;
//! Story 7.1). A story that adds a route to [`crate::client::ROUTES`] adds its request here.
//!
//! The Gateway decides nothing for the household: it learns here which connections it may take, and
//! relays the rest.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use vilicus_types::{Id, InstanceName};

use crate::client::{
    InstanceState, Login, LoginChallenge, LogoutScope, SessionState, SetupCode, SetupState, StepUp,
    StepUpResult,
};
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
    /// How far the setup is for the browser that shows this session of the setup, or none. It is no use of the
    /// session.
    Setup(Option<SessionSecret>),
    /// A setup code, which opens a session of the setup (Story 8.2).
    OpenSetup(SetupCode),
    /// A challenge for a login. The Core keeps nothing of it.
    LoginChallenge,
    /// A login, which opens a session.
    Login(Login),
    /// Who is logged in. It is no use of the session: its end does not move.
    Session(SessionSecret),
    /// A logout.
    Logout {
        /// The session it is asked in.
        session: SessionSecret,
        /// What it ends.
        scope: LogoutScope,
    },
    /// The confirmation of a request of the session.
    StepUp {
        /// The session it is given in.
        session: SessionSecret,
        /// What was given.
        step_up: StepUp,
    },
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
            Self::Listeners { .. }
            | Self::Instance
            | Self::Setup(_)
            | Self::LoginChallenge
            | Self::Session(_)
            | Self::ExternalContent { .. } => false,
            Self::OpenSetup(_) | Self::Login(_) | Self::Logout { .. } | Self::StepUp { .. } => true,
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
            Self::Setup(session) => {
                let session = session.as_ref().map(|shown| ("session", shown.to_cbor()));
                wire::tagged("setup", wire::record(session))
            }
            Self::OpenSetup(code) => wire::tagged("open_setup", code.to_cbor()),
            Self::LoginChallenge => Cbor::from("login_challenge"),
            Self::Login(login) => wire::tagged("login", login.to_cbor()),
            Self::Session(session) => wire::tagged("session", session.to_cbor()),
            Self::Logout { session, scope } => wire::tagged(
                "logout",
                wire::record([("session", session.to_cbor()), ("scope", scope.to_cbor())]),
            ),
            Self::StepUp { session, step_up } => wire::tagged(
                "step_up",
                wire::record([
                    ("session", session.to_cbor()),
                    ("step_up", step_up.to_cbor()),
                ]),
            ),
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
            "setup" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let session = fields.optional("session")?;
                fields.finish().map(|()| Self::Setup(session))
            }
            "open_setup" => SetupCode::from_cbor(read.payload(TYPE)?).map(Self::OpenSetup),
            "login_challenge" => read.no_payload(TYPE).map(|()| Self::LoginChallenge),
            "login" => Login::from_cbor(read.payload(TYPE)?).map(Self::Login),
            "session" => SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::Session),
            "logout" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::Logout {
                    session: fields.required("session")?,
                    scope: fields.required("scope")?,
                };
                fields.finish().map(|()| request)
            }
            "step_up" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::StepUp {
                    session: fields.required("session")?,
                    step_up: fields.required("step_up")?,
                };
                fields.finish().map(|()| request)
            }
            "external_content" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ExternalContent {
                    session: fields.required("session")?,
                    id: fields.required("id")?,
                };
                fields.finish().map(|()| request)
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

impl ListenerAddress {
    /// What a browser opens there.
    pub fn to_url(&self) -> String {
        format!("https://{}/", SocketAddr::from((self.address, self.port)))
    }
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
    /// To [`GatewayRequest::Setup`].
    Setup(SetupState),
    /// To [`GatewayRequest::OpenSetup`]: the setup is open for this browser.
    SetupOpened(NewSetupSession),
    /// To [`GatewayRequest::LoginChallenge`].
    LoginChallenge(LoginChallenge),
    /// To [`GatewayRequest::Login`]: the session is open.
    LoggedIn(NewSession),
    /// To [`GatewayRequest::Session`].
    Session(SessionState),
    /// To [`GatewayRequest::Logout`]: the session it was asked in is no more, whether it ended now or before.
    LoggedOut(LogoutScope),
    /// To [`GatewayRequest::StepUp`].
    StepUp(StepUpResult),
    /// To [`GatewayRequest::ExternalContent`].
    ExternalContent(ExternalContent),
}

/// A session that was just opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSession {
    /// What the browser shows from now on, in a cookie and nowhere else: the answer to the client is
    /// [`Self::state`].
    pub secret: SessionSecret,
    /// Who logged in.
    pub state: SessionState,
}

impl Wire for NewSession {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewSession")?;
        let session = Self {
            secret: fields.required("secret")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(session)
    }
}

/// A session of the setup that was just opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSetupSession {
    /// What the browser shows from now on, in a cookie of its own: it is no session of a member, and the Core takes
    /// neither for the other.
    pub secret: SessionSecret,
    /// How far the setup is.
    pub state: SetupState,
}

impl Wire for NewSetupSession {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewSetupSession")?;
        let session = Self {
            secret: fields.required("secret")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(session)
    }
}

/// What an answer changes in the session the browser holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionChange<'a> {
    /// Nothing.
    None,
    /// The browser holds this one from now on.
    Opens(&'a SessionSecret),
    /// The browser holds this one of the setup from now on.
    OpensSetup(&'a SessionSecret),
    /// The browser holds none any more.
    Ends,
}

impl GatewayReply {
    /// What the browser that gets this holds from now on.
    pub const fn session_change(&self) -> SessionChange<'_> {
        match self {
            Self::LoggedIn(session) => SessionChange::Opens(&session.secret),
            Self::SetupOpened(session) => SessionChange::OpensSetup(&session.secret),
            Self::LoggedOut(_) => SessionChange::Ends,
            Self::Listeners(_)
            | Self::Instance(_)
            | Self::Setup(_)
            | Self::LoginChallenge(_)
            | Self::Session(_)
            | Self::StepUp(_)
            | Self::ExternalContent(_) => SessionChange::None,
        }
    }
}

impl Wire for GatewayReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners(state) => wire::tagged("listeners", state.to_cbor()),
            Self::Instance(state) => wire::tagged("instance", state.to_cbor()),
            Self::Setup(state) => wire::tagged("setup", state.to_cbor()),
            Self::SetupOpened(session) => wire::tagged("setup_opened", session.to_cbor()),
            Self::LoginChallenge(given) => wire::tagged("login_challenge", given.to_cbor()),
            Self::LoggedIn(session) => wire::tagged("logged_in", session.to_cbor()),
            Self::Session(state) => wire::tagged("session", state.to_cbor()),
            Self::LoggedOut(scope) => wire::tagged("logged_out", scope.to_cbor()),
            Self::StepUp(result) => wire::tagged("step_up", result.to_cbor()),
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
            "setup" => SetupState::from_cbor(payload).map(Self::Setup),
            "setup_opened" => NewSetupSession::from_cbor(payload).map(Self::SetupOpened),
            "login_challenge" => LoginChallenge::from_cbor(payload).map(Self::LoginChallenge),
            "logged_in" => NewSession::from_cbor(payload).map(Self::LoggedIn),
            "session" => SessionState::from_cbor(payload).map(Self::Session),
            "logged_out" => LogoutScope::from_cbor(payload).map(Self::LoggedOut),
            "step_up" => StepUpResult::from_cbor(payload).map(Self::StepUp),
            "external_content" => ExternalContent::from_cbor(payload).map(Self::ExternalContent),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Content from outside the household as its record holds it, such as the body of a message: whoever wrote it may
/// mean harm. The Gateway alone reads it as HTML, since the Core reads none (D182).
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalContent {
    /// The member whose session asked, for the Gateway to give each a share of what such answers take.
    pub member: Id,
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
            ("member", self.member.to_cbor()),
            ("html", self.html.to_cbor()),
            ("is_cut", self.is_cut.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ExternalContent")?;
        let content = Self {
            member: fields.required("member")?,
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
    /// What the instance is called, which decides for what host a request may be (Story 7.6, AC10).
    pub naming: Naming,
}

/// What an instance is called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Naming {
    /// The Core cannot read it now. It is not to be taken for an instance without a name.
    Unread,
    /// It has no name yet.
    Unnamed,
    /// Its name.
    Named(InstanceName),
}

impl Wire for Naming {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Unread => Cbor::from("unread"),
            Self::Unnamed => Cbor::from("unnamed"),
            Self::Named(name) => wire::tagged("named", Cbor::from(name.as_str())),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "Naming";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "unread" => read.no_payload(TYPE).map(|()| Self::Unread),
            "unnamed" => read.no_payload(TYPE).map(|()| Self::Unnamed),
            "named" => InstanceName::new(&String::from_cbor(read.payload(TYPE)?)?)
                .map(Self::Named)
                .ok_or(DecodeError::Invalid {
                    type_name: TYPE,
                    reason: "it is no name of an instance",
                }),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

impl Wire for ListenerState {
    fn to_cbor(&self) -> Cbor {
        let temporary = self.temporary.as_ref();
        wire::record(
            [
                ("bootstrap_complete", self.bootstrap_complete.to_cbor()),
                ("naming", self.naming.to_cbor()),
            ]
            .into_iter()
            .chain(temporary.map(|made| ("temporary", made.to_cbor()))),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ListenerState")?;
        let state = Self {
            naming: fields.required("naming")?,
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
    use crate::client::sample;
    use crate::wire::{ByteString, decode, encode};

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

    fn secret() -> SessionSecret {
        SessionSecret::from_bytes([0xc9; crate::session::SESSION_SECRET_LEN])
    }

    #[test]
    fn every_request_round_trips_and_says_whether_it_writes() {
        let listeners = [0, 1, 2, MAX_SETUP_ADDRESSES].map(|count| GatewayRequest::Listeners {
            setup: addresses(count),
        });
        let others = [
            GatewayRequest::Instance,
            GatewayRequest::Setup(None),
            GatewayRequest::Setup(Some(secret())),
            GatewayRequest::OpenSetup(sample::setup_code()),
            GatewayRequest::LoginChallenge,
            GatewayRequest::Login(sample::login()),
            GatewayRequest::Session(secret()),
            GatewayRequest::Logout {
                session: secret(),
                scope: LogoutScope::ThisSession,
            },
            GatewayRequest::StepUp {
                session: secret(),
                step_up: sample::step_up(),
            },
            GatewayRequest::ExternalContent {
                session: crate::client::sample::session(),
                id: crate::client::sample::id(),
            },
        ];
        for request in listeners.into_iter().chain(others) {
            let bytes = encode(&request).expect("in the profile");
            let writes = match request {
                GatewayRequest::Listeners { .. }
                | GatewayRequest::Instance
                | GatewayRequest::Setup(_)
                | GatewayRequest::LoginChallenge
                | GatewayRequest::Session(_)
                | GatewayRequest::ExternalContent { .. } => false,
                GatewayRequest::OpenSetup(_)
                | GatewayRequest::Login(_)
                | GatewayRequest::Logout { .. }
                | GatewayRequest::StepUp { .. } => true,
            };
            assert_eq!(request.writes(), writes);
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

    fn replies() -> Vec<GatewayReply> {
        let name = InstanceName::new("home.example.org").expect("a name");
        let namings = [Naming::Unread, Naming::Unnamed, Naming::Named(name)];
        let mut replies: Vec<GatewayReply> = [None, Some(temporary())]
            .into_iter()
            .flat_map(|temporary| {
                namings.clone().map(|naming| ListenerState {
                    bootstrap_complete: naming == Naming::Unnamed,
                    temporary: temporary.clone(),
                    naming,
                })
            })
            .map(GatewayReply::Listeners)
            .collect();
        let state = SessionState {
            member: sample::member(),
        };
        replies.extend([
            GatewayReply::Instance(InstanceState {
                bootstrap_complete: true,
            }),
            GatewayReply::Setup(SetupState::CodeNeeded),
            GatewayReply::SetupOpened(NewSetupSession {
                secret: secret(),
                state: SetupState::Open,
            }),
            GatewayReply::LoginChallenge(LoginChallenge {
                token: ByteString(vec![1; 24]),
                challenge: ByteString(vec![2; 32]),
                rp_id: "home.example.org".into(),
                timeout_seconds: 300,
            }),
            GatewayReply::LoggedIn(NewSession {
                secret: secret(),
                state: state.clone(),
            }),
            GatewayReply::Session(state),
            GatewayReply::LoggedOut(LogoutScope::ThisSession),
            GatewayReply::StepUp(StepUpResult::Done),
        ]);
        replies.extend([false, true].map(|is_cut| {
            GatewayReply::ExternalContent(ExternalContent {
                member: crate::client::sample::member(),
                html: "<p>".to_owned(),
                is_cut,
            })
        }));
        replies
    }

    #[test]
    fn every_reply_round_trips() {
        for reply in replies() {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<GatewayReply>(&bytes), Ok(reply));
        }
    }

    /// The browser is given a session by a login alone, that of the setup by the setup code alone, loses it by a logout alone, and the answer to the client
    /// has nothing of it.
    #[test]
    fn a_session_is_in_no_answer_to_a_client() {
        for reply in replies() {
            let expected = match reply {
                GatewayReply::LoggedIn(_) => SessionChange::Opens(&secret()),
                GatewayReply::SetupOpened(_) => SessionChange::OpensSetup(&secret()),
                GatewayReply::LoggedOut(_) => SessionChange::Ends,
                _ => SessionChange::None,
            };
            assert_eq!(reply.session_change(), expected);
            let links_of = |content: &ExternalContent| crate::client::ExternalLinks {
                links: Vec::new(),
                is_whole: !content.is_cut,
                has_all_links: true,
                has_frame: true,
            };
            for route in crate::client::ROUTES {
                let told = (route.answer)(&reply, &links_of).map(|told| told.as_str().to_owned());
                assert!(!told.unwrap_or_default().contains(&secret().to_text()));
            }
        }
    }

    #[test]
    fn a_name_that_is_none_of_an_instance_is_refused() {
        for name in ["", "localhost", "10.0.0.10", "Home.example.org"] {
            let value = wire::tagged("named", Cbor::from(name));
            assert!(Naming::from_cbor(&value).is_err(), "{name}");
        }
    }

    #[test]
    fn the_private_key_is_not_in_the_debug_form() {
        let shown = format!("{:?}", temporary());
        assert!(shown.contains("certificate: [48, 1]"), "{shown}");
        assert!(!shown.contains("201") && !shown.contains("175"), "{shown}");
    }
}
