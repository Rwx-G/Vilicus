//! The routes of the client API: all that is served under its prefix, in one table for the Gateway, the Core,
//! the clients and the tests.

use vilicus_types::CallId;

#[cfg(test)]
use crate::client::shape::{Shape, Shaped};
use crate::client::{ApiError, ClientJson, InstanceState, to_json};
use crate::gateway::{GatewayReply, GatewayRequest};

/// The method of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// It reads.
    Get,
    /// It may change something.
    Post,
}

impl Method {
    /// Its name in HTTP.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// What the Core is asked for a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The request.
    pub request: GatewayRequest,
    /// The id of the call, for a request that may change something and for no other (AD-28).
    pub call_id: Option<CallId>,
}

impl Ask {
    /// One that changes nothing.
    pub const fn read(request: GatewayRequest) -> Self {
        Self {
            request,
            call_id: None,
        }
    }
}

/// One request a client can make.
#[derive(Debug)]
pub struct Route {
    /// How the clients call it.
    pub name: &'static str,
    /// Its method.
    pub method: Method,
    /// Its path, with the prefix of the version.
    pub path: &'static str,
    /// Whether it may change anything, which is whether it takes a [`Call`](super::Call). A route of
    /// [`Method::Get`] that does, does not compile.
    pub changes_state: bool,
    /// What the Core is asked for a request with this body, or with none.
    pub ask: fn(Option<&[u8]>) -> Result<Ask, ApiError>,
    /// What the client gets of the reply; `None` for the reply to another request.
    pub answer: fn(&GatewayReply) -> Option<ClientJson>,
    #[cfg(test)]
    pub(super) doc: &'static [&'static str],
    /// The shape of the call, for a route that takes one.
    #[cfg(test)]
    pub(super) call: Option<&'static Shape>,
    /// A call that a client may send, for a route that takes one.
    #[cfg(test)]
    pub(super) sample: Option<fn() -> ClientJson>,
    /// The shape of the answer.
    #[cfg(test)]
    pub(super) shape: &'static Shape,
}

/// What differs between a route that `reads` and one that `changes`: a route is one or the other.
macro_rules! of_route {
    (changes_state reads $request:expr) => {
        false
    };
    (changes_state changes $body:ty => $request:expr) => {
        true
    };
    (ask reads $request:expr) => {
        |body| match body {
            None => Ok(Ask::read($request)),
            Some(_) => Err(ApiError::BodyRefused),
        }
    };
    (ask changes $body:ty => $request:expr) => {
        |body| {
            let call = body.and_then(|body| $crate::client::from_json::<Call<$body>>(body).ok());
            let Call { call_id, body } = call.ok_or(ApiError::BodyInvalid)?;
            Ok(Ask {
                request: ($request)(body),
                call_id: Some(call_id),
            })
        }
    };
    (call reads $request:expr) => {
        None
    };
    (call changes $body:ty => $request:expr) => {
        Some(&<Call<$body>>::SHAPE)
    };
    (sample reads $request:expr) => {
        None
    };
    (sample changes $body:ty => $sample:expr) => {
        Some(|| {
            let call_id = $crate::client::sample::call_id();
            to_json::<Call<$body>>(&Call {
                call_id,
                body: $sample,
            })
        })
    };
}

/// Declares a table. Each path is given without the prefix, which is added to all. A route `reads:` a request of
/// the Core, or `changes:` something with a body, given as its type and what makes the request of it: it is then
/// sent as a [`Call`](super::Call). Such a route also has a `sample:` of its body, which the tests alone compile:
/// they make its request, and look whether it writes.
macro_rules! client_routes {
    ($(#[$attribute:meta])* $table:ident: $(
        $(#[doc = $doc:literal])*
        $name:ident {
            method: $method:ident,
            path: $path:literal,
            $(reads: $read:expr,)?
            $(changes: $body:ty => $change:expr, sample: $sample:expr,)?
            answer: $reply:ident($answer:ty),
        }
    )+) => {
        $(#[$attribute])*
        pub const $table: &[Route] = &[$(
            Route {
                name: stringify!($name),
                method: Method::$method,
                path: concat!("/api/v1/", $path),
                changes_state: of_route!(changes_state $(reads $read)? $(changes $body => $change)?),
                ask: of_route!(ask $(reads $read)? $(changes $body => $change)?),
                answer: |reply| match reply {
                    GatewayReply::$reply(answer) => Some(to_json::<$answer>(answer)),
                    _ => None,
                },
                #[cfg(test)]
                doc: &[$($doc),*],
                #[cfg(test)]
                call: of_route!(call $(reads $read)? $(changes $body => $change)?),
                #[cfg(test)]
                sample: of_route!(sample $(reads $read)? $(changes $body => $sample)?),
                #[cfg(test)]
                shape: &<$answer>::SHAPE,
            }
        ),+];

        const _: () = assert!(every_get_only_reads($table), "a GET route changes something");
    };
}

client_routes! {
    /// Every route of the client API.
    ROUTES:

    /// What anybody who reaches the instance may know of it, before a sign-in.
    instance {
        method: Get,
        path: "instance",
        reads: GatewayRequest::Instance,
        answer: Instance(InstanceState),
    }
}

/// Whether each route that changes something has a method that may (Story 7.2, AC4).
const fn every_get_only_reads(routes: &[Route]) -> bool {
    let mut index = 0;
    while index < routes.len() {
        if matches!(routes[index].method, Method::Get) && routes[index].changes_state {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::client::Call;
    use crate::client::sample::Nested;
    use crate::message::RequestBody;

    // The Core takes nothing that changes something yet, so the request of the second is none.
    client_routes! {
        /// A table with a route of each kind.
        SAMPLE_ROUTES:

        /// It reads.
        look {
            method: Get,
            path: "sample",
            reads: GatewayRequest::Instance,
            answer: Instance(InstanceState),
        }

        /// It changes something.
        change {
            method: Post,
            path: "sample",
            changes: Nested => |_| GatewayRequest::Instance,
            sample: Nested { flag: true },
            answer: Instance(InstanceState),
        }
    }

    const CALL: &str = r#"{"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"flag":true}}"#;

    #[test]
    fn a_get_that_changes_something_is_found() {
        let route = |method, changes_state| Route {
            method,
            changes_state,
            ..ROUTES[0]
        };
        assert!(every_get_only_reads(&[]));
        let sound = [
            route(Method::Get, false),
            route(Method::Post, true),
            route(Method::Post, false),
        ];
        assert!(every_get_only_reads(&sound));
        assert!(!every_get_only_reads(&[
            route(Method::Post, true),
            route(Method::Get, true)
        ]));
    }

    /// AD-28: a route that may change something takes a call and nothing else, and passes on its id; one that
    /// reads takes no body.
    #[test]
    fn a_call_id_is_asked_of_what_changes_something_and_of_nothing_else() {
        let [look, change] = SAMPLE_ROUTES else {
            panic!("two routes");
        };
        assert_eq!((look.ask)(None), Ok(Ask::read(GatewayRequest::Instance)));
        for body in ["", CALL] {
            assert_eq!(
                (look.ask)(Some(body.as_bytes())),
                Err(ApiError::BodyRefused)
            );
        }
        let ask = (change.ask)(Some(CALL.as_bytes())).expect("a call");
        let id = CallId::parse("5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a").expect("a call id");
        assert_eq!(ask.call_id, Some(id));
        assert_eq!((change.ask)(None), Err(ApiError::BodyInvalid));
        for body in ["", r#"{"flag":true}"#, r#"{"body":{"flag":true}}"#] {
            let refused = (change.ask)(Some(body.as_bytes()));
            assert_eq!(refused, Err(ApiError::BodyInvalid), "{body}");
        }
    }

    /// Whether the request of `route` writes as the route says. The Gateway sends no other to the Core.
    fn is_true_of_its_request(route: &Route) -> bool {
        let sample = route.sample.map(|sample| sample());
        let ask = (route.ask)(sample.as_ref().map(|call| call.as_str().as_bytes()));
        ask.expect("its own sample").request.writes() == route.changes_state
    }

    /// What a route says of itself is what its request does, and nobody takes the place of another.
    #[test]
    fn a_route_says_what_its_request_does() {
        let of_samples: Vec<bool> = SAMPLE_ROUTES.iter().map(is_true_of_its_request).collect();
        // The request of the second one reads, though the route says that it changes something.
        assert_eq!(of_samples, [true, false]);
        for route in ROUTES {
            assert!(is_true_of_its_request(route), "{}", route.path);
            let same = |other: &&Route| {
                other.name == route.name
                    || (other.path == route.path && other.method == route.method)
            };
            assert_eq!(ROUTES.iter().filter(same).count(), 1, "{}", route.path);
        }
    }
}
