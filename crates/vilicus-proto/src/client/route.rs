//! The routes of the client API: all that is served under its prefix, in one table for the Gateway, the Core,
//! the clients and the tests.

#[cfg(test)]
use crate::client::shape::{Shape, Shaped};
use crate::client::{ClientJson, InstanceState, to_json};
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

/// One request a client can make.
#[derive(Debug)]
pub struct Route {
    /// How the clients call it.
    pub name: &'static str,
    /// Its method.
    pub method: Method,
    /// Its path, with the prefix of the version.
    pub path: &'static str,
    /// Whether it changes anything. A route of [`Method::Get`] that does, does not compile.
    pub changes_state: bool,
    /// What the Core is asked.
    pub request: fn() -> GatewayRequest,
    /// What the client gets of the reply; `None` for the reply to another request.
    pub answer: fn(&GatewayReply) -> Option<ClientJson>,
    #[cfg(test)]
    pub(super) doc: &'static [&'static str],
    #[cfg(test)]
    pub(super) shape: &'static Shape,
}

/// Declares the table. Each path is given without the prefix, which is added to all.
macro_rules! client_routes {
    ($(
        $(#[doc = $doc:literal])*
        $name:ident {
            method: $method:ident,
            path: $path:literal,
            changes_state: $changes_state:literal,
            asks: $asks:ident,
            answer: $answer:ty,
        }
    )+) => {
        /// Every route of the client API.
        pub const ROUTES: &[Route] = &[$(
            Route {
                name: stringify!($name),
                method: Method::$method,
                path: concat!("/api/v1/", $path),
                changes_state: $changes_state,
                request: || GatewayRequest::$asks,
                answer: |reply| match reply {
                    GatewayReply::$asks(answer) => Some(to_json::<$answer>(answer)),
                    _ => None,
                },
                #[cfg(test)]
                doc: &[$($doc),*],
                #[cfg(test)]
                shape: &<$answer>::SHAPE,
            }
        ),+];
    };
}

client_routes! {
    /// What anybody who reaches the instance may know of it, before a sign-in.
    instance {
        method: Get,
        path: "instance",
        changes_state: false,
        asks: Instance,
        answer: InstanceState,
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

const _: () = assert!(
    every_get_only_reads(ROUTES),
    "a GET route changes something"
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::RequestBody;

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

    /// What a route says of itself is what its request does, and nobody takes the place of another.
    #[test]
    fn a_route_says_what_its_request_does() {
        for route in ROUTES {
            assert_eq!(
                route.changes_state,
                (route.request)().writes(),
                "{}",
                route.path
            );
            let same = |other: &&Route| {
                other.name == route.name
                    || (other.path == route.path && other.method == route.method)
            };
            assert_eq!(ROUTES.iter().filter(same).count(), 1, "{}", route.path);
        }
    }
}
