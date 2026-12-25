//! What a device signs of a request of a session (AD-21, D184; Story 7.7), as it goes to the Core: the request as it
//! came, beside the one the Gateway makes of it. The Gateway cannot tell whether a signature is good: it has no key,
//! and no session. It refuses what has none, before it reads a body.

use hyper::header::{HeaderMap, HeaderName};
use hyper::http::request::Parts;
use vilicus_proto::client::ApiError;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::signed::{
    COUNTER_HEADER, RequestSignature, SIGNATURE_HEADER, SignedRequest, read_counter,
};

use crate::cookie;

/// Who a request says it is from.
pub(crate) struct Shown {
    session: SessionSecret,
    counter: u64,
    signature: RequestSignature,
}

/// The one text of the header `name`.
fn text_of(headers: &HeaderMap, name: &'static str) -> Option<String> {
    let mut texts = headers.get_all(HeaderName::from_static(name)).iter();
    let (Some(text), None) = (texts.next(), texts.next()) else {
        return None;
    };
    text.to_str().ok().map(str::to_owned)
}

/// What the head of a request of a session shows, or why it is none.
pub(crate) fn shown(headers: &HeaderMap) -> Result<Shown, ApiError> {
    let session = cookie::session(headers).ok_or(ApiError::SessionEnded)?;
    let counter = text_of(headers, COUNTER_HEADER).and_then(|text| read_counter(&text));
    let signature = text_of(headers, SIGNATURE_HEADER);
    let signature = signature.and_then(|text| RequestSignature::from_text(&text));
    let (Some(counter), Some(signature)) = (counter, signature) else {
        return Err(ApiError::RequestUnsigned);
    };
    Ok(Shown {
        session,
        counter,
        signature,
    })
}

impl Shown {
    /// The request with this `head` and this body, as it came.
    pub(crate) fn of(self, head: &Parts, body: Option<&[u8]>) -> SignedRequest {
        let path = head.uri.path_and_query().map_or("", |path| path.as_str());
        SignedRequest {
            session: self.session,
            counter: self.counter,
            signature: self.signature,
            method: head.method.as_str().as_bytes().to_vec(),
            path: path.as_bytes().to_vec(),
            body: body.unwrap_or_default().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use hyper::header::{COOKIE, HeaderValue};

    use super::*;
    use crate::test_support::{SIGNED, session_cookie};

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            let value = HeaderValue::from_str(value).expect("a value");
            headers.append(HeaderName::from_static(name), value);
        }
        headers
    }

    #[test]
    fn a_request_shows_one_counter_and_one_signature() {
        let cookie = session_cookie();
        let mut whole = headers(&SIGNED);
        whole.append(COOKIE, HeaderValue::from_str(&cookie).expect("a value"));
        assert!(shown(&whole).is_ok());
        let unsigned = |headers: &HeaderMap| {
            assert_eq!(
                shown(headers).err(),
                Some(ApiError::RequestUnsigned),
                "{headers:?}"
            );
        };
        for (name, value) in SIGNED {
            let mut without = whole.clone();
            without.remove(name);
            unsigned(&without);
            let mut twice = whole.clone();
            twice.append(name, HeaderValue::from_static(value));
            unsigned(&twice);
            for other in ["", " 1", "a", &format!("{value}=")] {
                let mut wrong = whole.clone();
                wrong.insert(name, HeaderValue::from_str(other).expect("a value"));
                unsigned(&wrong);
            }
        }
        whole.remove(COOKIE);
        assert_eq!(shown(&whole).err(), Some(ApiError::SessionEnded));
    }

    /// AC2: the Core gets what was signed, the query with it, and not what a route makes of it.
    #[test]
    fn the_request_goes_on_as_it_came() {
        let mut whole = headers(&SIGNED);
        let cookie = HeaderValue::from_str(&session_cookie()).expect("a value");
        whole.append(COOKIE, cookie);
        let request = hyper::Request::post("/a//b/?c=%C3%A9&d").body(());
        let (head, ()) = request.expect("a request").into_parts();
        let shown = shown(&whole).unwrap_or_else(|error| panic!("{error:?}"));
        let signed = shown.of(&head, Some(b" {}"));
        assert_eq!(signed.method, b"POST");
        assert_eq!(signed.path, b"/a//b/?c=%C3%A9&d");
        assert_eq!(signed.body, b" {}");
    }
}
