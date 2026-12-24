//! The errors a client can get (spine conventions, Errors).

use vilicus_types::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};

use crate::client::json::{ClientJson, shaped};
use crate::client::shape::{Field, Shape, Shaped};
use crate::wire::Wire;

/// Declares the errors, each with its code and retry class. The key of its message is `error.` and the code.
macro_rules! client_errors {
    (
        $(#[doc = $doc:literal])*
        $name:ident {
            $(
                $(#[doc = $error_doc:literal])*
                $error:ident: $code:literal, $class:ident;
            )+
        }
    ) => {
        $(#[doc = $doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $(
                $(#[doc = $error_doc])*
                $error,
            )+
        }

        impl $name {
            /// Every error, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$error),+];

            pub(super) const SHAPE: Shape = Shape::Record {
                name: stringify!($name),
                #[cfg(test)]
                doc: &[$($doc),*],
                fields: &[
                    Field {
                        name: "code",
                        #[cfg(test)]
                        doc: &[" It never changes its meaning, so a client may branch on it."],
                        is_optional: false,
                        shape: &Shape::Open(&Shape::Names { name: "ErrorCode", names: &[$($code),+] }),
                    },
                    Field {
                        name: "message_key",
                        #[cfg(test)]
                        doc: &[" The key of the message to show, in the catalogs."],
                        is_optional: false,
                        shape: &Shape::Open(&Shape::Names {
                            name: "ErrorMessageKey",
                            names: &[$(concat!("error.", $code)),+],
                        }),
                    },
                    Field {
                        name: "retry_class",
                        #[cfg(test)]
                        doc: &[" Whether the call may be sent again. One whose outcome is unknown is told to the member, never sent again blindly."],
                        is_optional: false,
                        shape: &Shape::Open(&RetryClass::SHAPE),
                    },
                ],
            };
        }

        impl ClientFacingError for $name {
            fn code(&self) -> ErrorCode {
                match self {
                    $(Self::$error => const { ErrorCode::from_static($code) },)+
                }
            }

            fn message_key(&self) -> MessageKey {
                match self {
                    $(Self::$error => const { MessageKey::from_static(concat!("error.", $code)) },)+
                }
            }

            fn retry_class(&self) -> RetryClass {
                match self {
                    $(Self::$error => RetryClass::$class,)+
                }
            }
        }
    };
}

client_errors! {
    /// Why a request was refused. It has no place for a detail: whoever finds one says it in the log of the host.
    ApiError {
        /// The request names no host, several, or something that is none.
        BadHost: "gateway.bad_host", NotRetryable;
        /// The API has no such path.
        NotFound: "gateway.not_found", NotRetryable;
        /// The path is there, for other methods.
        MethodNotAllowed: "gateway.method_not_allowed", NotRetryable;
        /// The request has a query, and the route takes none.
        QueryRefused: "gateway.query_refused", NotRetryable;
        /// The request has a body, and the route takes none.
        BodyRefused: "gateway.body_refused", NotRetryable;
        /// The route takes a call, and the body is not one: it is absent, no JSON, or not of the type.
        BodyInvalid: "gateway.body_invalid", NotRetryable;
        /// The body holds more than one request to the Core can.
        BodyTooLarge: "gateway.body_too_large", NotRetryable;
        /// The Core does not run, or did not answer. Nothing changed.
        CoreUnavailable: "gateway.core_unavailable", Retryable;
        /// The Core did not answer a request that changes something, or its answer was lost.
        OutcomeUnknown: "gateway.outcome_unknown", UnknownOutcome;
        /// The Gateway and the Core do not understand each other, or the Core has an answer that cannot be sent:
        /// a fault of the installation, which another try does not mend.
        UnexpectedReply: "gateway.unexpected_reply", NotRetryable;
        /// The Core is stopping. Nothing ran.
        Stopping: "core.stopping", Retryable;
        /// The Core has too many requests in progress. Nothing ran.
        Busy: "core.busy", Retryable;
        /// The Core gave itself no answer in time.
        NoAnswer: "core.no_answer", UnknownOutcome;
        /// The answer was too large to be sent.
        Unsendable: "core.unsendable", UnknownOutcome;
        /// The Core does not take this request here. Nothing ran.
        Unsupported: "core.unsupported", NotRetryable;
    }
}

impl ApiError {
    /// The error as a client gets it.
    pub fn to_json(self) -> ClientJson {
        shaped(&self.to_client_error().to_cbor(), &Self::SHAPE)
    }

    /// What a client gets when nobody knows whether its request was served. One that changes nothing has no
    /// outcome to doubt, and may be sent again.
    pub const fn in_doubt(changes_state: bool) -> Self {
        if changes_state {
            Self::OutcomeUnknown
        } else {
            Self::CoreUnavailable
        }
    }

    /// What a client gets for a refusal by the Core of a request that changes something, or not. One that is not
    /// declared, or differs from its declaration, becomes [`Self::UnexpectedReply`], or
    /// [`Self::OutcomeUnknown`] where the request may have had an effect.
    pub fn of_core(refused: &ClientError, changes_state: bool) -> Self {
        if refused.retry_class == RetryClass::UnknownOutcome && !changes_state {
            // An answer that does not fit a frame does not fit the next time either.
            return if *refused == Self::Unsendable.to_client_error() {
                Self::UnexpectedReply
            } else {
                Self::in_doubt(changes_state)
            };
        }
        let declared = Self::ALL
            .iter()
            .find(|error| error.to_client_error() == *refused);
        match (declared, refused.retry_class) {
            (Some(error), _) => *error,
            (None, RetryClass::UnknownOutcome) => Self::OutcomeUnknown,
            (None, RetryClass::Retryable | RetryClass::NotRetryable) => Self::UnexpectedReply,
        }
    }
}
