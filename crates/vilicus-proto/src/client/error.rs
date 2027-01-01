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
        /// The request is for another host than this instance.
        OtherHost: "gateway.other_host", NotRetryable;
        /// The request was made by a page of another site, or does not say which page made it.
        CrossSite: "gateway.cross_site", NotRetryable;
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
        /// The body does not say that it is JSON.
        BodyNotJson: "gateway.body_not_json", NotRetryable;
        /// The body did not come in time. Nothing ran.
        BodyTooSlow: "gateway.body_too_slow", Retryable;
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
        /// The Core cannot read or write its data now. Nothing changed.
        StorageUnavailable: "core.storage_unavailable", Retryable;
        /// The audit log cannot take the entry of the action now, so the action did not run.
        NotRecorded: "core.not_recorded", Retryable;
        /// Until the instance has its administrator it serves no client from the internet, and the reverse proxy says that
        /// this one is.
        FromOutside: "setup.from_outside", NotRetryable;
        /// The instance has no name yet, and no passkey can be used before it has.
        NoInstanceName: "instance.no_name", NotRetryable;
        /// What was typed is no setup code: something in it was misread.
        SetupCodeMistyped: "setup.code_mistyped", NotRetryable;
        /// It is a setup code, and not the one that waits.
        SetupCodeRefused: "setup.code_refused", NotRetryable;
        /// The setup code is over, or root had another one made.
        SetupCodeExpired: "setup.code_expired", NotRetryable;
        /// The setup code was used. Each is good once.
        SetupCodeUsed: "setup.code_used", NotRetryable;
        /// Too many setup codes came from this address. The next one is looked at in a while.
        SetupTooManyTries: "setup.too_many_tries", Retryable;
        /// What was typed is no pairing code: digits are missing, or there are too many.
        PairingCodeMistyped: "pairing.code_mistyped", NotRetryable;
        /// The pairing code is not one that waits. Whether it is wrong, over, used or never was one is not said.
        PairingCodeRefused: "pairing.code_refused", NotRetryable;
        /// This browser does not have the setup any more: it takes a new setup code.
        SetupSessionEnded: "setup.session_ended", NotRetryable;
        /// The instance cannot have this name: it is no name of the DNS with a dot in it.
        SetupNameRefused: "setup.name_refused", NotRetryable;
        /// It is an address, and a passkey is bound to a name.
        SetupNameIsAddress: "setup.name_is_address", NotRetryable;
        /// It is not shown that this browser reaches the instance under its name: what it brought is not of this setup,
        /// was used, or is of another name than the one chosen last.
        SetupNameNotReached: "setup.name_not_reached", NotRetryable;
        /// What was typed is not what the secret has at that place. Nothing was stored, and the secret still waits.
        SecretNotCopied: "setup.secret_not_copied", NotRetryable;
        /// The secret that was shown is over: another one was made, or the server was started again. Nothing was stored.
        SecretOver: "setup.secret_over", NotRetryable;
        /// Nobody can be shown by this name: it is empty, too long, or has characters that show nothing.
        MemberNameRefused: "member.name", NotRetryable;
        /// The passphrase is too short.
        PassphraseTooShort: "passphrase.too_short", NotRetryable;
        /// The passphrase is longer than one may be.
        PassphraseTooLong: "passphrase.too_long", NotRetryable;
        /// The passphrase has a character that cannot be typed again for certain.
        PassphraseCharacter: "passphrase.character", NotRetryable;
        /// The passphrase would be guessed.
        PassphraseGuessable: "passphrase.too_guessable", NotRetryable;
        /// It is the passphrase there is already. Nothing changed.
        PassphraseUnchanged: "passphrase.unchanged", NotRetryable;
        /// The data of the member has to be unlocked for this, and stays so until it is confirmed.
        OwnDataLocked: "unlock.needed", NotRetryable;
        /// The passphrase did not open the data. The next try has to wait a moment, longer each time.
        PassphraseRefused: "unlock.passphrase", NotRetryable;
        /// It was the last wrong one that a passkey is good for: the member shows with a passkey that it is them.
        PassphraseTriesUsed: "unlock.tries_used", NotRetryable;
        /// A wrong passphrase came just before. Nothing was looked at.
        UnlockTooSoon: "unlock.too_soon", Retryable;
        /// The member unlocks already, in another tab or browser.
        UnlockInFlight: "unlock.in_flight", Retryable;
        /// The member was locked while the unlock went on: nothing was unlocked.
        LockedMeanwhile: "unlock.locked_meanwhile", NotRetryable;
        /// Nobody can choose this window: it is no time, or longer than a day.
        UnlockWindowRefused: "unlock.window", NotRetryable;
        /// The stored keys are not what the Core wrote. Nothing was opened, and every adult is told.
        KeysRefused: "unlock.keys_refused", NotRetryable;
        /// The push server has no name of the DNS, or a port that is none.
        PushHostRefused: "push.host", NotRetryable;
        /// The topic has characters that no topic has, or too many.
        PushTopicRefused: "push.topic", NotRetryable;
        /// The access token has characters that no token has, or too many.
        PushTokenRefused: "push.token", NotRetryable;
        /// Whoever guesses the topic on a server of the internet reads what comes there: it takes a token, or a long
        /// name drawn at random.
        PushTopicGuessable: "push.guessable", NotRetryable;
        /// Too many test notifications were sent. The next one goes in a while.
        PushTooMany: "push.too_many", Retryable;
        /// The push server did not take the test notification, or could not be reached.
        PushNotSent: "push.not_sent", Retryable;
        /// No test notification waits for its reference any more: another one is sent.
        PushTestOver: "push.over", NotRetryable;
        /// The reference is not that of the test notification.
        PushReferenceRefused: "push.reference", NotRetryable;
        /// The passkey is refused. Which check refused it is in the audit log.
        LoginRefused: "login.refused", NotRetryable;
        /// The passkey signed, and can be copied where it could not when it was registered, or the other way round:
        /// it is refused for good, and its member registers it again.
        PasskeyChanged: "passkey.changed", NotRetryable;
        /// It is the only passkey there is. Another one is added first.
        PasskeyLast: "passkey.last", NotRetryable;
        /// The removal of a passkey was confirmed with that very passkey: another one confirms it, which stays and so has to
        /// work. Nothing changed.
        PasskeyConfirmsItself: "passkey.confirms_itself", NotRetryable;
        /// Root is about to check the passkey there is, so none is added or removed before that is over.
        AccountBeingChecked: "account.being_checked", NotRetryable;
        /// The challenge is over, or was used. A login begins again with another.
        LoginExpired: "login.expired", NotRetryable;
        /// Root has yet to see who signs in there, and that check did not come so far.
        LoginUnchecked: "login.unchecked", NotRetryable;
        /// The passkey is that of the administrator, and no command at the host waits for its number.
        CheckNotAwaited: "check.not_awaited", NotRetryable;
        /// The passkey given to the check signed, and is that of a member, not of the administrator.
        CheckOfMember: "check.of_member", NotRetryable;
        /// The passkey is that of the administrator, and its counter did not go up: there may be a copy of it.
        CheckPasskeyCopied: "check.passkey_copied", NotRetryable;
        /// Nobody admitted the member to the household yet, so their keys cannot be written. Nothing changed.
        NotAdmitted: "passphrase.not_admitted", NotRetryable;
        /// The disk has no room for the files of the member under another key. Nothing changed.
        NoRoomForKeys: "passphrase.no_room", NotRetryable;
        /// The registration is over, or was ended before.
        RegistrationExpired: "registration.expired", NotRetryable;
        /// The passkey cannot be registered. Which check refused it is in the audit log.
        RegistrationRefused: "registration.refused", NotRetryable;
        /// Nobody is logged in here, or no more: the member logs in again.
        SessionEnded: "session.ended", NotRetryable;
        /// The request says nothing of a device, or something that is no signature. Nothing ran.
        RequestUnsigned: "request.unsigned", NotRetryable;
        /// The device of the session did not sign this request. Nothing ran.
        RequestRefused: "request.refused", NotRetryable;
        /// The session is past this request: it was made already, or another came before it. This one did not run.
        RequestReplayed: "request.replayed", NotRetryable;
        /// The member shows with a passkey that it is still them before the session goes on. Nothing ran.
        SessionUnproven: "session.unproven", NotRetryable;
        /// The session has another id since its member last used a passkey, and the device signed for the one before.
        /// Nothing ran: the client asks for the id and signs again.
        SessionRenewed: "session.renewed", NotRetryable;
        /// The device is not paired, or no more.
        DeviceNotPaired: "device.not_paired", NotRetryable;
        /// The device is paired with another member than the one of the passkey.
        DeviceOtherMember: "device.other_member", NotRetryable;
        /// The device did not show that it holds its key.
        DeviceRefused: "device.refused", NotRetryable;
        /// The session has no such request to confirm.
        StepUpUnknown: "step_up.unknown", NotRetryable;
        /// What was confirmed is not the request the Core holds.
        StepUpAltered: "step_up.altered", NotRetryable;
        /// The request was confirmed or tried already. Each is good for one attempt.
        StepUpUsed: "step_up.used", NotRetryable;
        /// The request is over.
        StepUpExpired: "step_up.expired", NotRetryable;
        /// The passkey is refused, or is not of the member who asked. Nothing ran.
        StepUpRefused: "step_up.refused", NotRetryable;
        /// It was confirmed, and could not be done. Nothing changed.
        StepUpFailed: "step_up.failed", NotRetryable;
        /// It was done, and its entry is not known to be in the audit log yet.
        StepUpUnrecorded: "step_up.unrecorded", NotRetryable;
        /// Only the instance admin may ask this.
        InstanceAdminOnly: "instance.admin_only", NotRetryable;
        /// The host of a private destination is no DNS name: an address is none.
        DestinationHostRefused: "private_destination.host", NotRetryable;
        /// There is no such port.
        DestinationPortRefused: "private_destination.port", NotRetryable;
        /// The range is not one of a private network, or is not written as its first address and its length.
        DestinationRangeRefused: "private_destination.range", NotRetryable;
        /// The keys on the server are of a household that `core.db` does not know, as after a restore that put back one of the
        /// two files alone. Nobody is enrolled beside it.
        OtherHousehold: "setup.other_household", NotRetryable;
        /// There are as many private destinations as there may be.
        DestinationsFull: "private_destination.too_many", NotRetryable;
        /// There is no such private destination.
        DestinationUnknown: "private_destination.unknown", NotRetryable;
        /// What was asked about somebody who was added is settled already: they were refused, or an adult answers for them.
        AdditionOver: "member_addition.over", NotRetryable;
        /// They were admitted meanwhile, and have what the household shares.
        AdditionAdmitted: "member_addition.admitted", NotRetryable;
        /// The address of a remote audit sink is not one the server takes.
        SinkUrlRefused: "audit_sink.url", NotRetryable;
        /// There is no such remote audit sink.
        SinkUnknown: "audit_sink.unknown", NotRetryable;
        /// The audit log cannot be read now, or nobody can tell what is in it. Nothing is lost of it by that.
        AuditLogUnread: "audit_log.unread", Retryable;
        /// The member reads the audit log already, in another tab or browser.
        AuditLogInFlight: "audit_log.in_flight", Retryable;
        /// The member reads the audit log only while their data is unlocked.
        AuditLogLocked: "audit_log.locked", NotRetryable;
        /// The server does not know any more where this page of the audit log begins: the member begins with the last
        /// entries again.
        AuditLogPageOver: "audit_log.page_over", NotRetryable;
        /// The security delays are not suspended: there is nothing to acknowledge.
        ClockNotSuspended: "clock.not_suspended", NotRetryable;
        /// The clock moved again, or the server was restarted, since the suspension was shown.
        ClockMovedAgain: "clock.moved_again", NotRetryable;
        /// It is for another adult to acknowledge: the account of this one is being recovered.
        ClockNotTheirs: "clock.not_theirs", NotRetryable;
        /// Everything is stopped, and that could not be stored: it lasts until the server restarts. Triggering again tries
        /// to store it again.
        KillSwitchNotKept: "kill_switch.not_kept", Retryable;
        /// The kill switch was lifted, or triggered again, since it was shown.
        KillSwitchChanged: "kill_switch.changed", NotRetryable;
        /// It is for another adult to lift: this member is none, or their account is being recovered.
        KillSwitchNotTheirs: "kill_switch.not_theirs", NotRetryable;
        /// It was confirmed, and is not known to be done.
        StepUpInDoubt: "step_up.in_doubt", UnknownOutcome;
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
