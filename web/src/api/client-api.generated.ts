// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated

/**
 * # What a client does with what it does not know
 *
 * A client may be older than its server, and something else may answer in the place of the Gateway.
 *
 * - An error whose code it does not know: it goes by the `retry_class`, and shows a general message.
 * - A `retry_class` it does not know: it takes it for `unknown_outcome`.
 * - A field of an answer it does not know: it leaves it out of account.
 * - A new variant of a choice, or a new name in a closed set, other than an error, comes in an answer only under a new version of the path. An older client never meets one.
 * - An answer that is not of its declared type and has no error either, such as one that the HTTP library of the Gateway refuses itself (400 or 431 without a body) or one of a reverse proxy: a request that changes nothing may be sent again; that of a call is taken for `unknown_outcome`.
 * - A call sent again keeps its `call_id` and its body. The confirmation of a step-up sent again is answered with what became of the first, or that it is not known. A login sent again is refused, as its challenge was used. A client does not send any other call of unknown outcome again by itself.
 * - A new field of a request is optional, or comes under a new version of the path: the server would refuse an older client, which leaves it out.
 *
 * The server is never as lenient: what a client sends and the server does not know is refused.
 */

declare const form: unique symbol;

/** Text in one form. A client gets such a value in an answer, or from a function of `values.ts`. */
type TextOf<Form extends string> = string & { readonly [form]: Form };

/** An id: a UUIDv7 in lowercase hyphenated text. Nothing is read from it. */
export type Id = TextOf<"Id">;

/** The id of a call: a UUID in lowercase hyphenated text. */
export type CallId = TextOf<"CallId">;

/** An instant in UTC, as `Date.toISOString` writes it. */
export type Timestamp = TextOf<"Timestamp">;

/** The decimal digits of an integer below 2^64, which a number would round. */
export type Uint64 = TextOf<"Uint64">;

/** Bytes in base64url without padding. */
export type Base64Url = TextOf<"Base64Url">;

/** An integer from 0 to 65535. TypeScript has no type for a range: the server refuses any other number. */
export type Uint16 = number;

declare const unknown: unique symbol;

/**
 * A name that a newer server has and this file does not. It is in the type so that whoever handles each known name
 * has to handle this one too: a `switch` needs its `default`, and a table of the known names is not looked up.
 */
export type Unknown = string & { readonly [unknown]: true };

export type ErrorCode =
  | "gateway.bad_host"
  | "gateway.other_host"
  | "gateway.cross_site"
  | "gateway.not_found"
  | "gateway.method_not_allowed"
  | "gateway.query_refused"
  | "gateway.body_refused"
  | "gateway.body_invalid"
  | "gateway.body_too_large"
  | "gateway.body_not_json"
  | "gateway.body_too_slow"
  | "gateway.core_unavailable"
  | "gateway.outcome_unknown"
  | "gateway.unexpected_reply"
  | "core.stopping"
  | "core.busy"
  | "core.no_answer"
  | "core.unsendable"
  | "core.unsupported"
  | "core.storage_unavailable"
  | "core.not_recorded"
  | "setup.from_outside"
  | "instance.no_name"
  | "setup.code_mistyped"
  | "setup.code_refused"
  | "setup.code_expired"
  | "setup.code_used"
  | "setup.too_many_tries"
  | "pairing.code_mistyped"
  | "pairing.code_refused"
  | "setup.session_ended"
  | "setup.name_refused"
  | "setup.name_is_address"
  | "setup.name_not_reached"
  | "setup.secret_not_copied"
  | "setup.secret_over"
  | "member.name"
  | "passphrase.too_short"
  | "passphrase.too_long"
  | "passphrase.character"
  | "passphrase.too_guessable"
  | "passphrase.unchanged"
  | "unlock.needed"
  | "unlock.passphrase"
  | "unlock.tries_used"
  | "unlock.too_soon"
  | "unlock.in_flight"
  | "unlock.locked_meanwhile"
  | "unlock.window"
  | "unlock.keys_refused"
  | "push.host"
  | "push.topic"
  | "push.token"
  | "push.guessable"
  | "push.too_many"
  | "push.not_sent"
  | "push.over"
  | "push.reference"
  | "login.refused"
  | "passkey.changed"
  | "passkey.last"
  | "passkey.confirms_itself"
  | "account.being_checked"
  | "login.expired"
  | "login.unchecked"
  | "check.not_awaited"
  | "check.of_member"
  | "check.passkey_copied"
  | "passphrase.not_admitted"
  | "passphrase.no_room"
  | "registration.expired"
  | "registration.refused"
  | "session.ended"
  | "request.unsigned"
  | "request.refused"
  | "request.replayed"
  | "session.unproven"
  | "session.renewed"
  | "device.not_paired"
  | "device.other_member"
  | "device.refused"
  | "step_up.unknown"
  | "step_up.altered"
  | "step_up.used"
  | "step_up.expired"
  | "step_up.refused"
  | "step_up.failed"
  | "step_up.unrecorded"
  | "instance.admin_only"
  | "private_destination.host"
  | "private_destination.port"
  | "private_destination.range"
  | "setup.other_household"
  | "private_destination.too_many"
  | "private_destination.unknown"
  | "member_addition.over"
  | "member_addition.admitted"
  | "audit_sink.url"
  | "audit_sink.unknown"
  | "audit_log.unread"
  | "audit_log.in_flight"
  | "audit_log.locked"
  | "audit_log.page_over"
  | "clock.not_suspended"
  | "clock.moved_again"
  | "clock.not_theirs"
  | "kill_switch.not_kept"
  | "kill_switch.changed"
  | "kill_switch.not_theirs"
  | "step_up.in_doubt";

export type ErrorMessageKey =
  | "error.gateway.bad_host"
  | "error.gateway.other_host"
  | "error.gateway.cross_site"
  | "error.gateway.not_found"
  | "error.gateway.method_not_allowed"
  | "error.gateway.query_refused"
  | "error.gateway.body_refused"
  | "error.gateway.body_invalid"
  | "error.gateway.body_too_large"
  | "error.gateway.body_not_json"
  | "error.gateway.body_too_slow"
  | "error.gateway.core_unavailable"
  | "error.gateway.outcome_unknown"
  | "error.gateway.unexpected_reply"
  | "error.core.stopping"
  | "error.core.busy"
  | "error.core.no_answer"
  | "error.core.unsendable"
  | "error.core.unsupported"
  | "error.core.storage_unavailable"
  | "error.core.not_recorded"
  | "error.setup.from_outside"
  | "error.instance.no_name"
  | "error.setup.code_mistyped"
  | "error.setup.code_refused"
  | "error.setup.code_expired"
  | "error.setup.code_used"
  | "error.setup.too_many_tries"
  | "error.pairing.code_mistyped"
  | "error.pairing.code_refused"
  | "error.setup.session_ended"
  | "error.setup.name_refused"
  | "error.setup.name_is_address"
  | "error.setup.name_not_reached"
  | "error.setup.secret_not_copied"
  | "error.setup.secret_over"
  | "error.member.name"
  | "error.passphrase.too_short"
  | "error.passphrase.too_long"
  | "error.passphrase.character"
  | "error.passphrase.too_guessable"
  | "error.passphrase.unchanged"
  | "error.unlock.needed"
  | "error.unlock.passphrase"
  | "error.unlock.tries_used"
  | "error.unlock.too_soon"
  | "error.unlock.in_flight"
  | "error.unlock.locked_meanwhile"
  | "error.unlock.window"
  | "error.unlock.keys_refused"
  | "error.push.host"
  | "error.push.topic"
  | "error.push.token"
  | "error.push.guessable"
  | "error.push.too_many"
  | "error.push.not_sent"
  | "error.push.over"
  | "error.push.reference"
  | "error.login.refused"
  | "error.passkey.changed"
  | "error.passkey.last"
  | "error.passkey.confirms_itself"
  | "error.account.being_checked"
  | "error.login.expired"
  | "error.login.unchecked"
  | "error.check.not_awaited"
  | "error.check.of_member"
  | "error.check.passkey_copied"
  | "error.passphrase.not_admitted"
  | "error.passphrase.no_room"
  | "error.registration.expired"
  | "error.registration.refused"
  | "error.session.ended"
  | "error.request.unsigned"
  | "error.request.refused"
  | "error.request.replayed"
  | "error.session.unproven"
  | "error.session.renewed"
  | "error.device.not_paired"
  | "error.device.other_member"
  | "error.device.refused"
  | "error.step_up.unknown"
  | "error.step_up.altered"
  | "error.step_up.used"
  | "error.step_up.expired"
  | "error.step_up.refused"
  | "error.step_up.failed"
  | "error.step_up.unrecorded"
  | "error.instance.admin_only"
  | "error.private_destination.host"
  | "error.private_destination.port"
  | "error.private_destination.range"
  | "error.setup.other_household"
  | "error.private_destination.too_many"
  | "error.private_destination.unknown"
  | "error.member_addition.over"
  | "error.member_addition.admitted"
  | "error.audit_sink.url"
  | "error.audit_sink.unknown"
  | "error.audit_log.unread"
  | "error.audit_log.in_flight"
  | "error.audit_log.locked"
  | "error.audit_log.page_over"
  | "error.clock.not_suspended"
  | "error.clock.moved_again"
  | "error.clock.not_theirs"
  | "error.kill_switch.not_kept"
  | "error.kill_switch.changed"
  | "error.kill_switch.not_theirs"
  | "error.step_up.in_doubt";

export type RetryClass =
  | "retryable"
  | "not_retryable"
  | "unknown_outcome";

/** Why a request was refused. It has no place for a detail: whoever finds one says it in the log of the host. */
export interface ApiError {
  /** It never changes its meaning, so a client may branch on it. */
  readonly code: ErrorCode | Unknown;
  /** The key of the message to show, in the catalogs. */
  readonly message_key: ErrorMessageKey | Unknown;
  /** Whether the call may be sent again. One whose outcome is unknown is told to the member, never sent again blindly. */
  readonly retry_class: RetryClass | Unknown;
}

/**
 * The body of a request that may change something. The client makes the id, once for each call, before it
 * puts it in any queue. The server does not recognise a call that is sent again yet: it would do it twice.
 */
export interface Call<Body> {
  /** The id of the call. */
  readonly call_id: CallId;
  /** What is asked. */
  readonly body: Body;
}

/** What anybody who reaches the Gateway may know of the instance. */
export interface InstanceState {
  /** Whether it has its first administrator: a client shows the setup page until then. */
  readonly bootstrap_complete: boolean;
  /**
   * Until then: that the reverse proxy in front of the Gateway does not say who comes, so that nobody from the
   * internet is turned away here. The Gateway says it, and the Core never does.
   */
  readonly is_proxy_silent?: boolean;
  /**
   * Whether root did not confirm yet that its administrator is the operator: a passkey that is refused then says
   * that somebody else may be. Whoever reaches the Gateway may know it, since they could see it from a sign-in.
   */
  readonly is_unconfirmed?: boolean;
}

export type CertificateSource =
  | "files"
  | "proxy";

/** A certificate that a browser may take. */
export interface ReadyCertificate {
  /** When it is over. */
  readonly valid_until: Timestamp;
  /** Whether its authority vouches for itself: a device takes it only once it was told to trust that authority. */
  readonly has_own_authority: boolean;
}

/** What the server has for the name of the instance. */
export type CertificateFinding =
  /** It is behind a reverse proxy, which has the certificate. */
  | { readonly kind: "behind_proxy" }
  /** A certificate that a browser may take, with its key. */
  | { readonly kind: "ready"; readonly value: ReadyCertificate }
  /** Neither a certificate nor a key. */
  | { readonly kind: "missing" }
  /** A certificate without its key, or a key without its certificate. */
  | { readonly kind: "incomplete" }
  /** What it was given cannot be read as a certificate and a key. */
  | { readonly kind: "unreadable" }
  /** The key is that of another certificate. */
  | { readonly kind: "other_key" }
  /** The certificate is for other names. */
  | { readonly kind: "other_name" }
  /** The certificate is over. */
  | { readonly kind: "expired" }
  /** The certificate is good later, or the clock of the host is wrong. */
  | { readonly kind: "not_yet_valid" }
  /** The certificate comes without that of the authority that gave it. */
  | { readonly kind: "chain_incomplete" }
  /** It is refused for another reason, which the log of the host has. */
  | { readonly kind: "refused" };

/** What the instance is to be called, until a browser reached it so. */
export interface ChosenName {
  /** The name. */
  readonly name: string;
  /** Where its certificate comes from. */
  readonly certificate_source: CertificateSource;
  /** What the server has for that name. Absent until it looked. */
  readonly certificate?: CertificateFinding;
  /** Whether the server has what it takes for a browser to reach it under that name. */
  readonly can_be_checked: boolean;
}

/** The name of the instance. */
export interface SetupName {
  /** It, as a browser has it in an address. */
  readonly name: string;
  /**
   * Whether root acknowledged that the memory of Vilicus can reach swap that is not known to be encrypted, and
   * the Core started with that (Story 11.4).
   */
  readonly is_swap_accepted?: boolean;
}

/** How far the setup of the instance is, for the browser that asks. */
export type SetupState =
  /** This browser has to give the setup code first, which only who is at the host can read. */
  | { readonly kind: "code_needed" }
  /** This browser gave it, and has to say what the instance is called. */
  | { readonly kind: "name_needed" }
  /** This browser gave it, and the instance has a name to be checked, which can still be another one. */
  | { readonly kind: "name_chosen"; readonly value: ChosenName }
  /** The instance has its name, under which the setup goes on. */
  | { readonly kind: "named"; readonly value: SetupName };

/** The setup code, as a person typed it. */
export interface SetupCode {
  /** Its text. Case, spaces and hyphens do not count. */
  readonly code: string;
}

/** What the instance is to be called, as the operator says it. */
export interface NewName {
  /** The name, as a browser has it in an address: lower case, `xn--` for another script, no final dot. */
  readonly name: string;
  /** Where its certificate comes from. */
  readonly certificate_source: CertificateSource;
}

/** What only the server tells, to a browser that reached it under the name chosen for it. */
export interface SetupMark {
  /** It is good once, for the browser that has the setup. */
  readonly mark: Base64Url;
}

/** What shows that this browser reaches the instance under its name. */
export interface ReachedName {
  /** The name. */
  readonly name: string;
  /** What it was told there. */
  readonly mark: Base64Url;
}

/** An algorithm of the key of a passkey. */
export type PasskeyAlgorithm =
  /** ECDSA with P-256 and SHA-256: -7 in the COSE registry. */
  | { readonly kind: "es256" }
  /** RSASSA-PKCS1-v1_5 with SHA-256: -257 there. */
  | { readonly kind: "rs256" };

/**
 * What a browser gives `navigator.credentials.create` to make the first passkey of the instance, or that of a new
 * member.
 */
export interface NewPasskey {
  /** Comes back with the passkey. The key of the browser is signed for it. */
  readonly registration: Base64Url;
  /** What the passkey is made for. */
  readonly challenge: Base64Url;
  /** The relying party: the name of the instance. */
  readonly rp_id: string;
  /** What the passkey keeps, to say whose it is. */
  readonly user_handle: Base64Url;
  /** The algorithms its key may have, the preferred one first. */
  readonly algorithms: ReadonlyArray<PasskeyAlgorithm>;
  /** The id this browser has as a device of whoever the passkey is of, once that is stored. */
  readonly device: Id;
  /** What the new member is called, as it was confirmed. The administrator has no name. */
  readonly name?: string;
  /** How many seconds are left to end the enrollment, as in [`SessionState::enrollment_seconds_left`]. */
  readonly seconds_left?: Uint16;
  /** How long the browser may ask the person, in seconds. */
  readonly timeout_seconds: Uint16;
}

/** What became of the setup. */
export type SetupEnd =
  /** The instance has its administrator. There is no setup any more, and the administrator signs in. */
  | { readonly kind: "ended" };

/** A new passkey and the key of the browser that made it, for the account that both are of. */
export interface MadePasskey {
  /** The id of the registration. */
  readonly registration: Base64Url;
  /** `clientDataJSON`. */
  readonly client_data: Base64Url;
  /** `attestationObject`. */
  readonly attestation_object: Base64Url;
  /** The public key of this browser, an uncompressed point of P-256. */
  readonly device_key: Base64Url;
  /** That this browser holds its private half: its signature for this registration. */
  readonly device_proof: Base64Url;
}

/** How far an administrator is who comes back with their recovery code. */
export type RecoveryStep =
  /** The admin token was good, and this browser may make them a passkey. */
  | { readonly kind: "passkey_next" }
  /** They have it, and nothing of what they had before is good any more. */
  | { readonly kind: "recovered" };

export type Language =
  | "fr"
  | "en";

/** Who is to be enrolled as a member. */
export interface NewMember {
  /** The name the others are to know them by. It need not be the one they were given at birth. */
  readonly name: string;
  /** The language of their pages and of their alerts. */
  readonly language: Language;
}

/** Whom an enrollment token is for. */
export interface NamedMember {
  /** As they were named at the host. */
  readonly member: NewMember;
  /** How many seconds are left to end the enrollment, as in [`SessionState::enrollment_seconds_left`]. */
  readonly seconds_left?: Uint16;
}

/** A member, to themselves. */
export interface MemberAccount {
  /** The name the others know them by. */
  readonly name: string;
  /** The language they chose, which the client uses from now on. */
  readonly language: Language;
  /** For how many minutes their data stays unlocked, rounded up. Absent when it is locked. */
  readonly unlocked_minutes?: Uint16;
  /** The window that is proposed to them as they unlock, in minutes. */
  readonly window_minutes: Uint16;
  /**
   * Whether they have what the household shares. A member who was added has their own data alone until an adult lets
   * them in.
   */
  readonly has_household: boolean;
}

/** Which account a session is of. */
export type Account =
  /** That of the administration of the instance. It has no data of the household. */
  | { readonly kind: "administrator" }
  /** That of a member of the household. */
  | { readonly kind: "member"; readonly value: MemberAccount };

/** What the administrator does at the server. */
export interface ServerStep {
  /** The number of this session. Absent until the server waits for one of a session (D196). */
  readonly number?: string;
  /** Whether there is an admin recovery code, which works until the server has made the next one. */
  readonly has_code: boolean;
}

/** What the setup waits for once the instance has its administrator. The order is fixed, and none is left out. */
export type SetupStep =
  /** The administrator goes on at the server, which makes the admin recovery code. */
  | { readonly kind: "server"; readonly value: ServerStep }
  /** The command at the server looks whether the administrator signed in with this browser, and ends there. */
  | { readonly kind: "signed_in" }
  /** Where Vilicus alerts the administrator when no page is open. */
  | { readonly kind: "destination" }
  /** The secret that opens the backups. */
  | { readonly kind: "backup_secret" }
  /**
   * After a recovery: whether the place where the administrator is alerted is still theirs, or which other one it
   * is to be. It takes nothing from them meanwhile.
   */
  | { readonly kind: "destination_again" }
  /** The first member of the household. */
  | { readonly kind: "first_member" }
  /** Nothing that can be done here: the files on the server have a household that this instance does not know. */
  | { readonly kind: "other_household" };

/** A push server. */
export interface PushServer {
  /** Its host name. */
  readonly host: string;
  /** Its port. */
  readonly port: Uint16;
}

/** What a new member is offered as they say where they are to be alerted. */
export interface DestinationStep {
  /** The push server that the administrator uses. */
  readonly server?: PushServer;
}

/** What an enrollment waits for once the new member has a passkey. The order is fixed, and none is left out. */
export type EnrollmentStep =
  /** The passphrase that unlocks their data. */
  | { readonly kind: "passphrase" }
  /** The secret that stands in for the passphrase when it is lost. */
  | { readonly kind: "recovery_secret" }
  /** Where Vilicus alerts them when no page is open. */
  | { readonly kind: "destination"; readonly value: DestinationStep };

/** Something about their own account that a member has to know. It keeps them from nothing. */
export type AccountNotice =
  /**
   * They have one passkey: without it, or once it is refused, they have to be enrolled again or to use their
   * recovery secret.
   */
  | { readonly kind: "one_passkey" }
  /** Nothing told to them out of the browser has arrived for a day. */
  | { readonly kind: "no_destination" };

/** Who is logged in. */
export interface SessionState {
  /** Their id. The administrator has one of their own, whoever they are as a member. */
  readonly member: Id;
  /** Which account it is. */
  readonly account: Account;
  /** How often the member is asked to show, with a passkey, that it is still them, in minutes. */
  readonly proof_minutes: Uint16;
  /** What the setup of the instance waits for, told to its administrator alone. Absent once it is finished. */
  readonly setup?: SetupStep;
  /** What the enrollment waits for that this session is of. Absent in any other. */
  readonly enrollment?: EnrollmentStep;
  /**
   * How many seconds are left to end it, for a member whom another one adds: it is stored within them or not at
   * all. Absent when the times of the session alone count.
   */
  readonly enrollment_seconds_left?: Uint16;
  /** What every page says to them until they did something about it. */
  readonly notices: ReadonlyArray<AccountNotice>;
}

/** A session that was just opened. */
export interface LoggedIn {
  /** The id of the session, which is part of what its device signs in each request. It opens nothing by itself. */
  readonly session: Base64Url;
  /** Who is logged in. */
  readonly state: SessionState;
}

/** Where somebody is alerted, to themselves. The topic and the token are told to nobody again. */
export interface OwnDestination {
  /** The host name of the server. */
  readonly host: string;
  /** Its port. */
  readonly port: Uint16;
  /** The language of what is sent there. */
  readonly language: Language;
  /** Since when it is this one: when what a test showed there was typed. */
  readonly confirmed_at: Timestamp;
  /** Whether the last notification did not arrive. */
  readonly is_failing: boolean;
}

/** What a member who is re-enrolled is shown as their notifications are tested. */
export interface ReenrollmentDestination {
  /** Where they are alerted. Absent when it is nowhere. */
  readonly stored?: OwnDestination;
  /** The push server that the administrator uses. */
  readonly server?: PushServer;
}

/** A passkey, to the member it is of. */
export interface OwnPasskey {
  /** Its credential id. */
  readonly credential: Base64Url;
  /** When it was registered. */
  readonly registered_at: Timestamp;
  /** When it last opened a session. Absent when it never did. */
  readonly signed_in_at?: Timestamp;
  /** Whether whoever keeps it may copy it to other devices. */
  readonly is_synced: boolean;
}

/** A browser or another device that is paired with the member who asks (D220). */
export interface ListedDevice {
  /** Its id, to remove it by. */
  readonly id: Id;
  /** When it was paired. */
  readonly paired_at: Timestamp;
  /** When somebody last signed in on it, unless nobody did since it was paired. */
  readonly signed_in_at?: Timestamp;
  /** Whether somebody is signed in on it now. */
  readonly is_signed_in: boolean;
  /** Whether it is the one that asks. */
  readonly is_this: boolean;
}

/** The ways in that a member had before they were re-enrolled. */
export interface ReenrollmentChoice {
  /** Their passkeys. */
  readonly passkeys: ReadonlyArray<OwnPasskey>;
  /** Their devices, but for one that nobody checked yet: that one goes. */
  readonly devices: ReadonlyArray<ListedDevice>;
}

/** What a re-enrollment waits for. The order is fixed, and none is left out. */
export type ReenrollmentStep =
  /** The passphrase of the member. */
  | { readonly kind: "passphrase" }
  /** Another passkey, and the key of this browser. */
  | { readonly kind: "passkey" }
  /** A test of where they are alerted when no page is open. */
  | { readonly kind: "destination"; readonly value: ReenrollmentDestination }
  /** What of theirs is to stay. The rest goes as they answer. */
  | { readonly kind: "keep"; readonly value: ReenrollmentChoice }
  /** They have their passkey and this browser. They sign in on it once the command at the host says so. */
  | { readonly kind: "done" };

/**
 * How far a member is who lost every passkey and kept their passphrase, for the browser that brought the token from
 * the host. Nothing of what they had changes before the last step.
 */
export interface Reenrollment {
  /** The name the others know them by. */
  readonly name: string;
  /** The language they chose. */
  readonly language: Language;
  /** How many seconds are left. What is not finished within them is over, and changed nothing. */
  readonly seconds_left: Uint16;
  /** What comes next. */
  readonly step: ReenrollmentStep;
}

/** The passphrase of a member, typed to show that they are the one a token is for. It unlocks nothing. */
export interface TypedPassphrase {
  /** It. */
  readonly passphrase: string;
}

/** What a browser gives an authenticator, to make another passkey for whoever is logged in. */
export interface AnotherPasskey {
  /** Comes back with the passkey. */
  readonly registration: Base64Url;
  /** What the passkey is made for. */
  readonly challenge: Base64Url;
  /** The relying party: the name of the instance. */
  readonly rp_id: string;
  /** What the passkey keeps, to say whose it is: the same as the others of its member. */
  readonly user_handle: Base64Url;
  /** The algorithms its key may have, the preferred one first. */
  readonly algorithms: ReadonlyArray<PasskeyAlgorithm>;
  /** The passkeys there are. An authenticator that has one of them makes no other. */
  readonly held: ReadonlyArray<Base64Url>;
  /** How long the browser may ask the person, in seconds. */
  readonly timeout_seconds: Uint16;
}

/** What a browser gives an authenticator, to make the passkey of a member who is re-enrolled. */
export interface ReenrollmentPasskey {
  /** It. An authenticator that has a passkey the instance still knows makes no other. */
  readonly asked: AnotherPasskey;
  /** The id this browser has as a device of theirs, once all is done. */
  readonly device: Id;
}

/**
 * Where somebody wants to be alerted when no page is open: a topic of a push server that takes what ntfy
 * takes. Whoever knows the topic and the token reads what comes there.
 */
export interface PushDestination {
  /** The host name of the server. */
  readonly host: string;
  /** Its port. */
  readonly port: Uint16;
  /** The topic. */
  readonly topic: string;
  /** The access token, where the server asks for one. */
  readonly token?: string;
  /** The language of what is sent there. */
  readonly language: Language;
}

/** Which destination a member who is re-enrolled has tested. */
export type ReenrollmentTest =
  /** The one they have. */
  | { readonly kind: "stored" }
  /** Another one, which takes its place as the re-enrollment ends. */
  | { readonly kind: "another"; readonly value: PushDestination };

/** What was read in the test notification. */
export interface TypedReference {
  /** The characters between its brackets. */
  readonly reference: string;
}

/** The ways in that stay, by the word of their member. Each other one goes, and every session with them. */
export interface KeptWaysIn {
  /** The credential ids of passkeys. */
  readonly passkeys: ReadonlyArray<Base64Url>;
  /** The ids of devices. */
  readonly devices: ReadonlyArray<Id>;
}

/** That the code was right. The browser is paired with nobody before the number of its key was typed at the host. */
export interface PendingDevice {
  /** The id this browser has as a device from then on. */
  readonly device: Id;
}

/** A browser that is to be paired with a member, by the code that the terminal of the host shows. */
export interface DeviceToPair {
  /** The pairing code without its last group, which stays in the browser. Spaces and hyphens do not count. */
  readonly code: string;
  /** The public key of this browser, an uncompressed point of P-256. */
  readonly device_key: Base64Url;
  /**
   * That this browser holds its private half: its signature for this pairing, whose context is the digits of
   * `code`.
   */
  readonly device_proof: Base64Url;
}

/** What a paired browser keeps beside its key. */
export interface PairedDevice {
  /** What the passkeys of its member keep, to say whose they are. It opens nothing. */
  readonly user_handle: Base64Url;
}

/** What became of a browser that brought a pairing code. */
export type PairingState =
  /** Nobody typed its number yet. */
  | { readonly kind: "waiting" }
  /** It is paired. Its member signs in with a passkey. */
  | { readonly kind: "paired"; readonly value: PairedDevice }
  /** It is not paired, and will not be with that code. */
  | { readonly kind: "over" };

/** What a browser gives `navigator.credentials.get` to log a member in, or to have them show that it is still them. */
export interface LoginChallenge {
  /** Comes back with the assertion. */
  readonly token: Base64Url;
  /** What the passkey signs. */
  readonly challenge: Base64Url;
  /** The relying party: the name of the instance. */
  readonly rp_id: string;
  /** How long the browser may ask the member, in seconds. */
  readonly timeout_seconds: Uint16;
}

/** What a paired device signs to have a session bound to it. It is good for a minute, once, and for that device. */
export interface DeviceNonce {
  /** Comes back with the signature. */
  readonly token: Base64Url;
  /** What the device signs, after a domain and its id. */
  readonly nonce: Base64Url;
}

/** What a passkey gave, each part as the browser has it. */
export interface PasskeyAssertion {
  /** The id of the passkey. */
  readonly credential_id: Base64Url;
  /** `clientDataJSON`. */
  readonly client_data: Base64Url;
  /** `authenticatorData`. */
  readonly authenticator_data: Base64Url;
  /** `signature`. */
  readonly signature: Base64Url;
  /** `userHandle`. */
  readonly user_handle: Base64Url;
}

/** That a login comes from a paired device. */
export interface DeviceProof {
  /** The id of the device. */
  readonly device: Id;
  /** The token of the nonce. */
  readonly token: Base64Url;
  /** What the key of the device gave for it. */
  readonly signature: Base64Url;
}

/** A login. */
export interface Login {
  /** The token of the challenge. */
  readonly token: Base64Url;
  /** What the passkey gave for it. */
  readonly assertion: PasskeyAssertion;
  /** What the device gave. */
  readonly device: DeviceProof;
}

/** That the passkey is that of the administrator. */
export interface CheckNumber {
  /** What the command at the host asks for. */
  readonly number: string;
}

/**
 * A passkey that is checked while `vilicus bootstrap finish` runs, in a window that has nothing of the instance
 * (D196). It opens no session.
 */
export interface PasskeyCheck {
  /** The token of the challenge. */
  readonly token: Base64Url;
  /** What the passkey gave for it. */
  readonly assertion: PasskeyAssertion;
}

/** The id of a session, for the device that signed for the one it had before. */
export interface SessionId {
  /** What the device signs from now on. The counter begins again. */
  readonly session: Base64Url;
}

/** A record that changed. */
export interface ChangedRecord {
  /** Its id. */
  readonly id: Id;
  /** A number that goes up with each change told on this stream, and means nothing on another. */
  readonly version: Uint64;
}

/**
 * That something changed which the member may read. It says which record, and nothing of what is in it: the
 * client reads that with a request it signs.
 */
export interface Changed {
  /**
   * Whether to read everything again that is shown. It is so for the first notice of a stream: what changed
   * before it was told nowhere.
   */
  readonly everything: boolean;
  /** The records that changed. */
  readonly records: ReadonlyArray<ChangedRecord>;
}

/** That the member of a session is still there. */
export interface SessionProof {
  /** The token of the challenge. */
  readonly token: Base64Url;
  /** What the passkey gave for it. */
  readonly assertion: PasskeyAssertion;
}

/** What a member is asked to confirm with a passkey. */
export interface StepUpPrompt {
  /** The id of the request, which comes back with the assertion. */
  readonly request_id: Base64Url;
  /**
   * The request itself, in the canonical bytes the Core executes. A client shows what they say, and sends
   * back their SHA-256.
   */
  readonly request: Base64Url;
  /** What the passkey signs. */
  readonly challenge: Base64Url;
  /** The relying party: the name of the instance. */
  readonly rp_id: string;
  /** How long the browser may ask the member, in seconds. */
  readonly timeout_seconds: Uint16;
}

/** What comes next for a destination that was given. */
export type DestinationNext =
  /** A test notification went there. Whoever it is for types the reference it shows. */
  | { readonly kind: "typed" }
  /** It would take the place of another one, so its owner confirms that first. The test goes there then. */
  | { readonly kind: "confirmed"; readonly value: StepUpPrompt };

/** A secret that the server made, to be written down. It is told once. */
export interface ShownSecret {
  /** It, in groups with a hyphen between two. */
  readonly secret: string;
  /** The numbers of the groups to type back, from 1. */
  readonly groups: ReadonlyArray<Uint16>;
}

/** What shows that a secret was written down. */
export interface RetypedGroups {
  /** The groups that were asked for, in that order. */
  readonly groups: ReadonlyArray<string>;
}

/** The passphrase of a new member. It is in this request alone, and nothing stores it. */
export interface NewPassphrase {
  /** It. */
  readonly passphrase: string;
}

/** An unlock, or another end for what is unlocked. */
export interface UnlockRequest {
  /** The passphrase. It is in this request alone, and nothing stores it. */
  readonly passphrase: string;
  /** For how many minutes the data of the member is unlocked from now on: a day at most. */
  readonly minutes: Uint16;
}

/** What a member locks. */
export type LockScope =
  /** Their own data, in every browser of theirs and for what works for them. */
  | { readonly kind: "own_data" };

/** What somebody sees of their own account, beside who they are. */
export interface Profile {
  /** Their passkeys, in the order they were registered. */
  readonly passkeys: ReadonlyArray<OwnPasskey>;
  /** How many browsers and devices are paired with them. */
  readonly devices: Uint16;
  /** Where they are alerted when no page is open. Absent when it is nowhere. */
  readonly destination?: OwnDestination;
}

/** The language a member wants to read. */
export interface ChosenLanguage {
  /** It. */
  readonly language: Language;
}

/** Another passkey, as an authenticator made it. It is good for nothing before its member confirmed it. */
export interface PasskeyToAdd {
  /** The id of the registration. */
  readonly registration: Base64Url;
  /** `clientDataJSON`. */
  readonly client_data: Base64Url;
  /** `attestationObject`. */
  readonly attestation_object: Base64Url;
}

/** A passkey that its member wants to remove. */
export interface PasskeyToRemove {
  /** Its credential id. */
  readonly credential: Base64Url;
}

/** What comes next for a passphrase that was taken. Nothing changed yet. */
export type PassphraseNext =
  /** The next recovery secret, which is written down first. */
  | { readonly kind: "recovery_secret"; readonly value: ShownSecret }
  /** The member confirms the change. */
  | { readonly kind: "confirmed"; readonly value: StepUpPrompt };

/** Another passphrase in the place of the one there is. Both are in this request alone, and nothing stores them. */
export interface PassphraseChange {
  /** The one there is. */
  readonly current: string;
  /** The next one. */
  readonly chosen: string;
  /**
   * Whether somebody else may know the one there is. The key of the member is another then too, and so is their
   * recovery secret.
   */
  readonly with_keys: boolean;
}

/** What a logout ends. */
export type LogoutScope =
  /** The session of this browser. What the member unlocked stays unlocked until its own end. */
  | { readonly kind: "this_session" };

/** What became of what a member confirmed. */
export type StepUpResult =
  /** It is done. */
  | { readonly kind: "done" };

/** A confirmation. */
export interface StepUp {
  /** The id of the request. */
  readonly request_id: Base64Url;
  /** The SHA-256 of the request the member was shown. */
  readonly request_hash: Base64Url;
  /** What the passkey gave for it. */
  readonly assertion: PasskeyAssertion;
}

/** A private destination that is in force. */
export interface NamedDestination {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** The private range its addresses must fall in. */
  readonly range: string;
  /** When it was named. */
  readonly named_at: Timestamp;
}

/** Every private destination that is in force. */
export interface NamedDestinations {
  /** They are in the order they were named. */
  readonly destinations: ReadonlyArray<NamedDestination>;
}

/** A host of the household's own network that the server is to be let reach. */
export interface DestinationToName {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /**
   * The private range its addresses must fall in, as the first address of it, `/` and its length. A name that
   * leads anywhere else is refused as the server connects.
   */
  readonly range: string;
}

/** A private destination that is to be taken back. */
export interface DestinationToRemove {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
}

/** Until when an addition waits. */
export interface AdditionDelay {
  /** It, on the clock of the server. While that clock is not trusted it may last longer. */
  readonly ends_at: Timestamp;
}

/** How far the addition of an adult is. */
export type AdditionState =
  /** The delay in which an adult may refuse them lasts. */
  | { readonly kind: "delay"; readonly value: AdditionDelay }
  /** The delay goes on since the notifications of an adult do not arrive: until they do, and then at the latest. */
  | { readonly kind: "unreached"; readonly value: AdditionDelay }
  /** The delay goes on since an adult is suspended: until they are not any more, and then at the latest. */
  | { readonly kind: "adult_suspended"; readonly value: AdditionDelay }
  /** They are suspended. The delay begins anew once that is lifted. */
  | { readonly kind: "suspended" }
  /** No adult answers for them since a suspension. They wait until one takes the addition over. */
  | { readonly kind: "orphaned" }
  /** The delay is over, and nobody said at the server that they are the person who was named. */
  | { readonly kind: "unchecked" }
  /** They are admitted at the next unlock of an adult. */
  | { readonly kind: "due" };

/** An adult who was added, and has nothing of the household yet. */
export interface PendingAddition {
  /** Who. */
  readonly member: Id;
  /** Their name, as it was given at the server. */
  readonly name: string;
  /**
   * The name of the adult who answers for them. Absent for whoever waits themselves, and when that adult is no
   * member any more.
   */
  readonly added_by?: string;
  /** Whether the reader is that adult. */
  readonly is_own: boolean;
  /** Whether the reader may refuse them. */
  readonly may_refuse: boolean;
  /** When they enrolled. */
  readonly enrolled_at: Timestamp;
  /** Whether somebody said at the server that they are the person who was named. */
  readonly is_checked: boolean;
  /** How far it is. */
  readonly state: AdditionState;
}

/** Every adult who was added and waits. An adult who waits sees themselves alone. */
export interface PendingAdditions {
  /** They are in the order they were added. */
  readonly additions: ReadonlyArray<PendingAddition>;
}

/** An adult who was added, of whom another one decides. */
export interface AdditionToSettle {
  /** Who. */
  readonly member: Id;
}

/**
 * A member as the instance admin sees them: who they are and how their account stands, and nothing of what is theirs
 * (D5, D214).
 */
export interface ListedMember {
  /** The name they chose, which somebody else typed. */
  readonly name: string;
  /** Whether their data is unlocked now. */
  readonly is_unlocked: boolean;
  /** Whether they are suspended. */
  readonly is_suspended: boolean;
  /** Whether they were added and wait to be admitted: they have no key of what the household shares yet. */
  readonly is_waiting: boolean;
}

/** The members of the household. */
export interface MemberList {
  /** They are in the order they became members. */
  readonly members: ReadonlyArray<ListedMember>;
}

/** Every device of the member who asks. */
export interface DeviceList {
  /** They are in the order they were paired. */
  readonly devices: ReadonlyArray<ListedDevice>;
}

/** A device was removed, with its sessions. */
export interface RemovedDevice {
  /** Whether it is the one that asked: nobody is signed in on it any more, and its key is good for nothing. */
  readonly was_this: boolean;
}

/** A device of the member who asks that is to be theirs no more. */
export interface DeviceToRemove {
  /** Its id. */
  readonly device: Id;
}

/** The remote audit sink that is in force. Its path is not told: whoever knows it may be able to send there. */
export interface SinkInForce {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** When it was set. */
  readonly set_at: Timestamp;
  /** When it last took a record; absent when it took none yet. */
  readonly taken_at?: Timestamp;
  /** Since when it takes none, while it does not. */
  readonly failing_since?: Timestamp;
}

/** Whether the instance has a remote audit sink. */
export interface SinkStatus {
  /** The one it has. */
  readonly sink?: SinkInForce;
}

/** A remote audit sink that is to be set, in the place of the one there is. */
export interface SinkToSet {
  /** Where it takes the records: `https://`, a DNS name, a port unless it is 443, and a path. */
  readonly url: string;
}

/** The remote audit sink that is to be removed. */
export interface SinkToRemove {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
}

export type Principal =
  | "Member"
  | "Cli"
  | "AiTask"
  | "Plugin"
  | "Event"
  | "Rule"
  | "Display"
  | "Adapter"
  | "Playbook";

/** Whom an entry of the audit log is of, for the member who reads it. */
export type AuditedFor =
  /** The member who reads it did it, or it was done for them, or somebody tried it in their name. */
  | { readonly kind: "own" }
  /**
   * Somebody at the host did it, or tried to, and typed a passphrase as that of the member who reads it. Whether it
   * was them nobody knows.
   */
  | { readonly kind: "at_host" }
  /** Vilicus did it by itself, to what is of the member who reads it. */
  | { readonly kind: "itself" }
  /**
   * Nobody is named: somebody at the host did it, also where it is about the member who reads it, or somebody who
   * showed no account.
   */
  | { readonly kind: "nobody" }
  /** The instance admin did it, for the whole household. */
  | { readonly kind: "administrator" }
  /** Somebody else who has an account did it, to everybody. Who it was is not said. */
  | { readonly kind: "somebody_else" };

export type Tier =
  | "0"
  | "1"
  | "2"
  | "H";

/** How an action of the audit log ended. */
export type AuditedOutcome =
  /** It was carried out. */
  | { readonly kind: "done" }
  /** It was refused, for the reason of this code, and had no effect. */
  | { readonly kind: "refused"; readonly value: string }
  /** It failed, for the reason of this code. */
  | { readonly kind: "failed"; readonly value: string }
  /** Nobody knows whether it had its effect. */
  | { readonly kind: "unknown" };

/**
 * The server of a private destination, which the instance admin named or took back. They wrote it, and not the
 * member who reads it.
 */
export interface AuditedServer {
  /** Its DNS name. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** The private range its addresses must fall in; absent for one that was taken back. */
  readonly range?: string;
}

/** An entry of the audit log, as a member reads it. What the action was given is there as a hash alone. */
export interface AuditedAction {
  /** When, on the clock of the server. */
  readonly at: Timestamp;
  /** The kind of principal that acted. */
  readonly principal: Principal;
  /** Whom it is of. */
  readonly whose: AuditedFor;
  /** The name of the action, which may be of a tool that this client has no words for. */
  readonly name: string;
  /** Its tier. */
  readonly tier: Tier;
  /** How it ended. */
  readonly outcome: AuditedOutcome;
  /**
   * What stands for its parameters: a hash under a key of the Core, which nobody else can compare with
   * anything. Absent when the Core had no key then.
   */
  readonly parameters_hash?: Base64Url;
  /** The private destination it named or took back, for these two actions alone. */
  readonly server?: AuditedServer;
}

/** Whether a remote audit sink takes copies of the log. Where it is is told to the instance admin alone. */
export type SinkTaking =
  /** There is none. */
  | { readonly kind: "absent" }
  /** There is one, and it has not taken anything yet. */
  | { readonly kind: "not_yet" }
  /** It takes them, and did last at this time. */
  | { readonly kind: "takes"; readonly value: Timestamp }
  /** It has taken nothing since this time. */
  | { readonly kind: "takes_nothing"; readonly value: Timestamp };

/** Some of the entries of the audit log that a member may read: their own, and those of the whole instance. */
export interface AuditView {
  /**
   * The entries, in the order the log took them, the last one first. One can be of an earlier time than the one
   * after it: it had waited. There can be none, and more with `before`: they are looked for a while at a time.
   */
  readonly entries: ReadonlyArray<AuditedAction>;
  /** What the entries before these are asked for with. Absent when there are none. */
  readonly before?: Id;
  /**
   * The hash of the last record of the whole log as this was read. It changes with each entry, also with those
   * this member is not shown.
   */
  readonly head_hash: Base64Url;
  /** Whether copies of the log go to another server. */
  readonly sink: SinkTaking;
}

export type SuspensionCause =
  | "clock_jump"
  | "clock_behind"
  | "delay_disagreement";

export type DeadlineKind =
  | "adult_veto"
  | "adult_veto_cap"
  | "recovery_wait"
  | "recovery_cap"
  | "request_expiry"
  | "unlock_window";

/** A suspension of the security delays, as an adult is shown it: none of them ends before it is acknowledged. */
export interface DelaysSuspended {
  /** What names it, for its acknowledgement. */
  readonly suspension: Uint64;
  /** Names the last time the clocks came in doubt, for the same. */
  readonly last_doubt: Uint64;
  /** Why. */
  readonly cause: SuspensionCause;
  /** When it began, on the clock that was in doubt. */
  readonly since: Timestamp;
  /**
   * What the clock of the server showed before it moved, or would show without that. Absent when the server saw
   * no such time.
   */
  readonly before?: Timestamp;
  /** What it showed after. */
  readonly after: Timestamp;
  /** Whether the difference of the two was measured. When it was not, how far the clock moved is not known. */
  readonly is_measured: boolean;
  /** The delays that are held up, by what each is for. */
  readonly delays: ReadonlyArray<DeadlineKind>;
  /** Whether one of them is for a change that the member themselves asked for. */
  readonly is_own: boolean;
  /** Whether the member may acknowledge it. Somebody whose account is being recovered may not. */
  readonly may_acknowledge: boolean;
}

/** Whether the server trusts its clock. */
export interface ClockStatus {
  /** What the clock of the server shows. */
  readonly now: Timestamp;
  /** The suspension that lasts. */
  readonly suspended?: DelaysSuspended;
}

/** The suspension that an adult acknowledges, as they were shown it. */
export interface ClockToAcknowledge {
  /** What names it. */
  readonly suspension: Uint64;
  /** The last time the clocks came in doubt, which came with it. */
  readonly last_doubt: Uint64;
}

/** A member, as an alert names them. */
export interface ShownMember {
  /** The name they chose. Absent for somebody who is no member now. */
  readonly name?: string;
  /** Whether it is whoever reads the alert. */
  readonly is_you: boolean;
}

/** An alert about a member. */
export interface AboutMember {
  /** The member. */
  readonly member: ShownMember;
}

/** An alert about the clocks. */
export interface AboutClocks {
  /** What was found. */
  readonly cause: SuspensionCause;
}

/** Who did something, or whom something is for. */
export type ShownActor =
  /** The instance admin. */
  | { readonly kind: "administrator" }
  /** Root, with a command at the host. */
  | { readonly kind: "host" }
  /** A member. */
  | { readonly kind: "member"; readonly value: ShownMember };

/** An alert about an acknowledged clock jump. */
export interface AboutAcknowledgement {
  /** Who acknowledged it. */
  readonly by: ShownActor;
  /** Whether one of the delays is for a change of their own. */
  readonly is_own: boolean;
}

/** An alert about something that ends. */
export interface AboutEnd {
  /** When it ends. */
  readonly ends_at: Timestamp;
}

/** An alert about a private destination that was named. */
export interface AboutNamedServer {
  /** Its DNS name, as the instance admin typed it. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** The private range its addresses must fall in. */
  readonly range: string;
  /** The one it had until then. */
  readonly replaced?: string;
  /** When it was named. */
  readonly at: Timestamp;
}

/** An alert about a new member, for the other members. */
export interface AboutNewMember {
  /** The member. */
  readonly member: ShownMember;
  /** How many passkeys they had then. */
  readonly passkeys: Uint64;
  /** How many devices they were paired with then. */
  readonly devices: Uint64;
  /** Whether root had it begun at the host, and not the administrator in a browser. */
  readonly from_host: boolean;
}

/** An alert about a private destination that was taken back. */
export interface AboutRemovedServer {
  /** Its DNS name, as the instance admin typed it. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** Whether the remote audit sink is on that server. */
  readonly has_sink: boolean;
  /** When it was taken back. */
  readonly at: Timestamp;
}

/** An alert about a server. */
export interface AboutServer {
  /** Its DNS name, as the instance admin typed it. */
  readonly host: string;
  /** The port. */
  readonly port: Uint16;
  /** When that was done to it which the alert is about. Absent for something that lasts. */
  readonly at?: Timestamp;
}

/** An alert about a moment. */
export interface AboutMoment {
  /** When it was. */
  readonly at: Timestamp;
}

/** An alert about an adult who was added at the host and waits to be admitted. */
export interface AboutAddedAdult {
  /** The new member. */
  readonly member: ShownMember;
  /** The adult who authorised it there. */
  readonly in_name_of: ShownMember;
  /** How many passkeys the new member had then. */
  readonly passkeys: Uint64;
  /** How many devices they were paired with then. */
  readonly devices: Uint64;
}

/** An alert about an addition that ended before its time. */
export interface AboutEndedAddition {
  /** Who was to be added. */
  readonly member: ShownMember;
  /** The adult who authorised it at the host. */
  readonly in_name_of: ShownMember;
}

/** An alert about an adult who was admitted to the household. */
export interface AboutAdmittedAdult {
  /** The new member. */
  readonly member: ShownMember;
  /** The adult who answered for them: who added them, or took that over. */
  readonly answered_by: ShownMember;
}

/** An alert about an addition that another adult answers for. */
export interface AboutTakenOverAddition {
  /** Who was added. */
  readonly member: ShownMember;
  /** Who took it over, with a passkey. */
  readonly by: ShownActor;
}

/** An alert about an adult who was added and refused: either by somebody, or in the name of an adult. */
export interface AboutRefusedAdult {
  /** Who was refused. */
  readonly member: ShownMember;
  /** Who did it, with a passkey. */
  readonly by?: ShownActor;
  /** The adult whose passphrase was typed at the host, which does not say who typed it. */
  readonly in_name_of?: ShownMember;
  /** Whether that adult was the one who answered for them. */
  readonly is_own: boolean;
}

/** An alert about a member who was suspended at the host. */
export interface AboutSuspension {
  /** The member. */
  readonly member: ShownMember;
  /** The adult who authorised it there, who can be the member. */
  readonly in_name_of: ShownMember;
  /** How many passkeys they keep, which open nothing until the suspension is lifted. */
  readonly kept_passkeys: Uint64;
  /** How many devices they were paired with, none of which is any more. */
  readonly unpaired_devices: Uint64;
  /** When it was done. */
  readonly at: Timestamp;
}

/** An alert about where root asked that Vilicus listen. */
export interface AboutExposureAsked {
  /** Whether one of the addresses is public, or stands for every address of the host. */
  readonly is_public: boolean;
  /** Whether there is an overlay network. */
  readonly has_overlay: boolean;
  /** When it was asked. */
  readonly at: Timestamp;
}

/** An alert about where Vilicus listens since a change at the host. */
export interface AboutExposure {
  /** Whether it is what was asked for, and nothing else. */
  readonly is_as_asked: boolean;
  /** Whether one of the addresses is public, or stands for every address of the host. */
  readonly is_public: boolean;
  /** Whether it is reached through an overlay network too. */
  readonly has_overlay: boolean;
  /** When the change ended. */
  readonly at: Timestamp;
}

/** An alert about a further browser of a member, paired from the host. */
export interface AboutPairedDevice {
  /** The member. */
  readonly member: ShownMember;
  /** How many passkeys they had then. */
  readonly passkeys_then: Uint64;
  /** How many devices they were paired with then, that one included. */
  readonly devices_then: Uint64;
  /** When. */
  readonly at: Timestamp;
}

/** An alert about a member who lost their passkeys and was enrolled again by a command at the host. */
export interface AboutReenrollment {
  /** The member. */
  readonly member: ShownMember;
  /** How many passkeys they had before that are good no more. */
  readonly revoked_passkeys: Uint64;
  /** How many of their devices are none of theirs any more. */
  readonly revoked_devices: Uint64;
  /** How many passkeys they had then, the new one included. */
  readonly passkeys_then: Uint64;
  /** How many devices they were paired with then, the new one included. */
  readonly devices_then: Uint64;
  /** When. */
  readonly at: Timestamp;
}

/** An alert about the kill switch, triggered or lifted. */
export interface AboutKillSwitch {
  /** Who did it. */
  readonly by: ShownActor;
  /** When. */
  readonly at: Timestamp;
}

/** What somebody changed of how they come in, or of where they are alerted. */
export type ShownAccountChange =
  /** They have one passkey more. */
  | { readonly kind: "passkey_added" }
  /** They have one less. */
  | { readonly kind: "passkey_removed" }
  /** They are paired with one browser less. */
  | { readonly kind: "device_removed" }
  /** Another passphrase opens their data. */
  | { readonly kind: "passphrase" }
  /** So does another, and their keys and their recovery secret are others too. */
  | { readonly kind: "passphrase_and_keys" }
  /** They are alerted somewhere else. */
  | { readonly kind: "destination" };

/** An alert about a change of an account. */
export interface AboutAccountChange {
  /** Whose account it is, the instance admin or a member. */
  readonly whose: ShownActor;
  /** What changed. */
  readonly change: ShownAccountChange;
  /** How many passkeys they had then. */
  readonly passkeys_then: Uint64;
  /** How many devices they were paired with then. */
  readonly devices_then: Uint64;
  /** When. */
  readonly at: Timestamp;
}

/** What an alert to every adult is about. */
export type AlertToAdults =
  /** What is stored of the keys of a member is not what the Core wrote. */
  | { readonly kind: "member_key_refused"; readonly value: AboutMember }
  /** The file of the keys is not what the Core wrote. */
  | { readonly kind: "wrappers_refused" }
  /** The clocks cannot be trusted, and the security delays are suspended. */
  | { readonly kind: "security_delays_suspended"; readonly value: AboutClocks }
  /** Somebody ended that suspension. */
  | { readonly kind: "suspension_acknowledged"; readonly value: AboutAcknowledgement }
  /** The file of the keys is gone. */
  | { readonly kind: "wrappers_missing" }
  /** The counter of a passkey did not go up. */
  | { readonly kind: "passkey_counter"; readonly value: AboutMember }
  /** Nothing says whether the file of the keys is an older one. */
  | { readonly kind: "wrappers_unchecked" }
  /** The file of the keys has not the last write. */
  | { readonly kind: "wrapper_write_missing" }
  /** The file of the Core is an older copy. */
  | { readonly kind: "core_db_behind" }
  /** The certificate of the instance ends soon. */
  | { readonly kind: "certificate_expiring"; readonly value: AboutEnd }
  /** The chain of the audit log is broken. */
  | { readonly kind: "audit_chain_broken" }
  /** The Core may reach a server of the household's network. */
  | { readonly kind: "private_destination_named"; readonly value: AboutNamedServer }
  /** Somebody is a member now. */
  | { readonly kind: "member_enrolled"; readonly value: AboutNewMember }
  /** The Core may not reach a server any more. */
  | { readonly kind: "private_destination_removed"; readonly value: AboutRemovedServer }
  /** The remote audit sink was set. */
  | { readonly kind: "audit_sink_set"; readonly value: AboutServer }
  /** It was removed. */
  | { readonly kind: "audit_sink_removed"; readonly value: AboutServer }
  /** It takes nothing. */
  | { readonly kind: "audit_sink_unreached"; readonly value: AboutServer }
  /** The instance admin came back with the admin recovery code. */
  | { readonly kind: "administrator_recovered"; readonly value: AboutMoment }
  /** Another admin recovery code was asked for. */
  | { readonly kind: "admin_code_replacing"; readonly value: AboutMoment }
  /** The passkey of the instance admin was not checked. */
  | { readonly kind: "administrator_unchecked"; readonly value: AboutMoment }
  /** Somebody failed several times in a row to authorise something for a member at the host. */
  | { readonly kind: "wrong_passphrases_at_host"; readonly value: AboutMember }
  /** Another adult was added at the host. */
  | { readonly kind: "adult_added"; readonly value: AboutAddedAdult }
  /** An adult was being added, and is not. */
  | { readonly kind: "addition_ended"; readonly value: AboutEndedAddition }
  /** An adult who was added is admitted to the household. */
  | { readonly kind: "adult_admitted"; readonly value: AboutAdmittedAdult }
  /** An adult took over the addition of somebody. */
  | { readonly kind: "addition_taken_over"; readonly value: AboutTakenOverAddition }
  /** An adult refused somebody who was added. */
  | { readonly kind: "adult_refused"; readonly value: AboutRefusedAdult }
  /** A member was suspended. */
  | { readonly kind: "member_suspended"; readonly value: AboutSuspension }
  /** Root is about to change where Vilicus listens. */
  | { readonly kind: "exposure_changing"; readonly value: AboutExposureAsked }
  /** Root changed it. */
  | { readonly kind: "exposure_changed"; readonly value: AboutExposure }
  /** Root changed it, and nobody knows to what. */
  | { readonly kind: "exposure_unknown"; readonly value: AboutMoment }
  /** A further browser was paired with a member at the host. */
  | { readonly kind: "device_paired"; readonly value: AboutPairedDevice }
  /** A member who lost their passkeys was enrolled again at the host. */
  | { readonly kind: "member_reenrolled"; readonly value: AboutReenrollment }
  /** The kill switch was triggered. */
  | { readonly kind: "kill_switch_triggered"; readonly value: AboutKillSwitch }
  /** An adult lifted it. */
  | { readonly kind: "kill_switch_lifted"; readonly value: AboutKillSwitch }
  /** Somebody changed how they come in, or where they are alerted. */
  | { readonly kind: "account_changed"; readonly value: AboutAccountChange };

/** Whose data a file holds. */
export type ShownPartition =
  /** That of the household. */
  | { readonly kind: "household" }
  /** That of the home. */
  | { readonly kind: "home" }
  /** That of a member. */
  | { readonly kind: "member"; readonly value: ShownMember };

/** An alert about a file of a module. */
export interface AboutFile {
  /** The module. */
  readonly module: string;
  /** Whose data it holds. */
  readonly partition: ShownPartition;
}

/** An alert about an event that did not reach a consumer. */
export interface AboutDeadLetter {
  /** The module that sent it. */
  readonly module: string;
  /** Whose data its file holds. */
  readonly partition: ShownPartition;
  /** The consumer, `<module>.<consumer>`. */
  readonly consumer: string;
  /** The dead letter that the event is now. */
  readonly dead_letter: Id;
}

/** An alert about a file that had no space for its migration. */
export interface AboutSpace {
  /** The module. */
  readonly module: string;
  /** Whose data the file holds. */
  readonly partition: ShownPartition;
  /** The bytes that were free. */
  readonly available: Uint64;
  /** The bytes that were needed. */
  readonly required: Uint64;
}

/** An alert about a consumer of events. */
export interface AboutConsumer {
  /** The module. */
  readonly module: string;
  /** Whose data its file holds. */
  readonly partition: ShownPartition;
  /** The consumer, `<module>.<consumer>`. */
  readonly consumer: string;
}

/** An alert about a socket of the Core. */
export interface AboutSocket {
  /** The socket, as the log names it. */
  readonly socket: string;
}

/** An alert about an audit log in the place of another. */
export interface AboutReplacedLog {
  /** How many entries the one before had at least, when that is known. */
  readonly entries_before?: Uint64;
  /** How many were replaced. */
  readonly logs: Uint64;
}

/** An alert about an audit log whose end is missing. */
export interface AboutCutLog {
  /** How many entries it had. */
  readonly entries_before: Uint64;
  /** How many it has. */
  readonly entries_now: Uint64;
}

/** The same, for the instance admin. */
export interface AboutEnrollment {
  /** The member. */
  readonly member: ShownMember;
  /** Whether root had it begun at the host, and not the administrator in a browser. */
  readonly from_host: boolean;
}

/** An alert about somebody, the instance admin or a member. */
export interface AboutRecipient {
  /** Whom it is about. */
  readonly recipient: ShownActor;
}

/** The same, for whose account it is. */
export interface AboutOwnAccountChange {
  /** What changed. */
  readonly change: ShownAccountChange;
  /** How many passkeys they had then. */
  readonly passkeys_then: Uint64;
  /** How many devices they were paired with then. */
  readonly devices_then: Uint64;
  /** When. */
  readonly at: Timestamp;
}

/** What an alert to the instance admin is about. */
export type AlertToAdministrator =
  /** A migration of a file failed. */
  | { readonly kind: "migration_failed"; readonly value: AboutFile }
  /** A file is newer than the code. */
  | { readonly kind: "newer_than_code"; readonly value: AboutFile }
  /** An event failed each delivery. */
  | { readonly kind: "dead_letter"; readonly value: AboutDeadLetter }
  /** The code of a module failed. */
  | { readonly kind: "module_faulted"; readonly value: AboutFile }
  /** An event waited too long. */
  | { readonly kind: "event_expired"; readonly value: AboutDeadLetter }
  /** There was no space for a migration. */
  | { readonly kind: "no_space_to_migrate"; readonly value: AboutSpace }
  /** A file is not served. */
  | { readonly kind: "file_not_served"; readonly value: AboutFile }
  /** A row of an outbox cannot be read. */
  | { readonly kind: "malformed_outbox_row"; readonly value: AboutFile }
  /** A link was refused. */
  | { readonly kind: "link_refused"; readonly value: AboutFile }
  /** A consumer does not end. */
  | { readonly kind: "consumer_stuck"; readonly value: AboutConsumer }
  /** The clocks moved while no delay was pending. */
  | { readonly kind: "clocks_moved"; readonly value: AboutClocks }
  /** The file of the Core was opened late. */
  | { readonly kind: "core_db_opened_late" }
  /** A socket refused a process that had no business there. */
  | { readonly kind: "intruder_refused"; readonly value: AboutSocket }
  /** A client keeps a socket busy. */
  | { readonly kind: "socket_stuck"; readonly value: AboutSocket }
  /** The egress proxy does not work. */
  | { readonly kind: "egress_proxy_away" }
  /** The audit writer does not record. */
  | { readonly kind: "audit_writer_away" }
  /** The audit spool is full. */
  | { readonly kind: "audit_spool_full" }
  /** An entry of the audit spool was changed. */
  | { readonly kind: "audit_spool_altered" }
  /** An entry may be missing in the audit log. */
  | { readonly kind: "audit_entry_lost" }
  /** An entry is not recorded. */
  | { readonly kind: "audit_entry_refused" }
  /** Another audit log took the place of the last one. */
  | { readonly kind: "audit_log_replaced"; readonly value: AboutReplacedLog }
  /** The audit log lost its end. */
  | { readonly kind: "audit_end_lost"; readonly value: AboutCutLog }
  /** Nothing says whether the audit log has its end. */
  | { readonly kind: "audit_end_unchecked" }
  /** The chain of the audit log is broken. */
  | { readonly kind: "audit_chain_broken" }
  /** The chain of the audit log was not checked for long. */
  | { readonly kind: "audit_chain_unchecked" }
  /** Somebody is the first member now. */
  | { readonly kind: "member_enrolled"; readonly value: AboutEnrollment }
  /** The files have a household that this instance does not know. */
  | { readonly kind: "household_unknown" }
  /** The Gateway has no socket of the Core. */
  | { readonly kind: "gateway_socket_missing" }
  /** The certificate of the instance ends soon. */
  | { readonly kind: "certificate_expiring"; readonly value: AboutEnd }
  /** There were too many notifications. */
  | { readonly kind: "notifications_held"; readonly value: AboutRecipient }
  /** The passkey of the instance admin was not checked. */
  | { readonly kind: "administrator_unchecked"; readonly value: AboutMoment }
  /** How the instance admin comes in, or where they are alerted, was changed. */
  | { readonly kind: "account_changed"; readonly value: AboutOwnAccountChange }
  /** Alerts were dropped. */
  | { readonly kind: "alerts_dropped" };

/** What an alert is about, and for whom it was raised. */
export type AlertSubject =
  /** It is for every adult. The instance admin has it too while there is none. */
  | { readonly kind: "adults"; readonly value: AlertToAdults }
  /** It is for the instance admin. */
  | { readonly kind: "administrator"; readonly value: AlertToAdministrator };

/** An alert. */
export interface ShownAlert {
  /** What names it, to mark it as seen. */
  readonly id: Uint64;
  /** What it is about. */
  readonly subject: AlertSubject;
  /** Whether it is about security. */
  readonly is_security: boolean;
  /** When it was first raised. */
  readonly raised_at: Timestamp;
  /** When it was last raised. */
  readonly last_raised_at: Timestamp;
  /** How many times it was raised. */
  readonly times: Uint64;
  /** Since when what it is about is over. Absent while it lasts, and where the server cannot know. */
  readonly over_at?: Timestamp;
  /** Whether whoever reads it marked it as seen since it was last raised. */
  readonly is_seen: boolean;
}

/** The alerts of an account that somebody did not mark as seen. */
export interface UnseenAlerts {
  /** How many there are. */
  readonly all: Uint64;
  /** How many of them are about security. */
  readonly security: Uint64;
}

/** The alerts for the account of a session. */
export interface AlertList {
  /** They are in the order they were last raised, the last one first. */
  readonly alerts: ReadonlyArray<ShownAlert>;
  /**
   * How many are left out, for want of room. Those that are not seen come before the others, and those about
   * security first.
   */
  readonly left_out: UnseenAlerts;
  /** How many are left out that were marked as seen. */
  readonly left_out_seen: Uint64;
  /** Whether the account waits to be admitted to the household, and has the alerts about itself alone. */
  readonly is_waiting: boolean;
  /** How many passkeys the account has now. */
  readonly passkeys: Uint64;
  /** How many devices it is paired with now. */
  readonly devices: Uint64;
}

/** An alert that was read. */
export interface SeenAlert {
  /** What names it. */
  readonly id: Uint64;
  /** How many times it had been raised then. One that was raised again since is not seen. */
  readonly times: Uint64;
}

/** The alerts that somebody marks as seen. */
export interface SeenAlerts {
  /** They. */
  readonly alerts: ReadonlyArray<SeenAlert>;
}

/** The kill switch, while it holds. */
export interface KillSwitchInForce {
  /** Names the last time it was triggered, for the one who lifts it. */
  readonly switch: Id;
  /** When that was. Absent when it is not stored. */
  readonly since?: Timestamp;
  /** Whether it is stored. If not, it holds until the server restarts, and no longer. */
  readonly is_kept: boolean;
  /** Whether the member may lift it: an adult whose account is not being recovered. */
  readonly may_lift: boolean;
}

/** Whether the kill switch holds. */
export interface KillSwitchStatus {
  /** The one that holds. */
  readonly in_force?: KillSwitchInForce;
}

/** What the kill switch stops. */
export type KillSwitchScope =
  /** Every assistant, every plugin, and what every member unlocked. */
  | { readonly kind: "everything" };

/** The kill switch that an adult lifts, as they were shown it. */
export interface KillSwitchToLift {
  /** Names the last time it was triggered. */
  readonly switch: Id;
}

/** A link of external content. Both of its parts are what a stranger wrote. */
export interface ExternalLink {
  /**
   * What the content shows for it, cut when it is long, without the characters that change the order of others
   * or show nothing. It may be empty.
   */
  readonly shown: string;
  /**
   * Where it leads, as a browser reads it: whole, and in ASCII, what is not being percent-encoded. It may be no
   * address of a page, or none at all. Absent when it is too long to be shown.
   */
  readonly address?: string;
}

/** Where the links of external content lead. Nothing in the frame of the content can be followed (D139). */
export interface ExternalLinks {
  /** The links that go somewhere, in the order of the content. */
  readonly links: ReadonlyArray<ExternalLink>;
  /**
   * Whether the frame shows all of the text. It does not when the content is too long, or when something in it
   * that is not shown takes the rest with it.
   */
  readonly is_whole: boolean;
  /** Whether these are all the links there are in what the frame shows: no more than some are told. */
  readonly has_all_links: boolean;
  /**
   * What the frame is asked for with: good for a minute, once, for this content and this session. Absent where
   * the Gateway serves no frame: a browser would have a page of its own there, and a client shows none.
   */
  readonly frame_ticket?: Base64Url;
}

/** Every request a client can make. The path of one that takes an id goes on with `/` and the id, and one that is in a session is signed. */
export const routes = {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  instance: { method: "GET", path: "/api/v1/instance", takesId: false, changesState: false, inSession: false },
  /** How far the setup of the instance is. It is there until the instance has its first administrator. */
  setup: { method: "GET", path: "/api/v1/setup", takesId: false, changesState: false, inSession: false },
  /** Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads. */
  openSetup: { method: "POST", path: "/api/v1/setup/open", takesId: false, changesState: true, inSession: false },
  /**
   * Says what the instance is to be called. It is called so only once a browser reached it under that name, and
   * another one can be said until then.
   */
  chooseName: { method: "POST", path: "/api/v1/setup/name", takesId: false, changesState: true, inSession: false },
  /**
   * What shows that a browser reached the instance under the name chosen for it. It is asked there, by the setup
   * page at the address, whose browser has to take the certificate of the name for that.
   */
  setupMark: { method: "GET", path: "/api/v1/setup/mark", takesId: false, changesState: false, inSession: false },
  /** Gives the instance its name, and its certificate for good. The setup page at the address ends with it. */
  confirmName: { method: "POST", path: "/api/v1/setup/name/confirm", takesId: false, changesState: true, inSession: false },
  /** Begins the registration of the first passkey, for this browser alone. */
  beginAdministrator: { method: "POST", path: "/api/v1/setup/administrator/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Stores that passkey with the key of this browser, and ends the setup. Both are stored, or neither is, and then
   * the setup goes on.
   */
  makeAdministrator: { method: "POST", path: "/api/v1/setup/administrator", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the admin token, which root is given for the admin recovery code, and lets this browser alone make the
   * administrator another passkey. The recovery code itself is taken by no route.
   */
  openRecovery: { method: "POST", path: "/api/v1/admin/recovery/open", takesId: false, changesState: true, inSession: false },
  /** Begins the registration of that passkey, for this browser alone. */
  beginRecovery: { method: "POST", path: "/api/v1/admin/recovery/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Stores that passkey with the key of this browser, in the place of every passkey and device of the administrator,
   * whose sessions end. All of it is done, or nothing is.
   */
  recover: { method: "POST", path: "/api/v1/admin/recovery", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the enrollment token, which root is given for the admin recovery code or for the passphrase of an adult, and
   * lets this browser alone make the passkey of the first member, or of the one who is added. It is told whom root
   * named. The token is looked at before anything is asked of that person.
   */
  openHostEnrollment: { method: "POST", path: "/api/v1/enrollment/host/open", takesId: false, changesState: true, inSession: false },
  /** Has this browser make that passkey. It can be asked again when none was made. */
  beginHostEnrollment: { method: "POST", path: "/api/v1/enrollment/host/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Brings that passkey and the key this browser has for the new member. A session of theirs opens, which does nothing
   * but this enrollment until it is finished. Nothing is stored yet.
   */
  enrollFromHost: { method: "POST", path: "/api/v1/enrollment/host", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the token of a re-enrollment, which root is given for the passphrase of the member, and lets this browser alone
   * go on with it. The passphrase is asked for here too, and nothing of theirs changes before the last step.
   */
  openReenrollment: { method: "POST", path: "/api/v1/reenrollment/open", takesId: false, changesState: true, inSession: false },
  /** How far the re-enrollment of this browser is. */
  reenrollment: { method: "GET", path: "/api/v1/reenrollment", takesId: false, changesState: false, inSession: false },
  /** Shows with the passphrase of the member that they are there. A few wrong ones end the re-enrollment. */
  proveReenrollment: { method: "POST", path: "/api/v1/reenrollment/passphrase", takesId: false, changesState: true, inSession: false },
  /** Begins the passkey of the re-enrollment. It can be asked again until all is done, and the one before is over. */
  beginReenrollmentPasskey: { method: "POST", path: "/api/v1/reenrollment/challenge", takesId: false, changesState: false, inSession: false },
  /** Brings that passkey and the key this browser has for the member. Nothing is stored yet. */
  takeReenrollmentPasskey: { method: "POST", path: "/api/v1/reenrollment/passkey", takesId: false, changesState: true, inSession: false },
  /** Has a test sent to where the member is alerted, or to where they want to be. */
  testReenrollmentDestination: { method: "POST", path: "/api/v1/reenrollment/destination/test", takesId: false, changesState: true, inSession: false },
  /** Types what the test showed there. */
  confirmReenrollmentDestination: { method: "POST", path: "/api/v1/reenrollment/destination", takesId: false, changesState: true, inSession: false },
  /**
   * Ends the re-enrollment: the passkey and this browser are stored, every other passkey and device goes but for those
   * that are named here, and every session of the member ends. All of it is done, or nothing is.
   */
  completeReenrollment: { method: "POST", path: "/api/v1/reenrollment/complete", takesId: false, changesState: true, inSession: false },
  /**
   * Brings the key of a browser that is to be paired, with the pairing code that root was given at the host. The
   * same code and key again are answered as before. Any other code is refused in the same words.
   */
  openPairing: { method: "POST", path: "/api/v1/pairing/open", takesId: false, changesState: true, inSession: false },
  /** Whether the number of that browser was typed at the host, by the id it was given. */
  pairing: { method: "GET", path: "/api/v1/pairing", takesId: true, changesState: false, inSession: false },
  /** Begins a login. The server keeps nothing of it. */
  loginChallenge: { method: "POST", path: "/api/v1/login/challenge", takesId: false, changesState: false, inSession: false },
  /** Gives a paired device, by its id, what it signs to log its member in. */
  deviceNonce: { method: "GET", path: "/api/v1/login/device", takesId: true, changesState: false, inSession: false },
  /** Logs a member in, on a device that is paired with them. The session is in a cookie no script reads. */
  login: { method: "POST", path: "/api/v1/login", takesId: false, changesState: true, inSession: false },
  /** Begins the check of the passkey of the administrator, which opens no session. The server keeps nothing of it. */
  checkChallenge: { method: "POST", path: "/api/v1/check/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Gives the number that the command at the host asks for, to whoever has that passkey. To anybody else it says the
   * same whether the command runs or not.
   */
  checkPasskey: { method: "POST", path: "/api/v1/check", takesId: false, changesState: true, inSession: false },
  /** Who is logged in. It does not make the session last longer. */
  session: { method: "GET", path: "/api/v1/session", takesId: false, changesState: false, inSession: true },
  /**
   * The id that the device signs in each request of the session. It is another after each passkey the member uses in
   * it, and the one before is good for this question alone, until the new one is used.
   */
  sessionId: { method: "GET", path: "/api/v1/session/id", takesId: false, changesState: false, inSession: true },
  /**
   * Opens the stream of the changes that the member may read, as server-sent events: the data of each is one
   * answer. It is the one stream of the session, and does not make the session last longer.
   */
  changes: { method: "GET", path: "/api/v1/changes", takesId: false, changesState: false, inSession: true },
  /** Begins the proof that the member of the session is still there. The server keeps nothing of it. */
  proofChallenge: { method: "POST", path: "/api/v1/session/proof/challenge", takesId: false, changesState: false, inSession: true },
  /** Proves it, and the session goes on. */
  prove: { method: "POST", path: "/api/v1/session/proof", takesId: false, changesState: true, inSession: true },
  /**
   * Has a test notification sent to where whoever is logged in wants to be alerted. It is asked for again as often as
   * it takes, and nothing is kept before its reference came back.
   */
  testDestination: { method: "POST", path: "/api/v1/destination", takesId: false, changesState: true, inSession: true },
  /**
   * Has one sent to where the administrator is alerted already, once they came back and have to say whether that is
   * still theirs. Nothing is confirmed first, since nothing would change.
   */
  testDestinationAgain: { method: "POST", path: "/api/v1/admin/destination/again", takesId: false, changesState: false, inSession: true },
  /** Shows that the test notification arrived: from then on they are alerted there, and nowhere else. */
  confirmDestination: { method: "POST", path: "/api/v1/destination/confirm", takesId: false, changesState: true, inSession: true },
  /**
   * Makes the secret that opens the backups, for the administrator, once the setup waits for it. One that was shown
   * before and not confirmed is over.
   */
  beginBackupSecret: { method: "POST", path: "/api/v1/admin/setup/backup-secret", takesId: false, changesState: false, inSession: true },
  /** Shows that it was written down. Only then backups are made for it. */
  confirmBackupSecret: { method: "POST", path: "/api/v1/admin/setup/backup-secret/confirm", takesId: false, changesState: true, inSession: true },
  /**
   * Asks to have the admin recovery code replaced, which was lost or read by somebody else. Nothing changes before
   * the administrator confirmed it, and the code there is works until the server has made the next one.
   */
  replaceRecoveryCode: { method: "POST", path: "/api/v1/admin/recovery-code/replace", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to enroll the first member, for the administrator, once the setup waits for it. Nothing begins before they
   * confirmed whose name it is. One that was begun before and not finished is over then, and leaves nothing.
   */
  beginEnrollment: { method: "POST", path: "/api/v1/enrollment", takesId: false, changesState: true, inSession: true },
  /**
   * Has this browser make the passkey of the member whose enrollment the administrator confirmed in this session. It
   * can be asked again when none was made.
   */
  beginMemberPasskey: { method: "POST", path: "/api/v1/enrollment/passkey/begin", takesId: false, changesState: false, inSession: true },
  /**
   * Brings the passkey of the new member and the key this browser has for them. The session of the administrator ends,
   * and one of the new member opens, which does nothing but this enrollment until it is finished. Nothing is stored yet.
   */
  openEnrollment: { method: "POST", path: "/api/v1/enrollment/passkey", takesId: false, changesState: true, inSession: true },
  /** Chooses the passphrase of the new member. */
  setPassphrase: { method: "POST", path: "/api/v1/enrollment/passphrase", takesId: false, changesState: true, inSession: true },
  /** Makes the recovery secret of the new member. One that was shown before and not confirmed is over. */
  beginRecoverySecret: { method: "POST", path: "/api/v1/enrollment/recovery-secret", takesId: false, changesState: false, inSession: true },
  /** Shows that it was written down. */
  confirmRecoverySecret: { method: "POST", path: "/api/v1/enrollment/recovery-secret/confirm", takesId: false, changesState: true, inSession: true },
  /** Has a test notification sent to where the new member wants to be alerted. */
  testMemberDestination: { method: "POST", path: "/api/v1/enrollment/destination", takesId: false, changesState: true, inSession: true },
  /** Shows that it arrived, which finishes the enrollment: the member is stored whole, signed in and unlocked. */
  finishEnrollment: { method: "POST", path: "/api/v1/enrollment/finish", takesId: false, changesState: true, inSession: true },
  /** Unlocks the data of the member with their passphrase, or has it stay unlocked until another time. */
  unlock: { method: "POST", path: "/api/v1/unlock", takesId: false, changesState: true, inSession: true },
  /** Locks it at once, wherever it was unlocked. */
  lock: { method: "POST", path: "/api/v1/lock", takesId: false, changesState: true, inSession: true },
  /** What somebody sees of their own account: their passkeys, their devices and where they are alerted. */
  profile: { method: "GET", path: "/api/v1/profile", takesId: false, changesState: false, inSession: true },
  /** Changes the language of the member, on every device of theirs. Nothing is confirmed for it. */
  setLanguage: { method: "POST", path: "/api/v1/profile/language", takesId: false, changesState: true, inSession: true },
  /** Begins another passkey for whoever is logged in. */
  beginPasskey: { method: "POST", path: "/api/v1/profile/passkeys/begin", takesId: false, changesState: false, inSession: true },
  /** Brings it. It is theirs once they confirmed it with one that they have. */
  addPasskey: { method: "POST", path: "/api/v1/profile/passkeys/add", takesId: false, changesState: true, inSession: true },
  /** Asks to remove a passkey. The last one is not removed. */
  removePasskey: { method: "POST", path: "/api/v1/profile/passkeys/remove", takesId: false, changesState: true, inSession: true },
  /** Asks for another passphrase in the place of the one there is, of a member whose data is unlocked. */
  changePassphrase: { method: "POST", path: "/api/v1/profile/passphrase", takesId: false, changesState: true, inSession: true },
  /** Shows that the next recovery secret was written down, where the keys of the member change too. */
  confirmNewRecoverySecret: { method: "POST", path: "/api/v1/profile/passphrase/recovery-secret", takesId: false, changesState: true, inSession: true },
  /** Logs out. */
  logout: { method: "POST", path: "/api/v1/logout", takesId: false, changesState: true, inSession: true },
  /** Confirms a request that waits for it, which the server then executes. */
  stepUp: { method: "POST", path: "/api/v1/step-up", takesId: false, changesState: true, inSession: true },
  /** The private destinations, for the instance admin. */
  privateDestinations: { method: "GET", path: "/api/v1/private-destinations", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to name a private destination, in the place of the one of that host and port. Nothing is changed before
   * the instance admin confirmed it.
   */
  namePrivateDestination: { method: "POST", path: "/api/v1/private-destinations/name", takesId: false, changesState: true, inSession: true },
  /** Asks to take a private destination back. Nothing is changed before the instance admin confirmed it. */
  removePrivateDestination: { method: "POST", path: "/api/v1/private-destinations/remove", takesId: false, changesState: true, inSession: true },
  /** The adults who were added and wait, for the adults of the household and for who waits. */
  pendingAdditions: { method: "GET", path: "/api/v1/additions", takesId: false, changesState: false, inSession: true },
  /** Asks to refuse an adult who was added. Nothing is changed before the adult who asks confirmed it. */
  refuseAddition: { method: "POST", path: "/api/v1/additions/refuse", takesId: false, changesState: true, inSession: true },
  /** Asks to take over an addition whose adult is suspended. Nothing is changed before the adult who asks confirmed it. */
  takeOverAddition: { method: "POST", path: "/api/v1/additions/take-over", takesId: false, changesState: true, inSession: true },
  /** The members, for the instance admin. */
  members: { method: "GET", path: "/api/v1/members", takesId: false, changesState: false, inSession: true },
  /** The browsers and other devices that are paired with the member who asks. */
  devices: { method: "GET", path: "/api/v1/devices", takesId: false, changesState: false, inSession: true },
  /** Removes one of them, with its sessions. It is done at once: it takes access away alone. */
  removeDevice: { method: "POST", path: "/api/v1/devices/remove", takesId: false, changesState: true, inSession: true },
  /** The remote audit sink, for the instance admin. */
  auditSink: { method: "GET", path: "/api/v1/audit-sink", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to set the remote audit sink, in the place of the one there is. Nothing is changed before the instance
   * admin confirmed it.
   */
  setAuditSink: { method: "POST", path: "/api/v1/audit-sink/set", takesId: false, changesState: true, inSession: true },
  /** Asks to remove the remote audit sink. Nothing is changed before the instance admin confirmed it. */
  removeAuditSink: { method: "POST", path: "/api/v1/audit-sink/remove", takesId: false, changesState: true, inSession: true },
  /** The last entries of the audit log that the member may read, and what says how the whole log stands. */
  auditLog: { method: "GET", path: "/api/v1/audit-log", takesId: false, changesState: false, inSession: true },
  /** Those before, for the `before` of a page that this member was given. */
  auditLogBefore: { method: "GET", path: "/api/v1/audit-log/before", takesId: true, changesState: false, inSession: true },
  /** Whether the server trusts its clock, or an adult has to look at it. */
  clock: { method: "GET", path: "/api/v1/clock", takesId: false, changesState: false, inSession: true },
  /** Asks to acknowledge that the clock jumped. Nothing is changed before the adult confirmed it. */
  acknowledgeClock: { method: "POST", path: "/api/v1/clock/acknowledge", takesId: false, changesState: true, inSession: true },
  /** The alerts for the account of the session. */
  alerts: { method: "GET", path: "/api/v1/alerts", takesId: false, changesState: false, inSession: true },
  /** How many of them it did not mark as seen. */
  unseenAlerts: { method: "GET", path: "/api/v1/alerts/unseen", takesId: false, changesState: false, inSession: true },
  /** Marks alerts as seen, for this account alone. It acknowledges nothing of what they are about. */
  markAlertsSeen: { method: "POST", path: "/api/v1/alerts/seen", takesId: false, changesState: true, inSession: true },
  /** Whether the kill switch holds. */
  killSwitch: { method: "GET", path: "/api/v1/kill-switch", takesId: false, changesState: false, inSession: true },
  /** Triggers the kill switch, at once and without a confirmation by the server. */
  triggerKillSwitch: { method: "POST", path: "/api/v1/kill-switch/trigger", takesId: false, changesState: true, inSession: true },
  /** Asks to resume after the kill switch. Nothing is changed before the adult confirmed it. */
  resume: { method: "POST", path: "/api/v1/kill-switch/resume", takesId: false, changesState: true, inSession: true },
  /**
   * Where the links of external content lead, which a client shows beside the frame of the content, and what the
   * frame is asked for with.
   */
  externalLinks: { method: "GET", path: "/api/v1/external-content", takesId: true, changesState: false, inSession: true },
} as const;

/** What is sent to each of those that change something. The others take no body. */
export interface Calls {
  /** Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads. */
  readonly openSetup: Call<SetupCode>;
  /**
   * Says what the instance is to be called. It is called so only once a browser reached it under that name, and
   * another one can be said until then.
   */
  readonly chooseName: Call<NewName>;
  /** Gives the instance its name, and its certificate for good. The setup page at the address ends with it. */
  readonly confirmName: Call<ReachedName>;
  /**
   * Stores that passkey with the key of this browser, and ends the setup. Both are stored, or neither is, and then
   * the setup goes on.
   */
  readonly makeAdministrator: Call<MadePasskey>;
  /**
   * Gives the admin token, which root is given for the admin recovery code, and lets this browser alone make the
   * administrator another passkey. The recovery code itself is taken by no route.
   */
  readonly openRecovery: Call<SetupCode>;
  /**
   * Stores that passkey with the key of this browser, in the place of every passkey and device of the administrator,
   * whose sessions end. All of it is done, or nothing is.
   */
  readonly recover: Call<MadePasskey>;
  /**
   * Gives the enrollment token, which root is given for the admin recovery code or for the passphrase of an adult, and
   * lets this browser alone make the passkey of the first member, or of the one who is added. It is told whom root
   * named. The token is looked at before anything is asked of that person.
   */
  readonly openHostEnrollment: Call<SetupCode>;
  /**
   * Brings that passkey and the key this browser has for the new member. A session of theirs opens, which does nothing
   * but this enrollment until it is finished. Nothing is stored yet.
   */
  readonly enrollFromHost: Call<MadePasskey>;
  /**
   * Gives the token of a re-enrollment, which root is given for the passphrase of the member, and lets this browser alone
   * go on with it. The passphrase is asked for here too, and nothing of theirs changes before the last step.
   */
  readonly openReenrollment: Call<SetupCode>;
  /** Shows with the passphrase of the member that they are there. A few wrong ones end the re-enrollment. */
  readonly proveReenrollment: Call<TypedPassphrase>;
  /** Brings that passkey and the key this browser has for the member. Nothing is stored yet. */
  readonly takeReenrollmentPasskey: Call<MadePasskey>;
  /** Has a test sent to where the member is alerted, or to where they want to be. */
  readonly testReenrollmentDestination: Call<ReenrollmentTest>;
  /** Types what the test showed there. */
  readonly confirmReenrollmentDestination: Call<TypedReference>;
  /**
   * Ends the re-enrollment: the passkey and this browser are stored, every other passkey and device goes but for those
   * that are named here, and every session of the member ends. All of it is done, or nothing is.
   */
  readonly completeReenrollment: Call<KeptWaysIn>;
  /**
   * Brings the key of a browser that is to be paired, with the pairing code that root was given at the host. The
   * same code and key again are answered as before. Any other code is refused in the same words.
   */
  readonly openPairing: Call<DeviceToPair>;
  /** Logs a member in, on a device that is paired with them. The session is in a cookie no script reads. */
  readonly login: Call<Login>;
  /**
   * Gives the number that the command at the host asks for, to whoever has that passkey. To anybody else it says the
   * same whether the command runs or not.
   */
  readonly checkPasskey: Call<PasskeyCheck>;
  /** Proves it, and the session goes on. */
  readonly prove: Call<SessionProof>;
  /**
   * Has a test notification sent to where whoever is logged in wants to be alerted. It is asked for again as often as
   * it takes, and nothing is kept before its reference came back.
   */
  readonly testDestination: Call<PushDestination>;
  /** Shows that the test notification arrived: from then on they are alerted there, and nowhere else. */
  readonly confirmDestination: Call<TypedReference>;
  /** Shows that it was written down. Only then backups are made for it. */
  readonly confirmBackupSecret: Call<RetypedGroups>;
  /**
   * Asks to enroll the first member, for the administrator, once the setup waits for it. Nothing begins before they
   * confirmed whose name it is. One that was begun before and not finished is over then, and leaves nothing.
   */
  readonly beginEnrollment: Call<NewMember>;
  /**
   * Brings the passkey of the new member and the key this browser has for them. The session of the administrator ends,
   * and one of the new member opens, which does nothing but this enrollment until it is finished. Nothing is stored yet.
   */
  readonly openEnrollment: Call<MadePasskey>;
  /** Chooses the passphrase of the new member. */
  readonly setPassphrase: Call<NewPassphrase>;
  /** Shows that it was written down. */
  readonly confirmRecoverySecret: Call<RetypedGroups>;
  /** Has a test notification sent to where the new member wants to be alerted. */
  readonly testMemberDestination: Call<PushDestination>;
  /** Shows that it arrived, which finishes the enrollment: the member is stored whole, signed in and unlocked. */
  readonly finishEnrollment: Call<TypedReference>;
  /** Unlocks the data of the member with their passphrase, or has it stay unlocked until another time. */
  readonly unlock: Call<UnlockRequest>;
  /** Locks it at once, wherever it was unlocked. */
  readonly lock: Call<LockScope>;
  /** Changes the language of the member, on every device of theirs. Nothing is confirmed for it. */
  readonly setLanguage: Call<ChosenLanguage>;
  /** Brings it. It is theirs once they confirmed it with one that they have. */
  readonly addPasskey: Call<PasskeyToAdd>;
  /** Asks to remove a passkey. The last one is not removed. */
  readonly removePasskey: Call<PasskeyToRemove>;
  /** Asks for another passphrase in the place of the one there is, of a member whose data is unlocked. */
  readonly changePassphrase: Call<PassphraseChange>;
  /** Shows that the next recovery secret was written down, where the keys of the member change too. */
  readonly confirmNewRecoverySecret: Call<RetypedGroups>;
  /** Logs out. */
  readonly logout: Call<LogoutScope>;
  /** Confirms a request that waits for it, which the server then executes. */
  readonly stepUp: Call<StepUp>;
  /**
   * Asks to name a private destination, in the place of the one of that host and port. Nothing is changed before
   * the instance admin confirmed it.
   */
  readonly namePrivateDestination: Call<DestinationToName>;
  /** Asks to take a private destination back. Nothing is changed before the instance admin confirmed it. */
  readonly removePrivateDestination: Call<DestinationToRemove>;
  /** Asks to refuse an adult who was added. Nothing is changed before the adult who asks confirmed it. */
  readonly refuseAddition: Call<AdditionToSettle>;
  /** Asks to take over an addition whose adult is suspended. Nothing is changed before the adult who asks confirmed it. */
  readonly takeOverAddition: Call<AdditionToSettle>;
  /** Removes one of them, with its sessions. It is done at once: it takes access away alone. */
  readonly removeDevice: Call<DeviceToRemove>;
  /**
   * Asks to set the remote audit sink, in the place of the one there is. Nothing is changed before the instance
   * admin confirmed it.
   */
  readonly setAuditSink: Call<SinkToSet>;
  /** Asks to remove the remote audit sink. Nothing is changed before the instance admin confirmed it. */
  readonly removeAuditSink: Call<SinkToRemove>;
  /** Asks to acknowledge that the clock jumped. Nothing is changed before the adult confirmed it. */
  readonly acknowledgeClock: Call<ClockToAcknowledge>;
  /** Marks alerts as seen, for this account alone. It acknowledges nothing of what they are about. */
  readonly markAlertsSeen: Call<SeenAlerts>;
  /** Triggers the kill switch, at once and without a confirmation by the server. */
  readonly triggerKillSwitch: Call<KillSwitchScope>;
  /** Asks to resume after the kill switch. Nothing is changed before the adult confirmed it. */
  readonly resume: Call<KillSwitchToLift>;
}

/** What each of them is answered, when it is not an `ApiError`. */
export interface Answers {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  readonly instance: InstanceState;
  /** How far the setup of the instance is. It is there until the instance has its first administrator. */
  readonly setup: SetupState;
  /** Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads. */
  readonly openSetup: SetupState;
  /**
   * Says what the instance is to be called. It is called so only once a browser reached it under that name, and
   * another one can be said until then.
   */
  readonly chooseName: SetupState;
  /**
   * What shows that a browser reached the instance under the name chosen for it. It is asked there, by the setup
   * page at the address, whose browser has to take the certificate of the name for that.
   */
  readonly setupMark: SetupMark;
  /** Gives the instance its name, and its certificate for good. The setup page at the address ends with it. */
  readonly confirmName: SetupState;
  /** Begins the registration of the first passkey, for this browser alone. */
  readonly beginAdministrator: NewPasskey;
  /**
   * Stores that passkey with the key of this browser, and ends the setup. Both are stored, or neither is, and then
   * the setup goes on.
   */
  readonly makeAdministrator: SetupEnd;
  /**
   * Gives the admin token, which root is given for the admin recovery code, and lets this browser alone make the
   * administrator another passkey. The recovery code itself is taken by no route.
   */
  readonly openRecovery: RecoveryStep;
  /** Begins the registration of that passkey, for this browser alone. */
  readonly beginRecovery: NewPasskey;
  /**
   * Stores that passkey with the key of this browser, in the place of every passkey and device of the administrator,
   * whose sessions end. All of it is done, or nothing is.
   */
  readonly recover: RecoveryStep;
  /**
   * Gives the enrollment token, which root is given for the admin recovery code or for the passphrase of an adult, and
   * lets this browser alone make the passkey of the first member, or of the one who is added. It is told whom root
   * named. The token is looked at before anything is asked of that person.
   */
  readonly openHostEnrollment: NamedMember;
  /** Has this browser make that passkey. It can be asked again when none was made. */
  readonly beginHostEnrollment: NewPasskey;
  /**
   * Brings that passkey and the key this browser has for the new member. A session of theirs opens, which does nothing
   * but this enrollment until it is finished. Nothing is stored yet.
   */
  readonly enrollFromHost: LoggedIn;
  /**
   * Gives the token of a re-enrollment, which root is given for the passphrase of the member, and lets this browser alone
   * go on with it. The passphrase is asked for here too, and nothing of theirs changes before the last step.
   */
  readonly openReenrollment: Reenrollment;
  /** How far the re-enrollment of this browser is. */
  readonly reenrollment: Reenrollment;
  /** Shows with the passphrase of the member that they are there. A few wrong ones end the re-enrollment. */
  readonly proveReenrollment: Reenrollment;
  /** Begins the passkey of the re-enrollment. It can be asked again until all is done, and the one before is over. */
  readonly beginReenrollmentPasskey: ReenrollmentPasskey;
  /** Brings that passkey and the key this browser has for the member. Nothing is stored yet. */
  readonly takeReenrollmentPasskey: Reenrollment;
  /** Has a test sent to where the member is alerted, or to where they want to be. */
  readonly testReenrollmentDestination: Reenrollment;
  /** Types what the test showed there. */
  readonly confirmReenrollmentDestination: Reenrollment;
  /**
   * Ends the re-enrollment: the passkey and this browser are stored, every other passkey and device goes but for those
   * that are named here, and every session of the member ends. All of it is done, or nothing is.
   */
  readonly completeReenrollment: Reenrollment;
  /**
   * Brings the key of a browser that is to be paired, with the pairing code that root was given at the host. The
   * same code and key again are answered as before. Any other code is refused in the same words.
   */
  readonly openPairing: PendingDevice;
  /** Whether the number of that browser was typed at the host, by the id it was given. */
  readonly pairing: PairingState;
  /** Begins a login. The server keeps nothing of it. */
  readonly loginChallenge: LoginChallenge;
  /** Gives a paired device, by its id, what it signs to log its member in. */
  readonly deviceNonce: DeviceNonce;
  /** Logs a member in, on a device that is paired with them. The session is in a cookie no script reads. */
  readonly login: LoggedIn;
  /** Begins the check of the passkey of the administrator, which opens no session. The server keeps nothing of it. */
  readonly checkChallenge: LoginChallenge;
  /**
   * Gives the number that the command at the host asks for, to whoever has that passkey. To anybody else it says the
   * same whether the command runs or not.
   */
  readonly checkPasskey: CheckNumber;
  /** Who is logged in. It does not make the session last longer. */
  readonly session: SessionState;
  /**
   * The id that the device signs in each request of the session. It is another after each passkey the member uses in
   * it, and the one before is good for this question alone, until the new one is used.
   */
  readonly sessionId: SessionId;
  /**
   * Opens the stream of the changes that the member may read, as server-sent events: the data of each is one
   * answer. It is the one stream of the session, and does not make the session last longer.
   */
  readonly changes: Changed;
  /** Begins the proof that the member of the session is still there. The server keeps nothing of it. */
  readonly proofChallenge: LoginChallenge;
  /** Proves it, and the session goes on. */
  readonly prove: SessionState;
  /**
   * Has a test notification sent to where whoever is logged in wants to be alerted. It is asked for again as often as
   * it takes, and nothing is kept before its reference came back.
   */
  readonly testDestination: DestinationNext;
  /**
   * Has one sent to where the administrator is alerted already, once they came back and have to say whether that is
   * still theirs. Nothing is confirmed first, since nothing would change.
   */
  readonly testDestinationAgain: DestinationNext;
  /** Shows that the test notification arrived: from then on they are alerted there, and nowhere else. */
  readonly confirmDestination: SessionState;
  /**
   * Makes the secret that opens the backups, for the administrator, once the setup waits for it. One that was shown
   * before and not confirmed is over.
   */
  readonly beginBackupSecret: ShownSecret;
  /** Shows that it was written down. Only then backups are made for it. */
  readonly confirmBackupSecret: SessionState;
  /**
   * Asks to have the admin recovery code replaced, which was lost or read by somebody else. Nothing changes before
   * the administrator confirmed it, and the code there is works until the server has made the next one.
   */
  readonly replaceRecoveryCode: StepUpPrompt;
  /**
   * Asks to enroll the first member, for the administrator, once the setup waits for it. Nothing begins before they
   * confirmed whose name it is. One that was begun before and not finished is over then, and leaves nothing.
   */
  readonly beginEnrollment: StepUpPrompt;
  /**
   * Has this browser make the passkey of the member whose enrollment the administrator confirmed in this session. It
   * can be asked again when none was made.
   */
  readonly beginMemberPasskey: NewPasskey;
  /**
   * Brings the passkey of the new member and the key this browser has for them. The session of the administrator ends,
   * and one of the new member opens, which does nothing but this enrollment until it is finished. Nothing is stored yet.
   */
  readonly openEnrollment: LoggedIn;
  /** Chooses the passphrase of the new member. */
  readonly setPassphrase: SessionState;
  /** Makes the recovery secret of the new member. One that was shown before and not confirmed is over. */
  readonly beginRecoverySecret: ShownSecret;
  /** Shows that it was written down. */
  readonly confirmRecoverySecret: SessionState;
  /** Has a test notification sent to where the new member wants to be alerted. */
  readonly testMemberDestination: DestinationNext;
  /** Shows that it arrived, which finishes the enrollment: the member is stored whole, signed in and unlocked. */
  readonly finishEnrollment: SessionState;
  /** Unlocks the data of the member with their passphrase, or has it stay unlocked until another time. */
  readonly unlock: SessionState;
  /** Locks it at once, wherever it was unlocked. */
  readonly lock: LockScope;
  /** What somebody sees of their own account: their passkeys, their devices and where they are alerted. */
  readonly profile: Profile;
  /** Changes the language of the member, on every device of theirs. Nothing is confirmed for it. */
  readonly setLanguage: SessionState;
  /** Begins another passkey for whoever is logged in. */
  readonly beginPasskey: AnotherPasskey;
  /** Brings it. It is theirs once they confirmed it with one that they have. */
  readonly addPasskey: StepUpPrompt;
  /** Asks to remove a passkey. The last one is not removed. */
  readonly removePasskey: StepUpPrompt;
  /** Asks for another passphrase in the place of the one there is, of a member whose data is unlocked. */
  readonly changePassphrase: PassphraseNext;
  /** Shows that the next recovery secret was written down, where the keys of the member change too. */
  readonly confirmNewRecoverySecret: StepUpPrompt;
  /** Logs out. */
  readonly logout: LogoutScope;
  /** Confirms a request that waits for it, which the server then executes. */
  readonly stepUp: StepUpResult;
  /** The private destinations, for the instance admin. */
  readonly privateDestinations: NamedDestinations;
  /**
   * Asks to name a private destination, in the place of the one of that host and port. Nothing is changed before
   * the instance admin confirmed it.
   */
  readonly namePrivateDestination: StepUpPrompt;
  /** Asks to take a private destination back. Nothing is changed before the instance admin confirmed it. */
  readonly removePrivateDestination: StepUpPrompt;
  /** The adults who were added and wait, for the adults of the household and for who waits. */
  readonly pendingAdditions: PendingAdditions;
  /** Asks to refuse an adult who was added. Nothing is changed before the adult who asks confirmed it. */
  readonly refuseAddition: StepUpPrompt;
  /** Asks to take over an addition whose adult is suspended. Nothing is changed before the adult who asks confirmed it. */
  readonly takeOverAddition: StepUpPrompt;
  /** The members, for the instance admin. */
  readonly members: MemberList;
  /** The browsers and other devices that are paired with the member who asks. */
  readonly devices: DeviceList;
  /** Removes one of them, with its sessions. It is done at once: it takes access away alone. */
  readonly removeDevice: RemovedDevice;
  /** The remote audit sink, for the instance admin. */
  readonly auditSink: SinkStatus;
  /**
   * Asks to set the remote audit sink, in the place of the one there is. Nothing is changed before the instance
   * admin confirmed it.
   */
  readonly setAuditSink: StepUpPrompt;
  /** Asks to remove the remote audit sink. Nothing is changed before the instance admin confirmed it. */
  readonly removeAuditSink: StepUpPrompt;
  /** The last entries of the audit log that the member may read, and what says how the whole log stands. */
  readonly auditLog: AuditView;
  /** Those before, for the `before` of a page that this member was given. */
  readonly auditLogBefore: AuditView;
  /** Whether the server trusts its clock, or an adult has to look at it. */
  readonly clock: ClockStatus;
  /** Asks to acknowledge that the clock jumped. Nothing is changed before the adult confirmed it. */
  readonly acknowledgeClock: StepUpPrompt;
  /** The alerts for the account of the session. */
  readonly alerts: AlertList;
  /** How many of them it did not mark as seen. */
  readonly unseenAlerts: UnseenAlerts;
  /** Marks alerts as seen, for this account alone. It acknowledges nothing of what they are about. */
  readonly markAlertsSeen: AlertList;
  /** Whether the kill switch holds. */
  readonly killSwitch: KillSwitchStatus;
  /** Triggers the kill switch, at once and without a confirmation by the server. */
  readonly triggerKillSwitch: KillSwitchScope;
  /** Asks to resume after the kill switch. Nothing is changed before the adult confirmed it. */
  readonly resume: StepUpPrompt;
  /**
   * Where the links of external content lead, which a client shows beside the frame of the content, and what the
   * frame is asked for with.
   */
  readonly externalLinks: ExternalLinks;
}

/** How a request in a session is signed: its headers, and the domain that the signed bytes of each kind start with. */
export const signing = {
  counterHeader: "x-vilicus-counter",
  signatureHeader: "x-vilicus-signature",
  requestDomain: "vilicus/v1/req",
  possessionDomain: "vilicus/v1/device-pop",
  sessionDomain: "vilicus/v1/session",
} as const;

/** The query of a request that the page makes by itself, and not because its member did something: it does not make the session last. It is signed with the path. */
export const byItself = "by-itself";

/** How many characters a one-time token has, without its hyphens. */
export const oneTimeTokenLength = 28;

/** How many digits a pairing code has, without its hyphens, how many of them are sent, and for how many minutes it is good. How many the number of a key that is to be paired has, and the domain that what it is made of starts with. */
export const pairing = {
  codeLength: 11,
  sentLength: 7,
  codeMinutes: 2,
  numberLength: 12,
  numberDomain: "vilicus/v1/pair-number",
} as const;

/** After how many minutes an enrollment is over: without a request of whoever is enrolled, and in all. */
export const enrollmentMinutes = { idle: 15, whole: 60 } as const;
