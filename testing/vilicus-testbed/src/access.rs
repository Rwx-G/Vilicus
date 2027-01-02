//! The Core with members who have passkeys, for the browser tests of the web client (Story 7.6; `web/browser/`). No
//! route of the product enrols a member (Epic 9) or has an action to confirm, so the test asks for both
//! here, on a port of its own: one line of JSON for each request, and one for its answer.
//!
//! It also plays root at the host of an instance that has its name and nobody yet, for the browser test of the setup
//! (Story 8.4), of the way back with the admin recovery code (Story 8.5), of the first member (Story 9.2), of an adult who
//! is added (Story 9.5), of a further browser (Story 9.7) and of the member list (Story 11.8).
//!
//! The test runs without systemd: the cgroup of the Gateway is a file it wrote, and the audit log is kept in memory.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Deserialize;
use serde_json::{Value, json};
use vilicus_core::alert::{AdultsAlert, InstanceAdminAlert};
use vilicus_core::passkeys::Readers;
use vilicus_core::passkeys::access::Access;
use vilicus_core::passkeys::step_up::{Done, NotDone, StepUpAction};
use vilicus_core::process::{StartError, run_with_access, run_with_setup};
use vilicus_core::sockets::{ControlGroup, PeerUnit, UnitCgroups};
use vilicus_core::testing::{Host, core_paths};
use vilicus_proto::admin::{AdminReply, AdminRequest, TokenStatus};
use vilicus_proto::audit::{
    AUDIT_HASH_LEN, AuditDestination, AuditEntry, AuditHash, AuditIdentifiers, AuditMessage,
    AuditOutcome, AuditPage, AuditPosition, AuditReading, AuditReceipt, AuditReply, AuditRequest,
    ParametersHash,
};
use vilicus_proto::client::{ApiError, NewMember, RetypedGroups, to_json};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message, Request, Response};
use vilicus_proto::pairing::PairingNumber;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_proto::{SocketKind, frame};
use vilicus_types::{
    ActionName, ClientFacingError, ErrorCode, Id, InstanceName, Language, Principal, Taint, Tier,
    UtcMillis,
};

use crate::registry::HANDLERS;

/// The id of the audit log.
const LOG: &[u8; 16] = b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00";

/// Where the test asks.
const PORT: u16 = 7600;

/// The entries of the audit log.
type Log = Arc<Mutex<Vec<AuditEntry>>>;
/// What was confirmed and executed.
type Executed = Arc<Mutex<Vec<String>>>;

/// Its only parameter is a text, which the test finds again in [`Executed`].
struct Say(String);

impl Wire for Say {
    fn to_cbor(&self) -> Cbor {
        wire::record([("text", self.0.to_cbor())])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Say")?;
        let text = fields.required("text")?;
        fields.finish()?;
        Ok(Self(text))
    }
}

impl StepUpAction for Say {
    const NAME: ActionName = ActionName::from_static("testbed.say");
    type Context = Executed;

    fn run(self, _: Id, executed: Executed) -> Done<'static> {
        Box::pin(async move {
            if self.0 == "fails" {
                return Err(NotDone);
            }
            held(&executed).push(self.0);
            Ok(())
        })
    }
}

/// What the test asks. Bytes are in hexadecimal.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Asked {
    BeginRegistration {
        member: Id,
    },
    FinishRegistration {
        id: String,
        client_data: String,
        attestation_object: String,
    },
    BeginStepUp {
        session: String,
        text: String,
    },
    EndSessions {
        member: Id,
    },
    /// Pairs the device of `key`, which showed by `proof` that it holds it, in the pairing `context`.
    RegisterDevice {
        member: Id,
        context: String,
        key: String,
        proof: String,
    },
    RemoveDevice {
        member: Id,
        device: Id,
    },
    /// Makes a member the instance admin.
    MakeAdmin {
        member: Id,
    },
    /// The record `id` changed, which `reader` alone may read. No module of the product announces a change yet.
    Announce {
        id: Id,
        reader: Id,
    },
    /// What the member may read is not what it was.
    ChangeRights {
        member: Id,
    },
    /// The clock of the server moves by so much, while the change `change` that `by` asked for waits.
    MoveClock {
        change: Id,
        by: Id,
        millis: i64,
    },
    /// The adults are alerted that the audit sink is on `host`, and the instance admin of something else.
    RaiseAlerts {
        host: String,
    },
    /// Each member who is signed in has to show their passkey again.
    EndProofs {},
    Executed {},
    /// The action and the outcome of each entry.
    Audited {},
    /// The log holds as well that an assistant that acts for `member` was refused `action`, which no assistant of the
    /// product asks for yet.
    RefuseTool {
        id: Id,
        member: Id,
        action: String,
    },
    /// The log holds as well that `member`, as the instance admin, named the private destination `host`.
    NameServer {
        id: Id,
        member: Id,
        host: String,
    },
    /// Root has another setup code made.
    SetupCode {},
    /// What root does with `vilicus bootstrap finish`, once the Gateway was started again.
    FinishBegin {},
    FinishNumber {
        number: String,
    },
    FinishPassOver {},
    FinishRefused {},
    FinishSignedIn {},
    FinishWithoutSignIn {},
    FinishCopied {
        groups: Vec<String>,
    },
    /// What root does with `vilicus admin recover`.
    Recover {
        code: String,
    },
    /// What root does with `vilicus member enroll-first`.
    EnrollFirst {
        name: String,
        language: Language,
        code: String,
    },
    /// What root does with `vilicus member reenroll`: the member `name` types their passphrase, which gives a token.
    Reenroll {
        name: String,
        passphrase: String,
    },
    /// What root does with `vilicus device pair`: the member `name` types their passphrase, which gives a code.
    PairBegin {
        name: String,
        passphrase: String,
    },
    PairNumber {
        number: String,
    },
    /// Root has the sessions of the browser that was paired end. Nobody signs in there before.
    PairSignOut {},
    /// Root says that the member signed in in the browser they paired.
    PairSignedIn {},
    /// What root does with `vilicus member suspend`, for the member who was enrolled first and with their own passphrase.
    SuspendFirstMember {
        passphrase: String,
    },
    /// What root does with `vilicus member add`, with the passphrase of the adult who was enrolled first.
    AddAdult {
        name: String,
        language: Language,
        passphrase: String,
    },
    /// Whether root sees the adult who was added signed in, once their sessions were ended.
    AddedSignOut {},
    AddedSignedIn {},
    /// The notifications that the phone of the administrator shows, by their topics.
    Pushed {},
    /// The push server of the administrator is away from now on, or is there again.
    PushServer {
        is_away: bool,
    },
}

struct Test {
    access: Access,
    /// Where the instance has no administrator yet.
    host: Option<Host>,
    log: Log,
    executed: Executed,
}

struct OwnCgroup;

impl UnitCgroups for OwnCgroup {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async move { Ok(format!("/{unit}")) })
    }
}

/// Runs the Core over a new `core.db` in `directory`, as the instance `name`, until SIGTERM.
pub(crate) fn run(directory: &str, name: &str) -> Result<(), StartError> {
    let directory = Path::new(directory);
    let name = InstanceName::new(name).expect("the name of an instance");
    let audit = directory.join("audit.sock");
    let writer = audit.clone();
    let cgroups = Arc::new(OwnCgroup);
    run_with_access(HANDLERS, core_paths(directory), audit, cgroups, |access| {
        serve(access, None, name, writer)
    })
}

/// The same, for the instance `name` that has no administrator yet.
pub(crate) fn run_setup(directory: &str, name: &str) -> Result<(), StartError> {
    let directory = Path::new(directory);
    let name = InstanceName::new(name).expect("the name of an instance");
    let audit = directory.join("audit.sock");
    let writer = audit.clone();
    let cgroups = Arc::new(OwnCgroup);
    run_with_setup(HANDLERS, core_paths(directory), audit, cgroups, |host| {
        serve(host.access().clone(), Some(host), name, writer)
    })
}

async fn serve(access: Access, host: Option<Host>, name: InstanceName, writer: PathBuf) {
    // The Core hardens its process while it has one thread.
    let log = Log::default();
    listen_for_entries(&writer, Arc::clone(&log));
    access.name_instance(name).await.expect("named");
    let test = Test {
        access,
        host,
        log,
        executed: Executed::default(),
    };
    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("bound");
    println!("the instance has its name");
    for client in listener.incoming() {
        if let Err(error) = test.serve(client.expect("a client")).await {
            println!("the test asked nothing: {error}");
        }
    }
}

/// What the Core told root, or the code of its refusal.
fn said(answer: Result<AdminReply, ErrorCode>) -> Value {
    match answer {
        Ok(AdminReply::BootstrapToken(setup)) => match setup.token {
            TokenStatus::Waiting { token, .. } => token.to_text().into(),
            _ => panic!("no code waits"),
        },
        Ok(AdminReply::AdminCode(code)) => json!({ "secret": code.secret, "groups": code.groups }),
        Ok(
            AdminReply::AdminToken(given)
            | AdminReply::AdditionBegun { token: given, .. }
            | AdminReply::ReenrollmentBegun(given),
        ) => given.token.to_text().into(),
        Ok(AdminReply::AdminCodeRefused(_)) => "wrong".into(),
        Ok(AdminReply::PairingBegun(pending)) => pending.code.to_text().into(),
        Ok(AdminReply::DevicePaired(counts)) => {
            json!({ "passkeys": counts.passkeys, "devices": counts.devices })
        }
        Ok(AdminReply::SignedIn(is_signed_in)) => is_signed_in.into(),
        Ok(_) => "done".into(),
        Err(refused) => json!({ "refused": refused.to_string() }),
    }
}

impl Test {
    /// The adult who was added and whom nobody checked yet.
    async fn unchecked(&self) -> Id {
        let host = self.host.as_ref().expect("an instance to set up");
        match host.ask(AdminRequest::MayAddAdult).await {
            Ok(AdminReply::AdultsWhoAdd(who)) => who.unchecked.first().expect("one").id,
            other => panic!("{other:?}"),
        }
    }

    /// What the Core answers to root, or the code of its refusal.
    async fn at_the_host(&self, request: AdminRequest) -> Value {
        let host = self.host.as_ref().expect("an instance to set up");
        said(host.ask(request).await)
    }

    /// Whose browser waits for its check.
    async fn to_check(&self) -> Id {
        let host = self.host.as_ref().expect("an instance to set up");
        match host.ask(AdminRequest::DeviceToCheck).await {
            Ok(AdminReply::DeviceToCheck { member }) => member.expect("one waits").id,
            other => panic!("{other:?}"),
        }
    }

    async fn serve(&self, mut client: TcpStream) -> io::Result<()> {
        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line)?;
        let answer = match self.answer(serde_json::from_str(&line)?).await {
            Ok(answer) => json!({ "answer": answer }),
            Err(error) => json!({ "refused": error.code().to_string() }),
        };
        writeln!(client, "{answer}")
    }

    async fn answer(&self, asked: Asked) -> Result<Value, ApiError> {
        Ok(match asked {
            Asked::BeginRegistration { member } => {
                let prompt = self.access.begin_registration(member).await?;
                let held: Vec<_> = prompt.held.iter().map(|id| hex(id)).collect();
                json!({
                    "id": hex(&prompt.id),
                    "challenge": hex(prompt.challenge.as_bytes()),
                    "rp_id": prompt.rp_id,
                    "user_handle": hex(&prompt.user_handle),
                    "held": held,
                    "algorithms": prompt.algorithms,
                })
            }
            Asked::FinishRegistration {
                id,
                client_data,
                attestation_object,
            } => {
                let id = bytes(&id).try_into().expect("the id of a registration");
                let (client_data, object) = (bytes(&client_data), bytes(&attestation_object));
                let finished = self.access.finish_registration(&id, &client_data, &object);
                finished.await?;
                Value::Null
            }
            Asked::BeginStepUp { session, text } => {
                let secret = SessionSecret::from_text(&session).expect("a session");
                let executed = Arc::clone(&self.executed);
                let by = self.access.admitted_for_tests(&secret)?;
                let begun = self.access.begin_step_up(&by, Say(text), executed);
                serde_json::from_str(to_json(&begun.await?).as_str()).expect("JSON")
            }
            Asked::EndSessions { member } => self.access.end_sessions_of(member).into(),
            Asked::RegisterDevice {
                member,
                context,
                key,
                proof,
            } => {
                let [context, key, proof] = [context, key, proof].map(|one| bytes(&one));
                let paired = self.access.register_device(member, &context, &key, &proof);
                paired.await?.to_string().into()
            }
            Asked::RemoveDevice { member, device } => {
                self.access.remove_device(member, device).await?.into()
            }
            Asked::MakeAdmin { member } => {
                self.access.make_admin_for_tests(member).await?;
                Value::Null
            }
            Asked::Announce { id, reader } => {
                let readers: Readers = Arc::new(move |member| member == reader);
                self.access.announce(id, &readers);
                Value::Null
            }
            Asked::ChangeRights { member } => {
                self.access.rights_changed(member);
                Value::Null
            }
            Asked::MoveClock { change, by, millis } => {
                self.access.move_clock_for_tests(change, by, millis).await?;
                Value::Null
            }
            Asked::RaiseAlerts { host } => {
                let host = InstanceName::new(&host).expect("a name");
                let (port, at) = (443, UtcMillis::UNIX_EPOCH);
                self.access
                    .raise_for_tests(AdultsAlert::AuditSinkSet { host, port, at });
                self.access
                    .raise_for_tests(InstanceAdminAlert::EgressProxyAway);
                Value::Null
            }
            Asked::EndProofs {} => {
                self.access.end_proofs_for_tests();
                Value::Null
            }
            Asked::Executed {} => held(&self.executed).clone().into(),
            Asked::Audited {} => {
                let log = held(&self.log);
                let entries = log.iter();
                entries
                    .map(|entry| format!("{} {:?}", entry.action.as_str(), entry.outcome))
                    .collect()
            }
            Asked::RefuseTool { id, member, action } => {
                let refused = AuditEntry {
                    principal: Principal::AiTask,
                    tier: Tier::Irreversible,
                    outcome: AuditOutcome::Refused(ErrorCode::from_static("policy.denied")),
                    ..planted(id, member, &action)
                };
                held(&self.log).push(refused);
                Value::Null
            }
            Asked::NameServer { id, member, host } => {
                let destination = AuditDestination {
                    host: InstanceName::new(&host).expect("a name"),
                    port: 8443,
                    range: Some(("10.0.0.0".parse().expect("an address"), 24)),
                };
                let named = AuditEntry {
                    destination: Some(destination),
                    ..planted(id, member, "instance.name_private_destination")
                };
                held(&self.log).push(named);
                Value::Null
            }
            Asked::SetupCode {} => self.at_the_host(AdminRequest::BootstrapToken).await,
            Asked::FinishBegin {} => self.at_the_host(AdminRequest::FinishBegin).await,
            Asked::FinishNumber { number } => {
                self.at_the_host(AdminRequest::FinishNumber { number })
                    .await
            }
            Asked::FinishPassOver {} => self.at_the_host(AdminRequest::FinishPassOver).await,
            Asked::FinishRefused {} => self.at_the_host(AdminRequest::FinishRefused).await,
            Asked::FinishSignedIn {} => self.at_the_host(AdminRequest::FinishSignedIn).await,
            Asked::FinishWithoutSignIn {} => {
                self.at_the_host(AdminRequest::FinishWithoutSignIn).await
            }
            Asked::FinishCopied { groups } => {
                let groups = RetypedGroups { groups };
                self.at_the_host(AdminRequest::FinishCopied { groups })
                    .await
            }
            Asked::Recover { code } => {
                let host = self.host.as_ref().expect("an instance to set up");
                said(host.recover(&code).await)
            }
            Asked::EnrollFirst {
                name,
                language,
                code,
            } => {
                let host = self.host.as_ref().expect("an instance to set up");
                let new = NewMember { name, language };
                said(host.enroll_first(new, &code).await)
            }
            Asked::Reenroll { name, passphrase } => {
                let host = self.host.as_ref().expect("an instance to set up");
                match host.ask(AdminRequest::FindMember { name }).await {
                    Ok(AdminReply::MemberFound(member)) => {
                        said(host.begin_reenrollment(member.id, &passphrase).await)
                    }
                    other => said(other),
                }
            }
            Asked::PairBegin { name, passphrase } => {
                let host = self.host.as_ref().expect("an instance to set up");
                match host.ask(AdminRequest::FindMember { name }).await {
                    Ok(AdminReply::MemberFound(member)) => {
                        said(host.begin_pairing(member.id, &passphrase).await)
                    }
                    other => said(other),
                }
            }
            Asked::PairNumber { number } => {
                let number = PairingNumber::from_text(&number).expect("a number");
                self.at_the_host(AdminRequest::ConfirmPairing { number })
                    .await
            }
            Asked::PairSignOut {} => {
                let member = self.to_check().await;
                self.at_the_host(AdminRequest::PairedSignOut { member })
                    .await
            }
            Asked::PairSignedIn {} => {
                let member = self.to_check().await;
                self.at_the_host(AdminRequest::PairedSignedIn { member })
                    .await
            }
            Asked::SuspendFirstMember { passphrase } => {
                let host = self.host.as_ref().expect("an instance to set up");
                said(host.suspend_first_member(&passphrase).await)
            }
            Asked::AddAdult {
                name,
                language,
                passphrase,
            } => {
                let host = self.host.as_ref().expect("an instance to set up");
                let adults = match host.ask(AdminRequest::MayAddAdult).await {
                    Ok(AdminReply::AdultsWhoAdd(who)) => who.adults,
                    other => return Ok(said(other)),
                };
                let by = adults.first().expect("an adult").id;
                let new = NewMember { name, language };
                said(host.add_adult(by, new, &passphrase).await)
            }
            Asked::AddedSignOut {} => {
                let member = self.unchecked().await;
                let asked = AdminRequest::AddedMemberSignOut { member };
                self.at_the_host(asked).await
            }
            Asked::AddedSignedIn {} => {
                let member = self.unchecked().await;
                let asked = AdminRequest::AddedMemberSignedIn { member };
                self.at_the_host(asked).await
            }
            Asked::PushServer { is_away } => {
                let host = self.host.as_ref().expect("an instance to set up");
                host.phone().set_away(is_away);
                json!("done")
            }
            Asked::Pushed {} => {
                let host = self.host.as_ref().expect("an instance to set up");
                let pushed = host.phone().pushed().into_iter();
                pushed
                    .map(|one| json!({ "topic": one.topic, "text": one.text }))
                    .collect()
            }
        })
    }
}

fn held<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<_> = hex.chars().map(|digit| digit.to_digit(16)).collect();
    let byte = |pair: &[Option<u32>]| match pair {
        [Some(high), Some(low)] => u8::try_from(high * 16 + low).ok(),
        _ => None,
    };
    let bytes: Option<_> = digits.chunks(2).map(byte).collect();
    bytes.expect("hexadecimal")
}

/// An entry of what `member` did.
fn planted(id: Id, member: Id, action: &str) -> AuditEntry {
    AuditEntry {
        id,
        at: UtcMillis::UNIX_EPOCH,
        principal: Principal::Member,
        member: Some(member),
        assistant: None,
        task: None,
        capability_token: None,
        action: ActionName::parse(action).expect("the name of an action"),
        tier: Tier::HumanOnly,
        identifiers: AuditIdentifiers::default(),
        parameters: ParametersHash([7; 32]),
        destination: None,
        own_delay: None,
        accepted_swap: None,
        taint: Taint::Trusted,
        outcome: AuditOutcome::Done,
    }
}

/// What the audit writer of the product answers to `reading`, of all that `log` holds.
fn read_back(log: &[AuditEntry], own_log: Id, reading: AuditReading) -> AuditPage {
    let end = log.len() as u64;
    let before = (1..=end)
        .rev()
        .zip(log.iter().rev())
        .filter(|(number, _)| reading.before.is_none_or(|before| *number < before));
    let mut own = before.filter(|(_, entry)| entry.concerns(reading.member));
    let page: Vec<_> = own.by_ref().take(usize::from(reading.most)).collect();
    let has_more = own.next().is_some();
    AuditPage {
        log: own_log,
        end: AuditPosition {
            sequence: end,
            hash: AuditHash([0; AUDIT_HASH_LEN]),
        },
        reached: page
            .last()
            .filter(|_| has_more)
            .map_or(0, |(number, _)| *number),
        entries: page.into_iter().map(|(_, entry)| entry.clone()).collect(),
    }
}

/// An audit writer on `socket`, which keeps each entry in `log`.
fn listen_for_entries(socket: &Path, log: Log) {
    let listener = UnixListener::bind(socket).expect("bound");
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let log = Arc::clone(&log);
            std::thread::spawn(move || record(client.expect("a client"), &log));
        }
    });
}

fn record(mut client: UnixStream, log: &Log) -> Option<()> {
    const KIND: SocketKind = SocketKind::Control;
    let own_log = Id::from_bytes(*LOG).expect("an id");
    let _: Hello = frame::read_message(&mut client, KIND).ok()?;
    frame::write_message(&mut client, KIND, &HelloReply::Accepted(FIRST_VERSION)).ok()?;
    loop {
        let asked: AuditMessage = frame::read_message(&mut client, KIND).ok()?;
        let answer: AuditMessage = match asked {
            Message::Request(Request {
                request_id, body, ..
            }) => {
                let reply = match body {
                    AuditRequest::Append(entry) => {
                        let mut log = held(log);
                        log.push(*entry);
                        AuditReply::Recorded(AuditReceipt {
                            log: own_log,
                            position: AuditPosition {
                                sequence: log.len() as u64,
                                hash: AuditHash([0; AUDIT_HASH_LEN]),
                            },
                        })
                    }
                    AuditRequest::Read(reading) => {
                        AuditReply::Read(read_back(&held(log), own_log, reading))
                    }
                    _ => AuditReply::Ready(own_log),
                };
                Message::Response(Response {
                    request_id,
                    result: Ok(reply),
                })
            }
            _ => Message::Pong,
        };
        frame::write_message(&mut client, KIND, &answer).ok()?;
    }
}
