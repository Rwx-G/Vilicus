//! External content for the browser tests of Story 7.5: records of the reference module whose free text came from
//! outside, written and read through the Core's own paths, and given to the Gateway over the protocol of its peer.
//!
//! No module of the product has a record with external content yet, so the answers are given here, on a socket of the
//! test, and never by the Core's service.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use vilicus_core::boundary::HandlerError;
use vilicus_core::execution::OpenFile;
use vilicus_core::process::{StartError, run_with};
use vilicus_core::record::{Authority, Call, CallResult, Consumed, Invocation};
use vilicus_core::testing::{SqlValue, core_paths, create_keyed_file};
use vilicus_mod_reference::REFERENCE;
use vilicus_module_api::{DataType, Records, Value, Written};
use vilicus_proto::client::{ApiError, InstanceState, normalized};
use vilicus_proto::frame::{read_message, write_message};
use vilicus_proto::gateway::{
    ContentTicket, ExternalContent, GatewayMessage, GatewayReply, GatewayRequest, ListenerState,
    Naming, SessionRequest, TicketedContent,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message, Response};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_proto::{SocketKind, frame};
use vilicus_types::{
    ClientError, ClientFacingError, EffectiveTaint, Id, InstanceName, Principal, Source, Taint,
    Tier,
};

use crate::registry::HANDLERS;
use crate::stop::{Stamps, act_as, modules, opened};

type Contents = HashMap<Id, String>;

/// What the Gateway is answered from.
struct Held {
    name: InstanceName,
    contents: Contents,
}

impl Held {
    fn content(&self, session: &SessionSecret, id: Id) -> Result<ExternalContent, ClientError> {
        let html = self.contents.get(&id).filter(|_| *session == SESSION);
        let html = html.map(|html| normalized(html));
        Ok(ExternalContent {
            member: Id::from_bytes(MEMBER).expect("an id"),
            html: html.ok_or(ApiError::NotFound.to_client_error())?,
            is_cut: false,
        })
    }
}

/// The ticket of a record. It is always good, for the tests that ask for a document by its address: that the Core
/// takes one once, and looks at a signature at all, is for the tests of `vilicus-core` and of `access`.
fn ticket_of(id: Id) -> ContentTicket {
    ContentTicket::from_bytes(id.to_bytes())
}

/// The one session that may read them, which the browsers of the tests show.
const SESSION: SessionSecret = SessionSecret::from_bytes([0x75; SESSION_SECRET_LEN]);

/// Whose it is: an id of version 7.
const MEMBER: [u8; 16] = [0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x75];

/// Runs the Core over new files in `directory`, beside the `core.db` that `--create-core-db` made there, with one
/// record for each member of the JSON object in the file
/// `contents`, whose value is its external text. Prints an object of the ids of the records by the same names, then
/// serves them on `socket`, as the instance `name`, until SIGTERM.
pub(crate) fn run(
    directory: &str,
    contents: &str,
    socket: &str,
    name: &str,
) -> Result<(), StartError> {
    let name = InstanceName::new(name).expect("the name of an instance");
    let texts = fs::read(contents).expect("the contents");
    let texts: BTreeMap<String, String> = serde_json::from_slice(&texts).expect("JSON");
    let directory = PathBuf::from(directory);
    let listener = UnixListener::bind(socket).expect("the socket of the Gateway");
    let paths = core_paths(&directory);
    run_with(HANDLERS, paths, None, move |execution| async move {
        let mut stamps = Stamps(0);
        let member = stamps.id();
        let files = modules()
            .map(|module| create_keyed_file(&directory, module, member).expect("created"))
            .collect();
        let writers = opened(&execution, member, files).await;
        // As an import: no member wrote it, and none approved it.
        let call = Call {
            principal: Principal::Plugin,
            source: Source::Import(stamps.id()),
            session: Taint::External,
            consumed: Consumed {
                data_types: vec![DataType::HouseholdOther],
                taint: EffectiveTaint::External,
            },
            authority: Authority::Unapproved {
                author: None,
                acting_for: None,
            },
            read: Vec::new(),
            implicit_inputs: Vec::new(),
        };
        let (names, texts): (Vec<String>, Vec<String>) = texts.into_iter().unzip();
        let (tell, told) = mpsc::channel();
        let job = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
            let result = add(file, call, invocation, &texts)?;
            let _ = tell.send(stored(file));
            Ok(result)
        };
        act_as(&execution, &writers, call, Tier::Read, job).await;
        let stored = told.recv().expect("the records were written");
        let ids: BTreeMap<String, Id> = names
            .into_iter()
            .zip(stored.iter().map(|one| one.0))
            .collect();
        let ids = serde_json::to_string(&ids).expect("JSON");
        println!("{ids}");
        io::stdout().flush().expect("written");
        let contents: Contents = stored.into_iter().collect();
        let held = Arc::new(Held { name, contents });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let held = Arc::clone(&held);
                std::thread::spawn(move || serve(stream.expect("a connection"), &held));
            }
        });
    })
}

/// Adds a record for each of `texts`, in their order.
fn add(
    file: &OpenFile<'_>,
    call: &Call,
    invocation: &Invocation,
    texts: &[String],
) -> Result<CallResult<()>, HandlerError> {
    let write = |records: &mut dyn Records| {
        for (index, text) in texts.iter().enumerate() {
            let fields = [
                ("title", Value::Text(format!("{index:04}"))),
                ("status", Value::Text("open".into())),
                ("quantity", Value::Integer(1)),
                ("note", Value::Text(text.as_str().into())),
            ];
            let _: Written = records.insert("items", &fields, &[])?;
        }
        Ok(())
    };
    file.boundary.run(
        file.handle,
        &REFERENCE,
        call,
        invocation,
        &mut Stamps(500),
        write,
    )
}

/// The records as the file has them, in the order they were added. Each has external text, or this ends.
fn stored(file: &OpenFile<'_>) -> Vec<(Id, String)> {
    let sql = "SELECT id, note, text_taint FROM items ORDER BY title";
    let rows = file.handle.query_values(sql, &[]).expect("read");
    let record = |row: Vec<SqlValue>| match &row[..] {
        [
            SqlValue::Blob(id),
            SqlValue::Text(text),
            SqlValue::Text(taint),
        ] => {
            assert_eq!(&**taint, Taint::External.as_str(), "it is not external");
            let id = <[u8; 16]>::try_from(&id[..]).expect("16 bytes");
            (Id::from_bytes(id).expect("an id"), text.to_string())
        }
        _ => panic!("a record of another form"),
    };
    rows.into_iter().map(record).collect()
}

/// Answers the Gateway as the Core does, and gives it the content of any record it names in the session.
fn serve(mut stream: UnixStream, held: &Held) -> Result<(), frame::FrameError> {
    let kind = SocketKind::Control;
    let _: Hello = read_message(&mut stream, kind)?;
    write_message(&mut stream, kind, &HelloReply::Accepted(FIRST_VERSION))?;
    loop {
        let Message::Request(request) = read_message::<GatewayMessage>(&mut stream, kind)? else {
            panic!("the Gateway sent no request");
        };
        let response = GatewayMessage::Response(Response {
            request_id: request.request_id,
            result: answer(request.body, held),
        });
        write_message(&mut stream, kind, &response)?;
    }
}

fn answer(request: GatewayRequest, held: &Held) -> Result<GatewayReply, ClientError> {
    match request {
        GatewayRequest::Listeners { .. } => Ok(GatewayReply::Listeners(ListenerState {
            bootstrap_complete: true,
            temporary: None,
            naming: Naming::Named(held.name.clone()),
            chosen: None,
        })),
        GatewayRequest::Alive { .. } => Ok(GatewayReply::Heard),
        GatewayRequest::Instance => Ok(GatewayReply::Instance(InstanceState {
            bootstrap_complete: true,
            is_proxy_silent: None,
            is_unconfirmed: None,
        })),
        GatewayRequest::InSession {
            signed,
            request: SessionRequest::ExternalContent(id),
        } => Ok(GatewayReply::TicketedContent(TicketedContent {
            content: held.content(&signed.session, id)?,
            ticket: ticket_of(id),
        })),
        GatewayRequest::FramedContent {
            session,
            id,
            ticket,
        } if ticket == ticket_of(id) => held
            .content(&session, id)
            .map(GatewayReply::ExternalContent),
        // The members of `access` do what the others ask.
        _ => Err(ApiError::Unsupported.to_client_error()),
    }
}
