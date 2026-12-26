//! A client of the audit writer, for the release gates on its sockets (Story 6.1): what a process that is
//! not the Core is told when it sends an entry as the Core does.

use std::io;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vilicus_proto::audit::{
    AUDIT_ADMIN_PROTOCOL, AUDIT_PROTOCOL, AuditAdminMessage, AuditAdminReply, AuditAdminRequest,
    AuditEntry, AuditIdentifiers, AuditMessage, AuditOutcome, AuditReply, ParametersHash,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply};
use vilicus_proto::{SocketKind, Wire, frame};
use vilicus_types::{ActionName, Id, Principal, Taint, Tier, UtcMillis};

const KIND: SocketKind = SocketKind::Control;

/// Longer than the writer takes to know a client.
const LONG: Duration = Duration::from_secs(10);

/// A connection the writer took.
struct Audit(UnixStream);

impl Audit {
    /// Connects to the socket for entries at `path`.
    fn connect(path: &str) -> io::Result<Self> {
        Self::speak(path, AUDIT_PROTOCOL)
    }

    fn speak(path: &str, protocol: &str) -> io::Result<Self> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(LONG))?;
        let hello = Hello {
            protocol: protocol.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: "vilicus-core.service".to_owned(),
            build: "testbed".to_owned(),
        };
        // One that was refused may be closed already: the answer tells.
        let _ = frame::write_message(&mut stream, KIND, &hello);
        let mut audit = Self(stream);
        match audit.receive()? {
            HelloReply::Accepted(_) => Ok(audit),
            HelloReply::Refused(refusal) => Err(io::Error::other(refusal.as_str())),
        }
    }

    fn receive<T: Wire>(&mut self) -> io::Result<T> {
        frame::read_message(&mut self.0, KIND).map_err(io::Error::other)
    }

    /// Sends an entry of a call that ended, and says what the writer answers.
    fn record(&mut self) -> io::Result<String> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_err(io::Error::other)?;
        let now = i64::try_from(now.as_millis()).map_err(io::Error::other)?;
        let now = UtcMillis::from_millis(now).map_err(io::Error::other)?;
        let id = Id::new_v7(now, [0x61; 10]).map_err(io::Error::other)?;
        let entry = AuditEntry {
            id,
            at: now,
            principal: Principal::Member,
            member: Some(id),
            assistant: None,
            task: None,
            capability_token: None,
            action: ActionName::from_static("testbed.act"),
            tier: Tier::ReversibleWrite,
            identifiers: AuditIdentifiers::default(),
            parameters: ParametersHash([0; 32]),
            destination: None,
            own_delay: None,
            taint: Taint::Trusted,
            outcome: AuditOutcome::Done,
        };
        frame::write_message(&mut self.0, KIND, &entry.message(id)).map_err(io::Error::other)?;
        Ok(match self.receive()? {
            AuditMessage::Response(response) => match response.result {
                Ok(AuditReply::Recorded(receipt)) => {
                    format!("recorded at {}", receipt.position.sequence)
                }
                Ok(AuditReply::Ready(_) | AuditReply::Compared(_)) => "another answer".to_owned(),
                Err(error) => error.code.to_string(),
            },
            _ => "no answer".to_owned(),
        })
    }

    fn status(&mut self) -> io::Result<String> {
        let request =
            Id::from_bytes(*b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00");
        let request = request.map_err(io::Error::other)?;
        let request = AuditAdminRequest::Status.message(request);
        frame::write_message(&mut self.0, KIND, &request).map_err(io::Error::other)?;
        Ok(match self.receive()? {
            AuditAdminMessage::Response(response) => match response.result {
                Ok(AuditAdminReply::Status { opening, head }) => {
                    format!("log {} at {}", opening.log, head.sequence)
                }
                Ok(_) => "no status".to_owned(),
                Err(error) => error.code.to_string(),
            },
            _ => "no answer".to_owned(),
        })
    }
}

/// Prints what the writer answers this process to an entry on the socket `path`.
pub(crate) fn append(path: &str) -> ExitCode {
    said(Audit::connect(path).and_then(|mut audit| audit.record()))
}

/// Prints what the writer answers this process to the question of root on the socket `path`.
pub(crate) fn status(path: &str) -> ExitCode {
    said(Audit::speak(path, AUDIT_ADMIN_PROTOCOL).and_then(|mut audit| audit.status()))
}

fn said(answer: io::Result<String>) -> ExitCode {
    match answer {
        Ok(answer) => {
            println!("audit: {answer}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("audit: refused: {error}");
            ExitCode::FAILURE
        }
    }
}
