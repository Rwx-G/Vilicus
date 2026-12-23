//! The CONNECT request of a caller, and the first TLS record of its tunnel.

use vilicus_peer::thread::ClientStream;

use crate::refusal::Refusal;
use crate::sni;

/// Largest header accepted, request line included, without the empty line that ends it.
const MAX_HEADER: usize = 8192;

const END: &[u8] = b"\r\n\r\n";

/// A request with the bytes that came after it.
pub(crate) struct Request {
    /// What the caller wants to reach, as it wrote it.
    pub(crate) target: String,
    pub(crate) after: Vec<u8>,
}

/// Bytes read from a caller, as many as come.
struct Reader<'a> {
    client: &'a ClientStream,
    chunk: Vec<u8>,
    bytes: Vec<u8>,
}

impl<'a> Reader<'a> {
    fn new(client: &'a ClientStream, bytes: Vec<u8>) -> Self {
        Self {
            client,
            chunk: vec![0; 4096],
            bytes,
        }
    }

    /// Reads more; false at the end.
    async fn more(&mut self) -> std::io::Result<bool> {
        let chunk = std::mem::take(&mut self.chunk);
        let (chunk, count) = self.client.read(chunk, Vec::as_mut_slice).await?;
        self.bytes.extend_from_slice(&chunk[..count]);
        self.chunk = chunk;
        Ok(count > 0)
    }
}

/// Reads one request; `None` when the caller left before its end. Whoever calls bounds the time.
pub(crate) async fn read(client: &ClientStream) -> Result<Option<Request>, Refusal> {
    let mut reader = Reader::new(client, Vec::new());
    let end = loop {
        let found = reader
            .bytes
            .windows(END.len())
            .position(|bytes| bytes == END);
        match found {
            Some(end) if end <= MAX_HEADER => break end,
            None if reader.bytes.len() < MAX_HEADER + END.len() => {}
            _ => return Err(Refusal::new(431, "request header too large")),
        }
        let more = reader.more().await;
        if !more.map_err(|error| Refusal::new(400, format!("read error: {error}")))? {
            return Ok(None);
        }
    };
    let target = target(&reader.bytes[..end])?;
    Ok(Some(Request {
        target,
        after: reader.bytes.split_off(end + END.len()),
    }))
}

/// The target in the request line of `header`.
fn target(header: &[u8]) -> Result<String, Refusal> {
    let line = header.split(|byte| *byte == b'\n').next();
    let line = line.unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let is_visible = |byte: &u8| byte.is_ascii_graphic() || *byte == b' ';
    let line = std::str::from_utf8(line)
        .ok()
        .filter(|line| line.as_bytes().iter().all(is_visible))
        .ok_or_else(|| Refusal::new(400, "request line is not visible ASCII"))?;
    let parts: Vec<&str> = line.split(' ').collect();
    let [method, target, version] = parts[..] else {
        return Err(Refusal::new(400, "malformed request line"));
    };
    if method != "CONNECT" {
        return Err(Refusal::new(405, "method not supported, CONNECT only"));
    }
    // HTTP/1.0 stays: common CONNECT clients still send it, socat among them.
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Refusal::new(400, "version not supported, HTTP/1.x only"));
    }
    Ok(target.to_owned())
}

/// Reads the first TLS record of a tunnel to `host`, whose first bytes are `bytes`, and gives all that was
/// read once it is a ClientHello for that host (D134). Whoever calls bounds the time.
pub(crate) async fn client_hello(
    client: &ClientStream,
    bytes: Vec<u8>,
    host: &str,
) -> Result<Vec<u8>, &'static str> {
    let mut reader = Reader::new(client, bytes);
    loop {
        if let Some(header) = reader.bytes.first_chunk::<{ sni::RECORD_HEADER }>() {
            let length = sni::record_length(header)?;
            if let Some(record) = reader.bytes.get(..length) {
                sni::check_client_hello(record, host)?;
                return Ok(reader.bytes);
            }
        }
        if !reader.more().await.map_err(|_| "read error")? {
            return Err("closed before a ClientHello");
        }
    }
}
