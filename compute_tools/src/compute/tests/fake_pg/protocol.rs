//! Frontend/backend protocol handling for the `fake_pg` stand-in.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use super::{QueryReply, SSL_REQUEST};

/// Read one frontend packet, mapping a client hang-up (`UnexpectedEof`,
/// including one that happens halfway through a message body) to `None` so
/// that callers can treat it as a clean close instead of an error.
fn read_packet_or_eof<S: Read>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>> {
    match read_packet(stream) {
        Ok(packet) => Ok(Some(packet)),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err),
    }
}

/// Answer the startup handshake and then one response per frontend message.
///
/// Both the simple (`Query`) and the extended (`Parse`/`Bind`/`Describe`/
/// `Execute`/`Sync`) query protocols are supported, so that `simple_query`,
/// `query` and `query_one` callers all work against the same stand-in. Any
/// simple-query SQL text is appended to `capture` for later assertions.
pub(super) fn handle_connection<S: Read + Write>(
    mut stream: S,
    reply: QueryReply,
    capture: Option<Arc<Mutex<Vec<String>>>>,
) -> std::io::Result<()> {
    let mut startup = match read_packet_or_eof(&mut stream)? {
        Some(packet) => packet,
        None => return Ok(()),
    };
    if startup == SSL_REQUEST {
        // Refuse TLS, so that the client continues in plaintext.
        stream.write_all(b"N")?;
        stream.flush()?;
        startup = match read_packet_or_eof(&mut stream)? {
            Some(packet) => packet,
            None => return Ok(()),
        };
    }
    if startup.is_empty() {
        return Ok(());
    }

    // AuthenticationOk, server_version, BackendKeyData, ReadyForQuery.
    let mut greeting = message(b'R', &0i32.to_be_bytes());
    let mut params = Vec::new();
    params.extend_from_slice(b"server_version\0");
    params.extend_from_slice(b"17.0\0");
    greeting.extend_from_slice(&message(b'S', &params));
    greeting.extend_from_slice(&message(b'K', &[0, 0, 0, 1, 0, 0, 0, 2]));
    greeting.extend_from_slice(&message(b'Z', b"I"));
    stream.write_all(&greeting)?;
    stream.flush()?;

    if reply == QueryReply::CloseImmediately {
        // The greeting is already on the wire; dropping the stream now makes
        // the client's connection future fail, as a server going away would.
        return Ok(());
    }

    let mut simple_queries = 0u32;
    loop {
        let mut tag = [0u8; 1];
        match stream.read_exact(&mut tag) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        }
        // The body is inspected only for a simple query (SQL text) and for
        // `Describe` (statement vs. portal), so keep it around. A client that
        // hangs up mid-message is a clean close, same as the tag read above.
        let body = match read_packet_or_eof(&mut stream)? {
            Some(packet) => packet,
            None => return Ok(()),
        };

        match tag[0] {
            // Simple query.
            b'Q' => {
                simple_queries += 1;
                if let Some(capture) = &capture {
                    // A panicking connection thread poisons the lock; keep the
                    // captured data usable instead of panicking again here.
                    capture
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(
                            String::from_utf8_lossy(&body)
                                .trim_end_matches('\0')
                                .to_string(),
                        );
                }
                let response = match reply {
                    QueryReply::OneRow => row_reply(),
                    QueryReply::Error => error_reply(),
                    QueryReply::ErrorOnLaterQueries => {
                        if simple_queries == 1 {
                            empty_reply()
                        } else {
                            error_reply()
                        }
                    }
                    QueryReply::NoRows
                    | QueryReply::BoolRow(_)
                    | QueryReply::CloseAfterFirstQuery
                    | QueryReply::CloseImmediately => empty_reply(),
                };
                stream.write_all(&response)?;
                stream.flush()?;
                if reply == QueryReply::CloseAfterFirstQuery {
                    // Dropping the stream half-closes the socket, which the
                    // client reports as a connection error on its future.
                    return Ok(());
                }
            }
            // Parse: acknowledge.
            b'P' => {
                stream.write_all(&message(b'1', &[]))?;
                stream.flush()?;
            }
            // Bind: acknowledge.
            b'B' => {
                stream.write_all(&message(b'2', &[]))?;
                stream.flush()?;
            }
            // Describe: `body[0]` is `S` for a statement, `P` for a portal.
            b'D' => {
                let described = describe_reply(reply, body.first().copied());
                stream.write_all(&described)?;
                stream.flush()?;
            }
            // Execute: stream the canned result rows.
            b'E' => {
                let executed = execute_reply(reply);
                stream.write_all(&executed)?;
                stream.flush()?;
            }
            // Sync: report the transaction as idle.
            b'S' => {
                stream.write_all(&message(b'Z', b"I"))?;
                stream.flush()?;
            }
            // Flush: just push what is buffered.
            b'H' => {
                stream.flush()?;
            }
            // Terminate.
            b'X' => return Ok(()),
            // Close and anything else need no response.
            _ => {}
        }
    }
}

/// The `Describe` answer for the configured reply. `kind` is `Some(b'S')`
/// for a statement describe (which also needs a `ParameterDescription`) and
/// `Some(b'P')` for a portal describe.
fn describe_reply(reply: QueryReply, kind: Option<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    // A statement describe is always followed by a `ParameterDescription`
    // (zero parameters for every query the tests issue), then the row shape.
    if kind == Some(b'S') {
        out.extend_from_slice(&message(b't', &0i16.to_be_bytes()));
    }
    match reply {
        QueryReply::OneRow => out.extend_from_slice(&row_description("spec_hash", 23, 4)),
        QueryReply::BoolRow(_) => out.extend_from_slice(&row_description("exists", 16, 1)),
        // Everything else is described as returning no columns.
        _ => out.extend_from_slice(&message(b'n', &[])),
    }
    out
}

/// The `Execute` answer for the configured reply.
fn execute_reply(reply: QueryReply) -> Vec<u8> {
    let mut out = Vec::new();
    match reply {
        QueryReply::OneRow => {
            out.extend_from_slice(&data_row(b"1"));
            out.extend_from_slice(&message(b'C', b"SELECT 1\0"));
        }
        QueryReply::BoolRow(value) => {
            // tokio_postgres requests binary results for a typed query, and a
            // binary `bool` is a single byte (`1`/`0`), not `t`/`f`.
            out.extend_from_slice(&data_row(&[u8::from(value)]));
            out.extend_from_slice(&message(b'C', b"SELECT 1\0"));
        }
        QueryReply::Error => {
            out.extend_from_slice(&message(
                b'E',
                b"SERROR\0C42P01\0Mrelation does not exist\0\0",
            ));
        }
        // NoRows and the rest report a successful empty result.
        _ => out.extend_from_slice(&message(b'C', b"SELECT 0\0")),
    }
    out
}

/// A `RowDescription` for a single column of the given name, type oid and
/// type size, in text format.
fn row_description(name: &str, type_oid: i32, type_size: i16) -> Vec<u8> {
    let mut description = Vec::new();
    description.extend_from_slice(&1i16.to_be_bytes()); // one column
    description.extend_from_slice(name.as_bytes());
    description.push(0); // column name terminator
    description.extend_from_slice(&0i32.to_be_bytes()); // table oid
    description.extend_from_slice(&0i16.to_be_bytes()); // column number
    description.extend_from_slice(&type_oid.to_be_bytes());
    description.extend_from_slice(&type_size.to_be_bytes());
    description.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
    description.extend_from_slice(&0i16.to_be_bytes()); // text format
    message(b'T', &description)
}

/// A `DataRow` holding a single text-format value.
fn data_row(value: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&1i16.to_be_bytes()); // one column
    data.extend_from_slice(&(value.len() as i32).to_be_bytes());
    data.extend_from_slice(value);
    message(b'D', &data)
}

/// Read one length-prefixed packet and return its body.
///
/// The length field is a 4-byte big-endian `uint32` in the PostgreSQL
/// protocol and includes itself, so the smallest legal value is 4.
fn read_packet(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes);
    if len < 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid packet length {len}"),
        ));
    }
    let body_len = (len - 4) as usize;
    if body_len > 64 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the fake postgres cannot handle huge packets",
        ));
    }
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Frame a message body with its type byte and length prefix.
fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len() + 4).expect("fake postgres message too large");
    let mut out = Vec::new();
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A `CommandComplete` followed by `ReadyForQuery`.
fn empty_reply() -> Vec<u8> {
    let mut out = message(b'C', b"SELECT 1\0");
    out.extend_from_slice(&message(b'Z', b"I"));
    out
}

/// A `RowDescription` with a single `int4` column, one `DataRow` holding
/// `1`, a `CommandComplete`, and `ReadyForQuery`.
fn row_reply() -> Vec<u8> {
    let mut description = Vec::new();
    description.extend_from_slice(&1i16.to_be_bytes()); // one column
    description.extend_from_slice(b"spec_hash\0");
    description.extend_from_slice(&0i32.to_be_bytes()); // table oid
    description.extend_from_slice(&0i16.to_be_bytes()); // column number
    description.extend_from_slice(&23i32.to_be_bytes()); // int4
    description.extend_from_slice(&4i16.to_be_bytes()); // type size
    description.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
    description.extend_from_slice(&0i16.to_be_bytes()); // text format

    let mut data = Vec::new();
    data.extend_from_slice(&1i16.to_be_bytes()); // one column
    data.extend_from_slice(&1i32.to_be_bytes()); // one byte of value
    data.extend_from_slice(b"1");

    let mut out = message(b'T', &description);
    out.extend_from_slice(&message(b'D', &data));
    out.extend_from_slice(&message(b'C', b"SELECT 1\0"));
    out.extend_from_slice(&message(b'Z', b"I"));
    out
}

/// An `ErrorResponse` for a missing table, followed by `ReadyForQuery`.
fn error_reply() -> Vec<u8> {
    let mut out = message(b'E', b"SERROR\0C42P01\0Mrelation does not exist\0\0");
    out.extend_from_slice(&message(b'Z', b"I"));
    out
}
