//! The daemon's HTTP/1.1 server, written for it: the requests of the remote-signing API and no more.
//!
//! Each connection has a thread that reads its requests one after the other and hands each to the
//! daemon with the time it came and a way to answer it. While a request waits for its answer, that
//! thread watches the connection: a client that closes it has given up, and the request is marked
//! so. The daemon then leaves it out rather than sign for nobody: a vote signed for a client that
//! left would still be in the device's record, and the same vote asked again refused.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// The longest head of a request, its line and its headers.
const HEAD_LIMIT: usize = 16 << 10;
/// How often a waiting request's connection is looked at.
const WATCH: Duration = Duration::from_millis(20);

pub struct Request {
    pub method: String,
    /// The path, with its query if it has one.
    pub path: String,
    pub wants_json: bool,
    pub body: Vec<u8>,
    pub arrived: Instant,
    gone: Arc<AtomicBool>,
    answer: mpsc::Sender<Answer>,
}

struct Answer {
    status: u16,
    json: bool,
    body: String,
}

impl Request {
    /// The client closed its connection: nobody waits for the answer any more.
    pub fn gone(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }

    pub fn respond(self, status: u16, json: bool, body: impl Into<String>) {
        let body = body.into();
        let _ = self.answer.send(Answer { status, json, body });
    }

    /// A request that came from no connection, for the daemon's tests: its answers go nowhere.
    #[cfg(test)]
    pub fn made_up() -> Request {
        Request {
            method: "POST".into(),
            path: "/".into(),
            wants_json: true,
            body: Vec::new(),
            arrived: Instant::now(),
            gone: Arc::new(AtomicBool::new(false)),
            answer: mpsc::channel().0,
        }
    }
}

/// Listens at `address`, and gives each request to the receiver as it comes.
pub fn listen(address: &str, body_limit: usize) -> io::Result<mpsc::Receiver<Request>> {
    let listener = TcpListener::bind(address)?;
    let (to_daemon, requests) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let to_daemon = to_daemon.clone();
            thread::spawn(move || {
                let _ = connection(stream, &to_daemon, body_limit);
            });
        }
    });
    Ok(requests)
}

/// The head of a request, up to its empty line; None if the client closed the connection first.
fn head(reader: &mut impl BufRead) -> io::Result<Option<Vec<String>>> {
    let mut lines = Vec::new();
    let mut size = 0;
    loop {
        let mut line = String::new();
        let read = reader
            .by_ref()
            .take((HEAD_LIMIT - size + 1) as u64)
            .read_line(&mut line)?;
        if read == 0 {
            return if lines.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        size += read;
        if size > HEAD_LIMIT || !line.ends_with('\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too long"));
        }
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        if line.is_empty() {
            if lines.is_empty() {
                continue; // an empty line before a request is allowed (RFC 9112, 2.2)
            }
            return Ok(Some(lines));
        }
        lines.push(line);
    }
}

/// One line of a body sent in chunks, without its end.
fn line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    let read = reader
        .by_ref()
        .take(HEAD_LIMIT as u64 + 1)
        .read_line(&mut line)?;
    if read == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if read > HEAD_LIMIT || !line.ends_with('\n') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// A body sent in chunks (RFC 9112, 7.1): each chunk's size in hex on a line, the chunk and a line
/// end; a chunk of size 0 ends it, after which come trailer lines up to an empty one. When it is
/// malformed or too large, the status to refuse it with.
fn chunked_body(reader: &mut impl BufRead, limit: usize) -> io::Result<Result<Vec<u8>, u16>> {
    let mut body = Vec::new();
    loop {
        let size_line = line(reader)?;
        let digits = size_line.split(';').next().unwrap_or("").trim();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Err(400));
        }
        let Ok(size) = usize::from_str_radix(digits, 16) else {
            return Ok(Err(413));
        };
        if size == 0 {
            break;
        }
        if size > limit - body.len() {
            return Ok(Err(413));
        }
        let at = body.len();
        body.resize(at + size, 0);
        reader.read_exact(&mut body[at..])?;
        if !line(reader)?.is_empty() {
            return Ok(Err(400));
        }
    }
    while !line(reader)?.is_empty() {}
    Ok(Ok(body))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "",
    }
}

fn write_answer(out: &mut impl Write, answer: &Answer, close: bool) -> io::Result<()> {
    let kind = if answer.json {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    write!(
        out,
        "HTTP/1.1 {} {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{}\r\n",
        answer.status,
        reason(answer.status),
        answer.body.len(),
        if close { "Connection: close\r\n" } else { "" }
    )?;
    out.write_all(answer.body.as_bytes())?;
    out.flush()
}

/// Whether the client has closed the connection, looked at without waiting and without taking
/// anything it sent.
fn closed(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let seen = stream.peek(&mut [0u8; 1]);
    let _ = stream.set_nonblocking(false);
    match seen {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted,
    }
}

fn connection(
    stream: TcpStream,
    to_daemon: &mpsc::Sender<Request>,
    body_limit: usize,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut out = stream.try_clone()?;
    loop {
        let refuse = |out: &mut TcpStream, status: u16, why: &str| {
            let answer = Answer {
                status,
                json: false,
                body: why.into(),
            };
            write_answer(out, &answer, true)
        };
        let lines = match head(&mut reader) {
            Ok(Some(lines)) => lines,
            Ok(None) => return Ok(()),
            Err(e) => {
                let _ = refuse(&mut out, 400, "a request that can't be read");
                return Err(e);
            }
        };
        let mut words = lines[0].split(' ');
        let (Some(method), Some(path), Some(version), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return refuse(&mut out, 400, "a request line that can't be read");
        };
        let (method, path) = (method.to_owned(), path.to_owned());
        let mut length = 0usize;
        let mut close = version == "HTTP/1.0";
        let (mut wants_json, mut chunked, mut expects) = (false, false, false);
        for line in &lines[1..] {
            let Some((name, value)) = line.split_once(':') else {
                return refuse(&mut out, 400, "a header that can't be read");
            };
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => match value.parse() {
                    Ok(n) => length = n,
                    Err(_) => return refuse(&mut out, 400, "a Content-Length that is no number"),
                },
                "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => chunked = true,
                "transfer-encoding" => {
                    return refuse(&mut out, 400, "a transfer coding other than chunked")
                }
                "accept" => wants_json = value.contains("json"),
                "expect" => expects = value.eq_ignore_ascii_case("100-continue"),
                "connection" => {
                    let value = value.to_ascii_lowercase();
                    if value.contains("close") {
                        close = true;
                    } else if value.contains("keep-alive") {
                        close = false;
                    }
                }
                _ => {}
            }
        }
        let too_large = format!("a body of more than {} MiB", body_limit >> 20);
        if !chunked && length > body_limit {
            return refuse(&mut out, 413, &too_large);
        }
        if expects && (chunked || length > 0) {
            out.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        let body = if chunked {
            // With both, the chunks win (RFC 9112, 6.3), and the connection ends after the answer.
            close = close || length > 0;
            match chunked_body(&mut reader, body_limit) {
                Ok(Ok(body)) => body,
                Ok(Err(413)) => return refuse(&mut out, 413, &too_large),
                Ok(Err(_)) => return refuse(&mut out, 400, "a body in chunks that can't be read"),
                Err(e) => {
                    let _ = refuse(&mut out, 400, "a body in chunks that can't be read");
                    return Err(e);
                }
            }
        } else {
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body)?;
            body
        };
        let (answer, answered) = mpsc::channel();
        let gone = Arc::new(AtomicBool::new(false));
        let request = Request {
            method,
            path,
            wants_json,
            body,
            arrived: Instant::now(),
            gone: gone.clone(),
            answer,
        };
        if to_daemon.send(request).is_err() {
            return Ok(());
        }
        let answer = loop {
            match answered.recv_timeout(WATCH) {
                Ok(answer) => break answer,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
                // Data waiting in the reader's buffer is a request sent before this one was
                // answered: the client is there.
                Err(RecvTimeoutError::Timeout) if reader.buffer().is_empty() && closed(&stream) => {
                    gone.store(true, Ordering::Relaxed);
                    return Ok(());
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        write_answer(&mut out, &answer, close)?;
        if close {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> (String, mpsc::Receiver<Request>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener);
        let requests = listen(&address, 1 << 20).unwrap();
        (address, requests)
    }

    fn read_answer(reader: &mut BufReader<TcpStream>) -> (u16, String) {
        let lines = head(reader).unwrap().unwrap();
        let status = lines[0].split(' ').nth(1).unwrap().parse().unwrap();
        let length: usize = lines
            .iter()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).unwrap();
        (status, String::from_utf8(body).unwrap())
    }

    #[test]
    fn two_requests_on_one_connection_each_get_their_answer() {
        let (address, requests) = server();
        let stream = TcpStream::connect(&address).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut out = stream;
        for n in 0..2 {
            let body = format!("{{\"n\":{n}}}");
            write!(
                out,
                "POST /api/v1/eth2/sign/0xab HTTP/1.1\r\nHost: x\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(
                (request.method.as_str(), request.path.as_str()),
                ("POST", "/api/v1/eth2/sign/0xab")
            );
            assert!(request.wants_json);
            assert_eq!(request.body, body.as_bytes());
            request.respond(200, true, format!("answer {n}"));
            assert_eq!(read_answer(&mut reader), (200, format!("answer {n}")));
        }
    }

    #[test]
    fn a_client_that_closes_while_its_request_waits_is_gone() {
        let (address, requests) = server();
        let mut stream = TcpStream::connect(&address).unwrap();
        stream
            .write_all(b"POST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
        let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
        thread::sleep(WATCH * 5);
        assert!(!request.gone(), "the client is still there");
        drop(stream);
        let start = Instant::now();
        while !request.gone() && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(WATCH);
        }
        assert!(request.gone());
    }

    #[test]
    fn a_body_in_chunks_is_read_whole() {
        let (address, requests) = server();
        let stream = TcpStream::connect(&address).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut out = stream;
        out.write_all(
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
              4;name=value\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nTrailer: x\r\n\r\n",
        )
        .unwrap();
        let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(request.body, b"{\"a\":1}");
        request.respond(200, false, "ok");
        assert_eq!(read_answer(&mut reader), (200, "ok".into()));
    }

    #[test]
    fn a_body_too_large_or_malformed_is_refused() {
        let (address, _requests) = server();
        for (head, status) in [
            ("POST /x HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n", 413),
            (
                "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1E8481\r\n",
                413,
            ),
            (
                "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFFFFFF\r\n",
                413,
            ),
            (
                "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n",
                400,
            ),
            (
                "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}}\r\n0\r\n\r\n",
                400,
            ),
            ("POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", 400),
            ("POST /x HTTP/1.1\r\nContent-Length: two\r\n\r\n", 400),
        ] {
            let stream = TcpStream::connect(&address).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut out = stream;
            out.write_all(head.as_bytes()).unwrap();
            assert_eq!(read_answer(&mut reader).0, status, "{head}");
        }
    }

    #[test]
    fn a_client_that_expects_100_continue_is_told_to_send_its_body() {
        let (address, requests) = server();
        let stream = TcpStream::connect(&address).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut out = stream;
        out.write_all(b"POST /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n")
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "HTTP/1.1 100 Continue\r\n");
        reader.read_line(&mut line).unwrap();
        out.write_all(b"{}").unwrap();
        let request = requests.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(request.body, b"{}");
        request.respond(200, false, "ok");
        assert_eq!(read_answer(&mut reader), (200, "ok".into()));
    }

    #[test]
    fn a_request_with_connection_close_ends_the_connection() {
        let (address, requests) = server();
        let stream = TcpStream::connect(&address).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut out = stream;
        out.write_all(b"GET /upcheck HTTP/1.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        requests
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .respond(200, false, "OK");
        assert_eq!(read_answer(&mut reader), (200, "OK".into()));
        let mut rest = Vec::new();
        assert_eq!(reader.read_to_end(&mut rest).unwrap(), 0);
    }
}
