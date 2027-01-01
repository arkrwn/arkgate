use bytes::Bytes;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::{net::SocketAddr, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::timeout,
};
use tokio_openssl::SslStream;

const LIMIT: Duration = Duration::from_secs(10);
type TlsStream = SslStream<TcpStream>;

async fn tls(addr: SocketAddr, protocols: &[u8]) -> TlsStream {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(protocols).unwrap();
    let ssl = connector
        .build()
        .configure()
        .unwrap()
        .into_ssl("localhost")
        .unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = SslStream::new(ssl, stream).unwrap();
    Pin::new(&mut stream).connect().await.unwrap();
    stream
}

pub struct Client {
    sender: h2::client::SendRequest<Bytes>,
    authority: String,
    _driver: JoinHandle<Result<(), h2::Error>>,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        let stream = tls(addr, b"\x02h2\x08http/1.1").await;
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(connection);
        Self {
            sender,
            authority: format!("localhost:{}", addr.port()),
            _driver: driver,
        }
    }

    pub fn request(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<h2::client::ResponseFuture, h2::Error> {
        let mut builder = http::Request::builder()
            .method("GET")
            .uri(format!("https://{}{}", self.authority, path))
            .version(http::Version::HTTP_2);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, send) = self.sender.send_request(request, true)?;
        drop(send);
        Ok(response)
    }

    pub fn start_get(&mut self, path: &str) -> Result<h2::client::ResponseFuture, h2::Error> {
        self.request(path, &[])
    }

    pub async fn post_split(&mut self, path: &str, body: &[u8], delay: Duration) -> Answer {
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{}{}", self.authority, path))
            .version(http::Version::HTTP_2)
            .header("content-length", body.len())
            .body(())
            .unwrap();
        let (response, mut send) = self.sender.send_request(request, false).unwrap();
        tokio::time::sleep(delay).await;
        let sent = send.send_data(bytes::Bytes::copy_from_slice(body), true);
        let mut answer = read(response).await;
        if let Err(error) = sent
            && answer.body.is_ok()
        {
            answer.body = Err(error);
        }
        answer
    }

    /// A GET whose body, when there is one, goes in a DATA frame without a
    /// `content-length` header.
    pub async fn get_with_body(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Full {
        let mut builder = http::Request::builder()
            .method("GET")
            .uri(format!("https://{}{}", self.authority, path))
            .version(http::Version::HTTP_2);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, mut send) = self.sender.send_request(request, body.is_empty()).unwrap();
        if !body.is_empty() {
            send.send_data(Bytes::copy_from_slice(body), true).unwrap();
        }
        let response = timeout(LIMIT, response).await.unwrap().unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let mut stream = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = timeout(LIMIT, stream.data()).await.unwrap() {
            body.extend_from_slice(&chunk.unwrap());
        }
        Full {
            status,
            headers,
            body,
        }
    }

    pub async fn get_answer(&mut self, path: &str) -> Answer {
        read(self.request(path, &[]).unwrap()).await
    }

    pub async fn status(&mut self, path: &str, headers: &[(&str, &str)]) -> u16 {
        let response = self.request(path, headers).unwrap();
        let mut response = timeout(LIMIT, response).await.unwrap().unwrap();
        let status = response.status().as_u16();
        while let Some(chunk) = response.body_mut().data().await {
            chunk.unwrap();
        }
        status
    }
}

pub struct Answer {
    pub status: u16,
    pub body: Result<Vec<u8>, h2::Error>,
}

pub struct Full {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

pub async fn read(response: h2::client::ResponseFuture) -> Answer {
    match timeout(LIMIT, response).await.unwrap() {
        Ok(response) => {
            let status = response.status().as_u16();
            let mut body = Vec::new();
            let mut stream = response.into_body();
            let mut settled = Ok(());
            while let Some(chunk) = stream.data().await {
                match chunk {
                    Ok(chunk) => body.extend_from_slice(&chunk),
                    Err(error) => {
                        settled = Err(error);
                        break;
                    }
                }
            }
            Answer {
                status,
                body: settled.map(|()| body),
            }
        }
        Err(error) => Answer {
            status: 0,
            body: Err(error),
        },
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Status(u16),
    Reset(u32),
    GoAway(u32),
    Closed,
    Other,
}

pub struct RawClient {
    stream: TlsStream,
    next_stream: u32,
}

impl RawClient {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self::connect_opening(addr, &[], None).await
    }

    /// A client that opens HTTP/2 with these settings, as the bytes of
    /// their frame, and with this change of the window of the connection.
    #[allow(dead_code)]
    pub async fn connect_opening(addr: SocketAddr, settings: &[u8], window: Option<u32>) -> Self {
        let mut stream = tls(addr, b"\x02h2\x08http/1.1").await;
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        write_frame(&mut stream, 0x4, 0, 0, settings).await;
        if let Some(window) = window {
            write_frame(&mut stream, 0x8, 0, 0, &window.to_be_bytes()).await;
        }
        let mut client = Self {
            stream,
            next_stream: 1,
        };
        client.acknowledge_settings().await;
        client
    }

    async fn acknowledge_settings(&mut self) {
        let mut head = [0u8; 9];
        self.stream.read_exact(&mut head).await.unwrap();
        let length =
            (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
        let mut payload = vec![0u8; length];
        self.stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(head[3], 0x4, "expected the server SETTINGS frame");
        if head[4] & 0x1 == 0 {
            write_frame(&mut self.stream, 0x4, 0x1, 0, &[]).await;
        }
    }

    pub async fn request(&mut self, fields: &[(&str, &str)]) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let block = encode_headers(fields);
        write_frame(&mut self.stream, 0x1, 0x5, stream, &block).await;
        stream
    }

    pub async fn begin_head(&mut self, fields: &[(&str, &str)], missing: usize) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let block = encode_headers(fields);
        write_frame_len(
            &mut self.stream,
            0x1,
            0,
            stream,
            &block,
            block.len() + missing,
        )
        .await;
        stream
    }

    pub async fn write_byte(&mut self, byte: u8) -> bool {
        if self.stream.write_all(&[byte]).await.is_err() {
            return false;
        }
        self.stream.flush().await.is_ok()
    }

    pub async fn reset(&mut self, stream: u32, reason: u32) {
        write_frame(&mut self.stream, 0x3, 0, stream, &reason.to_be_bytes()).await;
    }

    pub async fn read_event(&mut self) -> Event {
        timeout(LIMIT, self.read_frame()).await.unwrap()
    }

    async fn read_frame(&mut self) -> Event {
        loop {
            let mut head = [0u8; 9];
            if self.stream.read_exact(&mut head).await.is_err() {
                return Event::Closed;
            }
            let length =
                (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
            assert!(length <= 16 * 1024 * 1024, "unexpectedly large test frame");
            let kind = head[3];
            let flags = head[4];
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            let mut payload = vec![0u8; length];
            if self.stream.read_exact(&mut payload).await.is_err() {
                return Event::Closed;
            }
            match kind {
                0x1 => {
                    assert_ne!(stream, 0);
                    return response_status(&payload).map_or(Event::Other, Event::Status);
                }
                0x3 => {
                    assert_eq!(payload.len(), 4);
                    return Event::Reset(u32::from_be_bytes(payload[..4].try_into().unwrap()));
                }
                0x7 => {
                    assert!(payload.len() >= 8);
                    return Event::GoAway(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                }
                0x4 if flags & 0x1 == 0 => {
                    write_frame(&mut self.stream, 0x4, 0x1, 0, &[]).await;
                }
                _ => {}
            }
        }
    }
}

async fn write_frame(stream: &mut TlsStream, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    write_frame_len(stream, kind, flags, id, payload, payload.len()).await;
}

async fn write_frame_len(
    stream: &mut TlsStream,
    kind: u8,
    flags: u8,
    id: u32,
    payload: &[u8],
    length: usize,
) {
    assert!(length <= 0x00ff_ffff);
    let head = [
        ((length >> 16) & 0xff) as u8,
        ((length >> 8) & 0xff) as u8,
        (length & 0xff) as u8,
        kind,
        flags,
        ((id >> 24) & 0x7f) as u8,
        ((id >> 16) & 0xff) as u8,
        ((id >> 8) & 0xff) as u8,
        (id & 0xff) as u8,
    ];
    stream.write_all(&head).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
}

fn encode_integer(value: usize, prefix: u8, flags: u8, out: &mut Vec<u8>) {
    let max = (1usize << prefix) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push(((rest & 0x7f) | 0x80) as u8);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn encode_string(value: &str, out: &mut Vec<u8>) {
    encode_integer(value.len(), 7, 0, out);
    out.extend_from_slice(value.as_bytes());
}

fn encode_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        match (*name, *value) {
            (":method", "GET") => out.push(0x82),
            (":scheme", "http") => out.push(0x86),
            (":scheme", "https") => out.push(0x87),
            (":path", "/") => out.push(0x84),
            _ => {
                out.push(0);
                encode_string(name, &mut out);
                encode_string(value, &mut out);
            }
        }
    }
    out
}

fn decode_integer(input: &[u8], prefix: u8) -> Option<(usize, usize)> {
    let first = *input.first()?;
    let max = (1usize << prefix) - 1;
    let mut value = usize::from(first & (max as u8));
    if value < max {
        return Some((value, 1));
    }
    let mut shift = 0;
    for (index, byte) in input.iter().enumerate().skip(1) {
        value += usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
    None
}

fn decode_string(input: &[u8]) -> Option<(&[u8], usize)> {
    let (length, used) = decode_integer(input, 7)?;
    if input[0] & 0x80 != 0 || input.len() < used + length {
        return None;
    }
    Some((&input[used..used + length], used + length))
}

fn response_status(payload: &[u8]) -> Option<u16> {
    let first = *payload.first()?;
    if first & 0x80 != 0 {
        let (index, _) = decode_integer(payload, 7)?;
        return match index {
            8 => Some(200),
            9 => Some(204),
            10 => Some(206),
            11 => Some(304),
            12 => Some(400),
            13 => Some(404),
            14 => Some(500),
            _ => None,
        };
    }
    let prefix = if first & 0x40 != 0 { 6 } else { 4 };
    let (name_index, used) = decode_integer(payload, prefix)?;
    let (name, value_start) = if name_index == 0 {
        let (name, name_used) = decode_string(&payload[used..])?;
        (name, used + name_used)
    } else if name_index == 8 {
        (b":status".as_slice(), used)
    } else {
        return None;
    };
    if name != b":status" {
        return None;
    }
    let (value, _) = decode_string(&payload[value_start..])?;
    std::str::from_utf8(value).ok()?.parse().ok()
}
