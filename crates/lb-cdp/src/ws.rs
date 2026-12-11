//! Minimal RFC 6455 WebSocket + HTTP/1.1 request framing for the CDP server.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Parsed HTTP/1.1 request head + body.
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            && self.header("sec-websocket-key").is_some()
    }
}

/// Read one HTTP/1.1 request (head + optional `Content-Length` body).
pub async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated HTTP request",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() > 65_536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid Content-Length header: {val:?}"),
                    )
                })?;
            }
            headers.push((key, val));
        }
    }
    if content_len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body exceeds 16 MiB limit",
        ));
    }

    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated HTTP request body: got {} of {content_len} bytes",
                    body.len()
                ),
            ));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

pub async fn write_http_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    json_body: &str,
) -> std::io::Result<()> {
    write_http_bytes(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        json_body.as_bytes(),
    )
    .await
}

pub async fn write_http_bytes(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

/// Complete the RFC 6455 WebSocket upgrade handshake.
pub async fn accept_websocket(stream: &mut TcpStream, key: &str) -> std::io::Result<()> {
    let accept = ws_accept_key(key.trim());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

/// Read the next WebSocket text message (handles fragmented RFC 6455 frames,
/// client masking enforcement, and interleaved Ping/Pong/Close control frames).
pub async fn read_ws_text(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
    let mut assembled: Option<Vec<u8>> = None;

    loop {
        let mut head = [0u8; 2];
        if let Err(e) = stream.read_exact(&mut head).await {
            if e.kind() == std::io::ErrorKind::UnexpectedEof && assembled.is_none() {
                return Ok(None);
            }
            return Err(e);
        }
        let fin = (head[0] & 0x80) != 0;
        let opcode = head[0] & 0x0f;
        let masked = (head[1] & 0x80) != 0;
        if !masked {
            // RFC 6455 Section 5.1: all frames sent from client to server MUST be masked.
            let _ = write_ws_frame(stream, 0x08, &1002u16.to_be_bytes()).await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unmasked client WebSocket frame",
            ));
        }
        let mut len = u64::from(head[1] & 0x7f);
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await?;
            len = u64::from_be_bytes(ext);
        }
        if len > MAX_MESSAGE_BYTES as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WebSocket frame too large",
            ));
        }
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await?;
        let mut payload = vec![0u8; len as usize];
        stream.read_exact(&mut payload).await?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        match opcode {
            // Text frame (may be initial fragment if !fin)
            0x01 => {
                if assembled.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected new text frame before fragmented message finished",
                    ));
                }
                if fin {
                    return Ok(Some(String::from_utf8_lossy(&payload).into_owned()));
                }
                assembled = Some(payload);
            }
            // Continuation frame
            0x00 => {
                let Some(buf) = assembled.as_mut() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected WebSocket continuation frame",
                    ));
                };
                if buf.len() + payload.len() > MAX_MESSAGE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "reassembled WebSocket message too large",
                    ));
                }
                buf.extend_from_slice(&payload);
                if fin {
                    let full = assembled.take().unwrap_or_default();
                    return Ok(Some(String::from_utf8_lossy(&full).into_owned()));
                }
            }
            // Close control frame
            0x08 => {
                let _ = write_ws_frame(stream, 0x08, &[]).await;
                return Ok(None);
            }
            // Ping -> Pong (allowed interleaved inside fragmented messages)
            0x09 => {
                write_ws_frame(stream, 0x0a, &payload).await?;
            }
            // Pong
            0x0a => {}
            _ => {}
        }
    }
}

pub async fn write_ws_text(stream: &mut TcpStream, text: &str) -> std::io::Result<()> {
    write_ws_frame(stream, 0x01, text.as_bytes()).await
}

async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, data: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(10 + data.len());
    frame.push(0x80 | (opcode & 0x0f));
    let len = data.len();
    if len < 126 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(data);
    stream.write_all(&frame).await?;
    stream.flush().await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// RFC 6455 Sec-WebSocket-Accept derivation: `base64(SHA-1(key + GUID))`.
pub fn ws_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

/// Standard FIPS 180-4 SHA-1 used exclusively for RFC 6455 WebSocket handshake.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_vector() {
        // Exact test vector from RFC 6455 Section 1.3.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    fn masked_client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        out
    }

    #[tokio::test]
    async fn fragmented_ws_text_with_interleaved_ping_reassembles() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&masked_client_frame(false, 0x01, b"hello "))
                .await
                .unwrap();
            s.write_all(&masked_client_frame(true, 0x09, b"hi"))
                .await
                .unwrap();
            s.write_all(&masked_client_frame(true, 0x00, b"samurai"))
                .await
                .unwrap();
            let mut pong = [0u8; 4];
            s.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong[0], 0x8a);
            assert_eq!(&pong[2..4], b"hi");
        });
        let (mut srv, _) = listener.accept().await.unwrap();
        let msg = read_ws_text(&mut srv).await.unwrap();
        assert_eq!(msg.as_deref(), Some("hello samurai"));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn unmasked_client_frame_is_rejected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            // FIN=1, text=0x01, MASK=0, len=2, payload="hi"
            s.write_all(&[0x81, 0x02, b'h', b'i']).await.unwrap();
        });
        let (mut srv, _) = listener.accept().await.unwrap();
        let err = read_ws_text(&mut srv).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn invalid_content_length_and_truncated_body_are_rejected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"POST /render HTTP/1.1\r\nContent-Length: nope\r\n\r\n")
                .await
                .unwrap();
        });
        let (mut srv, _) = listener.accept().await.unwrap();
        let err = read_http_request(&mut srv).await.err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"POST /render HTTP/1.1\r\nContent-Length: 20\r\n\r\nabc")
                .await
                .unwrap();
        });
        let (mut srv2, _) = listener.accept().await.unwrap();
        let err2 = read_http_request(&mut srv2).await.err().unwrap();
        assert_eq!(err2.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
