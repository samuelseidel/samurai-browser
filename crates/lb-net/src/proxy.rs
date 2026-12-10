//! SOCKS5 (`socks5://`, `socks5h://`) and HTTP CONNECT (`http://`) proxy tunnels.
//!
//! Preserves the full BoringSSL ClientHello and forked HTTP/2 wire fingerprint
//! inside the proxy tunnel, including RFC 1929 username/password auth (used by
//! Tor's `IsolateSOCKSAuth` stream isolation).

use std::net::IpAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::error::NetError;

/// Parsed proxy configuration.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    Http,
}

impl ProxyConfig {
    pub fn from_url(url: &Url) -> Result<Self, NetError> {
        let kind = match url.scheme() {
            "socks5" | "socks5h" => ProxyKind::Socks5,
            "http" => ProxyKind::Http,
            other => {
                return Err(NetError::Proxy(format!(
                    "unsupported proxy scheme {other:?} (expected socks5, socks5h, or http)"
                )));
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| NetError::Proxy(format!("proxy url missing host: {url}")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let default_port = match kind {
            ProxyKind::Socks5 => 1080,
            ProxyKind::Http => 8080,
        };
        let port = url.port().unwrap_or(default_port);
        let username = if url.username().is_empty() {
            None
        } else {
            Some(url.username().to_owned())
        };
        let password = url.password().map(ToOwned::to_owned);
        Ok(Self {
            kind,
            host,
            port,
            username,
            password,
        })
    }
}

/// Complete the proxy tunnel handshake on an already-connected TCP stream to
/// the proxy server so subsequent bytes flow directly to `target_host:target_port`.
pub async fn handshake(
    stream: &mut TcpStream,
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), NetError> {
    match proxy.kind {
        ProxyKind::Socks5 => socks5_handshake(stream, proxy, target_host, target_port).await,
        ProxyKind::Http => http_connect_handshake(stream, proxy, target_host, target_port).await,
    }
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), NetError> {
    let has_auth = proxy.username.is_some();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| NetError::Proxy(format!("socks5 greeting write: {e}")))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| NetError::Proxy(format!("socks5 greeting read: {e}")))?;
    if resp[0] != 0x05 {
        return Err(NetError::Proxy(format!("socks5 bad version: {}", resp[0])));
    }

    match resp[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.username.as_deref().unwrap_or("").as_bytes();
            let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(NetError::Proxy(
                    "socks5 credentials exceed 255 bytes".into(),
                ));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .await
                .map_err(|e| NetError::Proxy(format!("socks5 auth write: {e}")))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| NetError::Proxy(format!("socks5 auth read: {e}")))?;
            if auth_resp[1] != 0x00 {
                return Err(NetError::Proxy("socks5 authentication rejected".into()));
            }
        }
        other => {
            return Err(NetError::Proxy(format!(
                "socks5 unsupported auth method: 0x{other:02x}"
            )));
        }
    }

    // CONNECT command (0x01). Prefer remote DNS (ATYP=0x03) for hostnames so
    // Tor / proxy resolves the name without leaking local DNS.
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host_bytes = target_host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(NetError::Proxy("target hostname exceeds 255 bytes".into()));
            }
            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| NetError::Proxy(format!("socks5 connect write: {e}")))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| NetError::Proxy(format!("socks5 connect read: {e}")))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(NetError::Proxy(format!(
            "socks5 connect failed (ver={}, rep=0x{:02x})",
            head[0], head[1]
        )));
    }
    // Drain bound address + port.
    let skip_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .map_err(|e| NetError::Proxy(format!("socks5 bound len read: {e}")))?;
            l[0] as usize + 2
        }
        other => {
            return Err(NetError::Proxy(format!(
                "socks5 unknown bound atyp: 0x{other:02x}"
            )));
        }
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| NetError::Proxy(format!("socks5 bound addr read: {e}")))?;
    Ok(())
}

async fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), NetError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = &proxy.username {
        let pass = proxy.password.as_deref().unwrap_or("");
        let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| NetError::Proxy(format!("http connect write: {e}")))?;

    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while buf.len() < 16_384 {
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| NetError::Proxy(format!("http connect read: {e}")))?;
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header = String::from_utf8_lossy(&buf);
    let first_line = header.lines().next().unwrap_or("");
    let status_ok = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !status_ok {
        return Err(NetError::Proxy(format!(
            "http connect rejected: {first_line}"
        )));
    }
    Ok(())
}

fn base64_encode(input: &[u8]) -> String {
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
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }

    #[tokio::test]
    async fn socks5_auth_handshake_succeeds_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 4];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            sock.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_head = [0u8; 2];
            sock.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head[0], 0x01);
            let mut u = vec![0u8; auth_head[1] as usize];
            sock.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut p).await.unwrap();
            assert_eq!(&u, b"tor1");
            assert_eq!(&p, b"secret");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req = [0u8; 4];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0x05, 0x01, 0x00, 0x03]);
            let mut hlen = [0u8; 1];
            sock.read_exact(&mut hlen).await.unwrap();
            let mut host = vec![0u8; hlen[0] as usize];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(&host, b"example.test");
            assert_eq!(u16::from_be_bytes(port), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        });

        let proxy_url =
            Url::parse(&format!("socks5h://tor1:secret@127.0.0.1:{}", addr.port())).unwrap();
        let cfg = ProxyConfig::from_url(&proxy_url).unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        handshake(&mut client, &cfg, "example.test", 443)
            .await
            .unwrap();
        server.await.unwrap();
    }
}
