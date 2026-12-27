#![deny(unsafe_code)]

//! System Tor proxy detection (Whonix / Tails) and lightweight RFC 1928 SOCKS5
//! client connector used to avoid Tor-over-Tor when running inside environments
//! that already provide a system Tor daemon.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Official Whonix marker file path per
/// <https://www.whonix.org/wiki/Dev/Project_friendly_applications_best_practices#Programmatically_Detecting_Whonix_.E2.84.A2>.
pub const WHONIX_MARKER_PATH: &str = "/usr/share/whonix/marker";

/// Standard Tails OS version marker file path.
pub const TAILS_MARKER_PATH: &str = "/etc/amnesia/version";

/// Default system Tor SOCKS5 proxy address on Whonix Workstation and Tails.
pub const DEFAULT_SYSTEM_TOR_SOCKS_ADDR: &str = "127.0.0.1:9050";

/// Environment variable allowing explicit override of the external Tor SOCKS5
/// proxy address (e.g. `127.0.0.1:9050` or `socks5h://127.0.0.1:9050`).
pub const TOR_SOCKS_PROXY_ENV: &str = "TOR_SOCKS_PROXY";

/// Whonix/Tor-convention host override environment variable.
pub const TOR_SOCKS_HOST_ENV: &str = "TOR_SOCKS_HOST";

/// Whonix/Tor-convention port override environment variable.
pub const TOR_SOCKS_PORT_ENV: &str = "TOR_SOCKS_PORT";

/// Detected system Tor environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemTorEnv {
    Whonix,
    Tails,
    Custom,
}

impl fmt::Display for SystemTorEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Whonix => f.write_str("Whonix"),
            Self::Tails => f.write_str("Tails"),
            Self::Custom => f.write_str("custom SOCKS5 proxy"),
        }
    }
}

/// Configuration for routing traffic through an external system Tor SOCKS5 proxy
/// instead of starting the internal Arti client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemTorProxy {
    pub env: SystemTorEnv,
    pub addr: SocketAddr,
}

impl SystemTorProxy {
    /// Returns the raw `SocketAddr` of the SOCKS5 proxy.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the `host:port` string expected by `electrum_client::Socks5Config::new`.
    pub fn electrum_socks5_addr(&self) -> String {
        self.addr.to_string()
    }

    /// Returns a `socks5h://host:port` URL for `reqwest::Proxy::all` and WebView
    /// `ALL_PROXY`, ensuring DNS resolution is performed remotely by Tor.
    pub fn reqwest_proxy_url(&self) -> String {
        format!("socks5h://{}", self.addr)
    }
}

/// Parse a SOCKS5 proxy string in `host:port`, `socks5://host:port`, or
/// `socks5h://host:port` format into a `SocketAddr`.
pub fn parse_socks5_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("socks5h://")
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');

    stripped.parse::<SocketAddr>().ok()
}

/// Detect whether we are running inside Whonix or Tails (or have an explicit
/// `TOR_SOCKS_PROXY` override), returning the system Tor SOCKS5 proxy to use.
pub fn detect_system_tor_proxy() -> Option<SystemTorProxy> {
    let proxy_env = std::env::var(TOR_SOCKS_PROXY_ENV).ok();
    let host_env = std::env::var(TOR_SOCKS_HOST_ENV).ok();
    let port_env = std::env::var(TOR_SOCKS_PORT_ENV).ok();

    detect_system_tor_proxy_with(
        Path::new(WHONIX_MARKER_PATH),
        Path::new(TAILS_MARKER_PATH),
        proxy_env.as_deref(),
        host_env.as_deref(),
        port_env.as_deref(),
    )
}

/// Testable helper for [`detect_system_tor_proxy`].
pub fn detect_system_tor_proxy_with(
    whonix_marker: &Path,
    tails_marker: &Path,
    proxy_env: Option<&str>,
    host_env: Option<&str>,
    port_env: Option<&str>,
) -> Option<SystemTorProxy> {
    let detected_env = if whonix_marker.exists() {
        Some(SystemTorEnv::Whonix)
    } else if tails_marker.exists() {
        Some(SystemTorEnv::Tails)
    } else {
        None
    };

    if let Some(raw) = proxy_env {
        if let Some(addr) = parse_socks5_addr(raw) {
            return Some(SystemTorProxy {
                env: detected_env.unwrap_or(SystemTorEnv::Custom),
                addr,
            });
        }
        tracing::warn!(
            value = raw,
            env_var = TOR_SOCKS_PROXY_ENV,
            "Ignoring invalid SOCKS5 proxy address"
        );
    }

    let env = detected_env?;

    let addr = match (host_env, port_env) {
        (Some(host), Some(port)) => format!("{}:{}", host.trim(), port.trim())
            .parse::<SocketAddr>()
            .ok(),
        (Some(host), None) => format!("{}:9050", host.trim()).parse::<SocketAddr>().ok(),
        (None, Some(port)) => format!("127.0.0.1:{}", port.trim())
            .parse::<SocketAddr>()
            .ok(),
        (None, None) => None,
    }
    .unwrap_or_else(|| {
        DEFAULT_SYSTEM_TOR_SOCKS_ADDR
            .parse()
            .expect("default system Tor SOCKS5 addr is valid")
    });

    Some(SystemTorProxy { env, addr })
}

/// Open a TCP stream to `(target_host, target_port)` through a SOCKS5 proxy
/// using RFC 1928. Domain names (including `.onion`) are sent with `ATYP = 0x03`
/// so DNS resolution always occurs on the Tor daemon and never leaks locally.
pub async fn socks5_connect(
    proxy: SocketAddr,
    target_host: &str,
    target_port: u16,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;

    // 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No authentication)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;

    let mut greeting_reply = [0u8; 2];
    stream.read_exact(&mut greeting_reply).await?;
    if greeting_reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected SOCKS version in greeting: {}",
                greeting_reply[0]
            ),
        ));
    }
    if greeting_reply[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SOCKS5 proxy rejected no-auth method: 0x{:02x}",
                greeting_reply[1]
            ),
        ));
    }

    // 2. CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);

    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid SOCKS5 target hostname length: {}",
                    host_bytes.len()
                ),
            ));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    // 3. CONNECT reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected SOCKS version in reply: {}", reply_hdr[0]),
        ));
    }
    if reply_hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                reply_hdr[1]
            ),
        ));
    }

    // Drain BND.ADDR + BND.PORT
    match reply_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 address type in reply: 0x{:02x}", other),
            ));
        }
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parse_socks5_addr_variants() {
        let expected: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        assert_eq!(parse_socks5_addr("127.0.0.1:9050"), Some(expected));
        assert_eq!(parse_socks5_addr("socks5://127.0.0.1:9050"), Some(expected));
        assert_eq!(
            parse_socks5_addr("socks5h://127.0.0.1:9050/"),
            Some(expected)
        );
        assert_eq!(parse_socks5_addr("  "), None);
        assert_eq!(parse_socks5_addr("not-an-addr"), None);
    }

    #[test]
    fn detects_whonix_marker_and_formats_proxy_urls() {
        let dir = std::env::temp_dir().join(format!("swap-tor-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let whonix = dir.join("whonix-marker");
        let tails = dir.join("tails-marker");
        std::fs::write(&whonix, b"").unwrap();

        let detected = detect_system_tor_proxy_with(&whonix, &tails, None, None, None)
            .expect("should detect Whonix");
        assert_eq!(detected.env, SystemTorEnv::Whonix);
        assert_eq!(detected.electrum_socks5_addr(), "127.0.0.1:9050");
        assert_eq!(detected.reqwest_proxy_url(), "socks5h://127.0.0.1:9050");

        let custom = detect_system_tor_proxy_with(
            &whonix,
            &tails,
            None,
            Some("10.152.152.10"),
            Some("9150"),
        )
        .expect("should detect Whonix with custom host/port");
        assert_eq!(custom.env, SystemTorEnv::Whonix);
        assert_eq!(custom.electrum_socks5_addr(), "10.152.152.10:9150");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_tails_and_explicit_override() {
        let missing = Path::new("/nonexistent/swap-tor/missing");
        assert_eq!(
            detect_system_tor_proxy_with(missing, missing, None, None, None),
            None
        );

        let override_only = detect_system_tor_proxy_with(
            missing,
            missing,
            Some("socks5h://127.0.0.1:9150"),
            None,
            None,
        )
        .expect("should detect explicit override");
        assert_eq!(override_only.env, SystemTorEnv::Custom);
        assert_eq!(override_only.addr(), "127.0.0.1:9150".parse().unwrap());
    }

    #[tokio::test]
    async fn socks5_connect_sends_domain_and_relays_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x00, 0x03]);
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(String::from_utf8(host).unwrap(), "example.onion");
            assert_eq!(u16::from_be_bytes(port), 9939);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut payload = [0u8; 4];
            sock.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let mut stream = socks5_connect(proxy_addr, "example.onion", 9939)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        server.await.unwrap();
    }
}
