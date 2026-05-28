// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

//! Minimal SOCKS5 upstream dialer for SSH transports.

use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

use super::config::{UpstreamProxyConfig, UpstreamProxyType};
use super::error::SshError;

const ENV_SOCKS5_PROXY: &str = "OXIDETERM_SOCKS5_PROXY";
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Build an upstream proxy from `OXIDETERM_SOCKS5_PROXY`.
///
/// Accepted values:
/// - `127.0.0.1:1080`
/// - `socks5://127.0.0.1:1080`
/// - `socks5h://127.0.0.1:1080`
pub fn upstream_proxy_from_env() -> Option<UpstreamProxyConfig> {
    std::env::var(ENV_SOCKS5_PROXY)
        .ok()
        .and_then(|value| match parse_socks5_proxy_env(&value) {
            Ok(proxy) => Some(proxy),
            Err(error) => {
                warn!("Ignoring invalid {}: {}", ENV_SOCKS5_PROXY, error);
                None
            }
        })
}

fn parse_socks5_proxy_env(value: &str) -> Result<UpstreamProxyConfig, SshError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SshError::ConnectionFailed(format!(
            "{} is empty",
            ENV_SOCKS5_PROXY
        )));
    }

    let without_scheme = trimmed
        .strip_prefix("socks5h://")
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .unwrap_or(trimmed);

    let (host, port) = parse_host_port(without_scheme).ok_or_else(|| {
        SshError::ConnectionFailed(format!(
            "Invalid {} value '{}', expected host:port",
            ENV_SOCKS5_PROXY, value
        ))
    })?;

    Ok(UpstreamProxyConfig {
        proxy_type: UpstreamProxyType::Socks5,
        host,
        port,
        remote_dns: true,
    })
}

fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let (host, port) = value.rsplit_once(':')?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let port = port.trim().parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Connect to `target_host:target_port` through a SOCKS5 proxy.
pub async fn connect_socks5(
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout_secs: u64,
) -> Result<TcpStream, SshError> {
    match proxy.proxy_type {
        UpstreamProxyType::Socks5 => {}
    }

    let proxy_addr = resolve_proxy_addr(&proxy.host, proxy.port)?;
    info!(
        "Connecting to {}:{} through SOCKS5 proxy {}:{}",
        target_host, target_port, proxy.host, proxy.port
    );

    let mut stream = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        TcpStream::connect(proxy_addr),
    )
    .await
    .map_err(|_| {
        SshError::Timeout(format!(
            "Connection to SOCKS5 proxy {}:{} timed out",
            proxy.host, proxy.port
        ))
    })?
    .map_err(|e| {
        SshError::ConnectionFailed(format!(
            "Failed to connect to SOCKS5 proxy {}:{}: {}",
            proxy.host, proxy.port, e
        ))
    })?;

    tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        socks5_handshake(&mut stream, proxy, target_host, target_port),
    )
    .await
    .map_err(|_| {
        SshError::Timeout(format!(
            "SOCKS5 CONNECT to {}:{} timed out",
            target_host, target_port
        ))
    })??;

    Ok(stream)
}

fn resolve_proxy_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, SshError> {
    let addr = format!("{}:{}", host, port);
    addr.to_socket_addrs()
        .map_err(|e| SshError::DnsResolution {
            address: addr.clone(),
            message: e.to_string(),
        })?
        .next()
        .ok_or_else(|| SshError::DnsResolution {
            address: addr,
            message: "No address found".to_string(),
        })
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), SshError> {
    stream
        .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
        .await
        .map_err(|e| SshError::ConnectionFailed(format!("SOCKS5 greeting failed: {}", e)))?;

    let mut method = [0u8; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|e| SshError::ConnectionFailed(format!("SOCKS5 greeting reply failed: {}", e)))?;

    if method != [SOCKS5_VERSION, SOCKS5_AUTH_NONE] {
        return Err(SshError::ConnectionFailed(format!(
            "SOCKS5 proxy rejected no-auth method (reply: {:02x?})",
            method
        )));
    }

    let request = build_connect_request(proxy, target_host, target_port)?;
    stream
        .write_all(&request)
        .await
        .map_err(|e| SshError::ConnectionFailed(format!("SOCKS5 CONNECT request failed: {}", e)))?;

    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| SshError::ConnectionFailed(format!("SOCKS5 CONNECT reply failed: {}", e)))?;

    if header[0] != SOCKS5_VERSION {
        return Err(SshError::ConnectionFailed(format!(
            "Invalid SOCKS5 reply version: {}",
            header[0]
        )));
    }
    if header[1] != 0x00 {
        return Err(SshError::ConnectionFailed(format!(
            "SOCKS5 CONNECT failed with status 0x{:02x}",
            header[1]
        )));
    }

    let addr_len = match header[3] {
        SOCKS5_ATYP_IPV4 => 4,
        SOCKS5_ATYP_IPV6 => 16,
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| {
                SshError::ConnectionFailed(format!("SOCKS5 domain reply failed: {}", e))
            })?;
            len[0] as usize
        }
        atyp => {
            return Err(SshError::ConnectionFailed(format!(
                "Unsupported SOCKS5 reply address type: {}",
                atyp
            )));
        }
    };

    let mut discard = vec![0u8; addr_len + 2];
    stream.read_exact(&mut discard).await.map_err(|e| {
        SshError::ConnectionFailed(format!("SOCKS5 bound address reply failed: {}", e))
    })?;

    Ok(())
}

fn build_connect_request(
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<Vec<u8>, SshError> {
    let mut request = vec![SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00];

    if !proxy.remote_dns {
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            append_ip_address(&mut request, ip);
            request.extend_from_slice(&target_port.to_be_bytes());
            return Ok(request);
        }
    }

    if let Ok(ip) = target_host.parse::<IpAddr>() {
        append_ip_address(&mut request, ip);
    } else {
        let bytes = target_host.as_bytes();
        if bytes.is_empty() || bytes.len() > u8::MAX as usize {
            return Err(SshError::ConnectionFailed(format!(
                "Invalid SOCKS5 target host '{}'",
                target_host
            )));
        }
        request.push(SOCKS5_ATYP_DOMAIN);
        request.push(bytes.len() as u8);
        request.extend_from_slice(bytes);
    }

    request.extend_from_slice(&target_port.to_be_bytes());
    Ok(request)
}

fn append_ip_address(request: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(addr) => {
            request.push(SOCKS5_ATYP_IPV4);
            request.extend_from_slice(&addr.octets());
        }
        IpAddr::V6(addr) => {
            request.push(SOCKS5_ATYP_IPV6);
            request.extend_from_slice(&addr.octets());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_env_proxy() {
        let proxy = parse_socks5_proxy_env("127.0.0.1:1080").unwrap();

        assert_eq!(proxy.host, "127.0.0.1");
        assert_eq!(proxy.port, 1080);
        assert_eq!(proxy.proxy_type, UpstreamProxyType::Socks5);
        assert!(proxy.remote_dns);
    }

    #[test]
    fn parses_socks5_scheme_env_proxy() {
        let proxy = parse_socks5_proxy_env("socks5://localhost:1080").unwrap();

        assert_eq!(proxy.host, "localhost");
        assert_eq!(proxy.port, 1080);
    }

    #[test]
    fn rejects_missing_port() {
        assert!(parse_socks5_proxy_env("127.0.0.1").is_err());
    }

    #[test]
    fn builds_domain_connect_request() {
        let proxy = UpstreamProxyConfig {
            proxy_type: UpstreamProxyType::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            remote_dns: true,
        };

        let request = build_connect_request(&proxy, "example.com", 22).unwrap();

        assert_eq!(
            request,
            vec![
                0x05, 0x01, 0x00, 0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
                b'o', b'm', 0x00, 0x16
            ]
        );
    }
}
