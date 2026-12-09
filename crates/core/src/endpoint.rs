//! Single explicitly selected loopback TCP handshake; no application payload.
use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};
fn target(family: &str, port: &str) -> Result<SocketAddr, &'static str> {
    let n = port.parse::<u16>().map_err(|_| "invalid_endpoint_port")?;
    if n == 0 || n.to_string() != port {
        return Err("invalid_endpoint_port");
    }
    let ip = match family {
        "ipv4" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "ipv6" => IpAddr::V6(Ipv6Addr::LOCALHOST),
        _ => return Err("invalid_endpoint_family"),
    };
    Ok(SocketAddr::new(ip, n))
}
pub fn check(family: &str, port: &str) -> Result<String, &'static str> {
    let addr = target(family, port)?;
    let start = Instant::now();
    let state = match TcpStream::connect_timeout(&addr, Duration::from_millis(1000)) {
        Ok(stream) => {
            drop(stream);
            "connected"
        }
        Err(e) => match e.kind() {
            ErrorKind::ConnectionRefused => "refused",
            ErrorKind::TimedOut => "timeout",
            _ => "unavailable",
        },
    };
    let ms = start.elapsed().as_millis();
    Ok(format!(
        r#"{{"schema":1,"scope":"explicit_loopback_tcp","family":"{family}","state":"{state}","elapsed_ms":{ms},"connect_timeout_ms":1000,"port_included":false,"application_payload_sent":false,"application_health_verified":false,"tls_verified":false,"remote_target_supported":false}}"#
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowed() {
        assert_eq!(
            target("ipv4", "8080").unwrap().to_string(),
            "127.0.0.1:8080"
        );
        assert_eq!(target("ipv6", "65535").unwrap().to_string(), "[::1]:65535");
    }
    #[test]
    fn reject() {
        for p in ["0", "65536", "01", "-1", "80,81", "80/81", "http"] {
            assert!(target("ipv4", p).is_err());
        }
        for family in ["127.0.0.2", "example.com", "http", "::1", "localhost"] {
            assert!(target(family, "80").is_err());
        }
    }
}
