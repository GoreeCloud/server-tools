//! Unprivileged bounded local agent preview. No remote or mutation dispatch.
const ACTIONS: &[&str] = &["ping", "snapshot", "memory", "network-sockets"];
fn valid_name(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn budget(s: &str) -> Option<u32> {
    let n = s.parse::<u32>().ok()?;
    ((1..=32).contains(&n) && n.to_string() == s).then_some(n)
}
fn action(frame: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(frame).ok()?.strip_suffix('\n')?;
    ACTIONS.contains(&s).then_some(s)
}
pub fn contract() -> String {
    r#"{"schema":1,"protocol":"gc-serverd-local-v1","transport":"linux_abstract_unix_stream","actions":["ping","snapshot","memory","network-sockets"],"peer_policy":"same_nonroot_uid","request_max_bytes":64,"response_max_bytes":4096,"connection_budget_max":32,"session_window_ms":30000,"socket_io_window_ms":1000,"hard_execution_deadline":false,"remote_transport_supported":false,"mutation_supported":false,"identity_integration_qualified":false,"server_process_identity_verified":false}"#.into()
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::net::{
        self, sockopt::socket_peercred, AddressFamily, SocketAddrUnix, SocketFlags, SocketType,
    };
    use std::{
        io::{self, Read, Write},
        net::Shutdown,
        os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixListener, UnixStream},
        },
        time::{Duration, Instant},
    };
    type R<T> = Result<T, &'static str>;
    const IO: Duration = Duration::from_secs(1);
    const SESSION: Duration = Duration::from_secs(30);
    fn uid() -> R<u32> {
        let u = rustix::process::geteuid().as_raw();
        if u == 0 || u != rustix::process::getuid().as_raw() {
            return Err("unprivileged_same_uid_required");
        }
        Ok(u)
    }
    fn peer(s: &UnixStream, u: u32) -> R<()> {
        if socket_peercred(s)
            .map_err(|_| "peer_credentials_unavailable")?
            .uid
            .as_raw()
            != u
        {
            return Err("peer_denied");
        }
        Ok(())
    }
    fn name(s: &str) -> R<String> {
        if !valid_name(s) {
            return Err("invalid_agent_name");
        }
        Ok(format!("goreecloud.serverd.v1.{s}"))
    }
    fn retry(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    }
    fn pause() {
        std::thread::sleep(Duration::from_millis(5));
    }
    fn read_frame(s: &mut UnixStream, max: usize, end: Instant) -> R<Vec<u8>> {
        let mut data = Vec::new();
        let mut b = [0u8; 512];
        loop {
            if Instant::now() >= end {
                return Err("socket_deadline");
            }
            match s.read(&mut b) {
                Ok(0) => return Ok(data),
                Ok(n) => {
                    if data.len() + n > max {
                        return Err("frame_too_large");
                    }
                    data.extend_from_slice(&b[..n]);
                }
                Err(e) if retry(&e) => pause(),
                Err(_) => return Err("socket_read_failed"),
            }
        }
    }
    fn write_frame(s: &mut UnixStream, mut b: &[u8], end: Instant) -> R<()> {
        while !b.is_empty() {
            if Instant::now() >= end {
                return Err("socket_deadline");
            }
            match s.write(b) {
                Ok(0) => return Err("socket_write_failed"),
                Ok(n) => b = &b[n..],
                Err(e) if retry(&e) => pause(),
                Err(_) => return Err("socket_write_failed"),
            }
        }
        Ok(())
    }
    fn error(e: &str) -> String {
        format!(r#"{{"schema":1,"ok":false,"error":"{e}"}}"#)
    }
    fn dispatch(a: &str) -> String {
        let result = match a {
            "ping" => Some(r#"{"state":"responding","mode":"bounded_local_preview"}"#.to_owned()),
            "snapshot" => crate::snapshot().ok().map(|x| x.json()),
            "memory" => crate::native::memory(),
            "network-sockets" => crate::native::sockets(),
            _ => None,
        };
        match result {
            Some(v) => format!(r#"{{"schema":1,"ok":true,"result":{v}}}"#),
            None => error("observation_unavailable"),
        }
    }
    fn handle(mut s: UnixStream, u: u32, session_end: Instant) -> R<()> {
        peer(&s, u)?;
        s.set_nonblocking(true).map_err(|_| "socket_setup_failed")?;
        let end = (Instant::now() + IO).min(session_end);
        let r = match read_frame(&mut s, 64, end) {
            Ok(frame) => match action(&frame) {
                Some(a) => dispatch(a),
                None => error("unsupported_request"),
            },
            Err(e) => error(e),
        };
        if r.len() + 1 > 4096 {
            return Err("response_too_large");
        }
        write_frame(&mut s, format!("{r}\n").as_bytes(), end)?;
        Ok(())
    }
    pub fn serve(n: &str, b: &str) -> R<String> {
        let n = name(n)?;
        let count = budget(b).ok_or("invalid_agent_budget")?;
        let u = uid()?;
        let addr =
            SocketAddr::from_abstract_name(n.as_bytes()).map_err(|_| "invalid_agent_name")?;
        let listener = UnixListener::bind_addr(&addr).map_err(|_| "agent_bind_failed")?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "socket_setup_failed")?;
        let end = Instant::now() + SESSION;
        let mut accepted = 0;
        let mut completed = 0;
        while accepted < count && Instant::now() < end {
            match listener.accept() {
                Ok((s, _)) => {
                    accepted += 1;
                    if handle(s, u, end).is_ok() {
                        completed += 1;
                    }
                }
                Err(e) if retry(&e) => pause(),
                Err(_) => return Err("agent_accept_failed"),
            }
        }
        Ok(format!(
            r#"{{"schema":1,"state":"stopped","accepted_connections":{accepted},"responses_written":{completed},"connection_budget":{count},"remote_transport_supported":false,"mutation_supported":false}}"#
        ))
    }
    pub fn request(n: &str, a: &str) -> R<String> {
        let n = name(n)?;
        if !ACTIONS.contains(&a) {
            return Err("unsupported_request");
        }
        let u = uid()?;
        let addr =
            SocketAddrUnix::new_abstract_name(n.as_bytes()).map_err(|_| "invalid_agent_name")?;
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| "socket_setup_failed")?;
        // No blocking connect or retry on a full listener backlog.
        net::connect(&fd, &addr).map_err(|_| "agent_connect_failed")?;
        let mut s = UnixStream::from(fd);
        peer(&s, u)?;
        let end = Instant::now() + IO;
        write_frame(&mut s, format!("{a}\n").as_bytes(), end)?;
        s.shutdown(Shutdown::Write)
            .map_err(|_| "socket_shutdown_failed")?;
        let bytes = read_frame(&mut s, 4096, end)?;
        let text = String::from_utf8(bytes).map_err(|_| "invalid_agent_response")?;
        // Same-UID peer response is untrusted data, not verified program identity.
        let line = text.strip_suffix('\n').ok_or("invalid_agent_response")?;
        if !line.starts_with('{')
            || !line.ends_with('}')
            || line.bytes().any(|b| !(0x20..=0x7e).contains(&b))
        {
            return Err("invalid_agent_response");
        }
        Ok(line.to_owned())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn actual_peer() {
            let (a, _) = UnixStream::pair().unwrap();
            let u = rustix::process::geteuid().as_raw();
            assert!(peer(&a, u).is_ok());
            assert_eq!(peer(&a, u.wrapping_add(1)), Err("peer_denied"));
        }
        #[test]
        fn bounded_frame() {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            b.write_all(b"12345").unwrap();
            assert_eq!(
                read_frame(&mut a, 4, Instant::now() + IO),
                Err("frame_too_large")
            );
        }
        #[test]
        fn deadline() {
            let (mut a, _b) = UnixStream::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            assert_eq!(
                read_frame(&mut a, 64, Instant::now() + Duration::from_millis(20)),
                Err("socket_deadline")
            );
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::{request, serve};
#[cfg(not(target_os = "linux"))]
pub fn serve(_: &str, _: &str) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
#[cfg(not(target_os = "linux"))]
pub fn request(_: &str, _: &str) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert!(valid_name("0123456789abcdef0123456789abcdef"));
        for n in [
            "",
            "/tmp/x",
            "0123456789abcdef0123456789abcdeF",
            "0123456789abcdef0123456789abcdef\n",
        ] {
            assert!(!valid_name(n));
        }
    }
    #[test]
    fn budgets() {
        assert_eq!(budget("32"), Some(32));
        for n in ["0", "33", "01", "-1", "999999999999999999"] {
            assert!(budget(n).is_none());
        }
    }
    #[test]
    fn actions() {
        for a in ACTIONS {
            assert_eq!(action(format!("{a}\n").as_bytes()), Some(*a));
        }
        for a in [
            b"ping".as_slice(),
            b"ping\nsnapshot\n",
            b"shell\n",
            b"ping\r\n",
            b"\xff\n",
            b"ping\n\0",
        ] {
            assert!(action(a).is_none());
        }
    }
}
