// SPDX-License-Identifier: Apache-2.0
//! Host verification of the `std::sys::pal::rustic` drop-in PAL crate (`rustic-std-pal`).

use rustic_libc::EntropyProvider;
use rustic_std_pal::io::{Cursor, ErrorKind, Read, Write};
use rustic_std_pal::net::{
    Events, Interest, Ipv4Addr, Poll, Shutdown, SocketAddr, SocketAddrV4, Source, TcpStream,
    TcpTransport, Token,
};
use rustic_std_pal::os::{ProcessEnv, errno_to_error_kind, fill_random};
use rustic_std_pal::sync::{Arc, Mutex, OnceLock};
use rustic_std_pal::time::Duration;
use rustic_std_pal::{PAL_ABI_VERSION, TARGET_TRIPLE};

struct FixedEntropy(u8);

impl EntropyProvider for FixedEntropy {
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), i32> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8);
        }
        Ok(())
    }
}

struct LoopbackTransport {
    peer: SocketAddr,
    rx: Vec<u8>,
    pos: usize,
}

impl TcpTransport for LoopbackTransport {
    fn local_addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 40000))
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    fn readiness(&self) -> (bool, bool) {
        (self.pos < self.rx.len(), true)
    }

    fn try_read(&mut self, buf: &mut [u8]) -> rustic_std_pal::io::Result<usize> {
        let avail = self.rx.len().saturating_sub(self.pos);
        let n = avail.min(buf.len());
        buf[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn try_write(&mut self, buf: &[u8]) -> rustic_std_pal::io::Result<usize> {
        Ok(buf.len())
    }

    fn shutdown(&mut self, _how: Shutdown) -> rustic_std_pal::io::Result<()> {
        Ok(())
    }
}

#[test]
fn pal_os_sync_io_random_and_poll_contracts_hold() {
    assert_eq!(PAL_ABI_VERSION, 3);
    assert_eq!(TARGET_TRIPLE, "x86_64-unknown-rustic");

    let mut map = rustic_std_pal::collections::HashMap::new();
    map.insert("pal", PAL_ABI_VERSION);
    assert_eq!(map.get("pal"), Some(&3));
    rustic_std_pal::env::set_var("PAL_CONTRACT_TEST", "v3");
    assert_eq!(
        rustic_std_pal::env::var("PAL_CONTRACT_TEST").as_deref(),
        Some("v3")
    );
    let _ = rustic_std_pal::env::remove_var("PAL_CONTRACT_TEST");

    let mut env = ProcessEnv::new("/work");
    env.push_arg("browser-stage2");
    env.set_var("LANG", "es_ES.UTF-8");
    assert_eq!(env.args(), &["browser-stage2"]);
    assert_eq!(env.var("LANG"), Some("es_ES.UTF-8"));
    assert!(env.set_current_dir("../escape").is_err());
    assert!(env.set_current_dir("/tmp").is_ok());
    assert_eq!(env.current_dir(), "/tmp");

    // Fail-closed random without granted capability, deterministic fill with capability.
    let mut buf = [0u8; 8];
    assert_eq!(
        fill_random(None, &mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let mut rng = FixedEntropy(0xA0);
    fill_random(Some(&mut rng), &mut buf).unwrap();
    assert_eq!(buf, [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]);

    assert_eq!(
        errno_to_error_kind(rustic_libc::EACCES),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        errno_to_error_kind(rustic_libc::ENOENT),
        ErrorKind::NotFound
    );

    let cell = OnceLock::new();
    assert_eq!(cell.get_or_init(|| 42u32), &42);
    let shared = Arc::new(Mutex::new(10u64));
    *shared.lock() += 5;
    assert_eq!(*shared.lock(), 15);

    let mut cursor = Cursor::new(Vec::new());
    cursor.write_all(b"pal-ok").unwrap();
    assert_eq!(cursor.into_inner(), b"pal-ok");

    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 2), 443));
    let mut stream = TcpStream::from_transport(LoopbackTransport {
        peer,
        rx: b"hello".to_vec(),
        pos: 0,
    });
    let mut poll = Poll::new();
    poll.register(Token(7), Interest::READABLE | Interest::WRITABLE)
        .unwrap();
    let mut events = Events::with_capacity(4);
    let sources: [(Token, &dyn Source); 1] = [(Token(7), &stream)];
    let ready = poll
        .poll(&mut events, &sources, Some(Duration::ZERO))
        .unwrap();
    assert_eq!(ready, 1);
    let mut got = [0u8; 5];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");
}
