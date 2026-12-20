#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    reason = "tests use loopback mock servers and synthetic credentials"
)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_common::{
    Address, CoreError, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps, Outbound,
    OutboundKind, PacketBuf, recv_packet,
};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::*;
use crate::testing::test_env;

const USER: &str = "tester";
const PASS: &str = "0123456789abcdef";
const CKS: u8 = 0x3d;
const DST: &str = "203.0.113.9";
const TCP_PORT: u16 = 443;

fn expected_request(cmd: u8, ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut frame = vec![
        0x05,
        0x04,
        0x80,
        0x02,
        0x82,
        0x83,
        0x01,
        u8::try_from(USER.len()).unwrap(),
    ];
    frame.extend_from_slice(USER.as_bytes());
    frame.push(u8::try_from(PASS.len()).unwrap());
    frame.extend_from_slice(PASS.as_bytes());
    frame.extend_from_slice(&[0x05, cmd, CKS, 0x01]);
    frame.extend_from_slice(&ip.octets());
    frame.extend_from_slice(&port.to_be_bytes());
    frame
}

fn encode_reply(rep: u8, atyp: u8, tail: [u8; 6]) -> Vec<u8> {
    let mut wire = vec![0x05, 0x02, 0x01, 0x00];
    for byte in [0x05, rep, 0x00, atyp] {
        wire.push(byte ^ 0x01);
    }
    for byte in tail {
        wire.push(byte ^ 0x01);
    }
    wire
}

fn tail(session: [u8; 4], port: u16) -> [u8; 6] {
    let [p0, p1] = port.to_be_bytes();
    let [s0, s1, s2, s3] = session;
    [s0, s1, s2, s3, p0, p1]
}

fn outbound_node(port: u16, udp: bool) -> Value {
    json!({
        "name": "lg", "type": "leigod", "server": "127.0.0.1", "port": port,
        "username": USER, "password": PASS, "udp": udp,
    })
}

fn client(port: u16) -> Arc<dyn Outbound> {
    crate::testing::outbound(&outbound_node(port, false))
}

fn dial_cx(env: &DialEnv) -> DialCx<'_> {
    DialCx::new(env, Initiator::Direct, None)
}

async fn read_request(control: &mut TcpStream, expected: &[u8]) {
    let mut got = vec![0u8; expected.len()];
    control.read_exact(&mut got).await.unwrap();
    assert_eq!(got, expected);
}

async fn hold_eof(mut control: TcpStream) {
    let mut buf = [0u8; 64];
    while matches!(control.read(&mut buf).await, Ok(n) if n > 0) {}
}

async fn tcp_server(reply: Vec<u8>, hold_open: bool) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let expected = expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), TCP_PORT);
        read_request(&mut control, &expected).await;
        control.write_all(&reply).await.unwrap();
        if hold_open {
            std::future::pending::<()>().await;
        } else {
            drop(control);
        }
    });
    (port, task)
}

#[test]
fn first_frame_matches_the_wire_layout() {
    assert_eq!(
        expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), 443),
        vec![
            0x05, 0x04, 0x80, 0x02, 0x82, 0x83, 0x01, 0x06, b't', b'e', b's', b't', b'e', b'r',
            0x10, b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c',
            b'd', b'e', b'f', 0x05, 0x01, 0x3d, 0x01, 203, 0, 113, 9, 0x01, 0xbb,
        ]
    );
    assert_eq!(
        expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53),
        vec![
            0x05, 0x04, 0x80, 0x02, 0x82, 0x83, 0x01, 0x06, b't', b'e', b's', b't', b'e', b'r',
            0x10, b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b', b'c',
            b'd', b'e', b'f', 0x05, 0x03, 0x3d, 0x01, 8, 8, 8, 8, 0, 53,
        ]
    );
    let password = PASS.as_bytes();
    assert_eq!(CKS, 0u8.wrapping_sub(password[6] + password[10] + 0x2c));
}

#[tokio::test]
async fn tcp_handshake_fragments_data_xor_and_direction() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let expected = expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), TCP_PORT);
        read_request(&mut control, &expected).await;
        let reply = encode_reply(0, 1, tail([198, 51, 100, 7], 8080));
        for byte in &reply {
            control.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut sent = [0u8; 4];
        control.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent, b"ping".map(|b| b ^ 0x01));
        control.write_all(b"pong").await.unwrap();
    });
    let outbound = client(port);
    assert_eq!(outbound.info().kind, OutboundKind::Leigod);
    assert_eq!(outbound.info().ip_version, IpVersion::Ipv4);
    assert!(!outbound.info().udp);
    let env = test_env();
    let cx = dial_cx(&env);
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = outbound
            .connect(&cx, &Address::new(DST, TCP_PORT))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
    })
    .await
    .expect("tcp test timed out");
    server.await.unwrap();
}

#[tokio::test]
async fn tcp_handshake_keeps_a_coalesced_first_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let expected = expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), TCP_PORT);
        read_request(&mut control, &expected).await;
        let mut wire = encode_reply(0, 1, tail([198, 51, 100, 7], 8080));
        wire.extend_from_slice(b"first-data");
        control.write_all(&wire).await.unwrap();
        hold_eof(control).await;
    });
    let outbound = client(port);
    let env = test_env();
    let cx = dial_cx(&env);
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = outbound
            .connect(&cx, &Address::new(DST, TCP_PORT))
            .await
            .unwrap();
        let mut got = [0u8; 10];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"first-data");
    })
    .await
    .expect("sticky payload test timed out");
    server.abort();
}

#[tokio::test]
async fn tcp_bad_replies_fail() {
    let cases: [(&str, Vec<u8>, bool); 5] = [
        ("prefix", vec![0x05, 0x03], false),
        ("marker", vec![0x05, 0x02, 0x01, 0x01], false),
        (
            "address type",
            vec![0x05, 0x02, 0x01, 0x00, 0x04, 0x01, 0x01, 0x05],
            true,
        ),
        (
            "malformed",
            vec![0x05, 0x02, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00],
            true,
        ),
        ("short", vec![0x05, 0x02], false),
    ];
    for (name, reply, hold_open) in cases {
        let (port, server) = tcp_server(reply, hold_open).await;
        let outbound = client(port);
        let env = test_env();
        let cx = dial_cx(&env);
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            outbound.connect(&cx, &Address::new(DST, TCP_PORT)).await
        })
        .await;
        let result = result.unwrap_or_else(|_| panic!("{name}: connect timed out"));
        let err = result
            .err()
            .unwrap_or_else(|| panic!("{name}: connect succeeded"));
        if name == "address type" {
            assert!(err.to_string().contains("address type"), "{name}: {err}");
        } else if name != "short" {
            assert!(err.to_string().contains("leigod"), "{name}: {err}");
        }
        server.abort();
    }
}

#[tokio::test]
async fn tcp_nonzero_reply_code_fails_without_waiting_for_the_tail() {
    let reply = vec![0x05, 0x02, 0x01, 0x00, 0x04, 0x05, 0x01, 0x00];
    let (port, server) = tcp_server(reply, true).await;
    let outbound = client(port);
    let env = test_env();
    let cx = dial_cx(&env);
    let err = tokio::time::timeout(Duration::from_secs(2), async {
        outbound
            .connect(&cx, &Address::new(DST, TCP_PORT))
            .await
            .map(|_| ())
            .unwrap_err()
    })
    .await
    .expect("connect waited for a tail after a failed reply");
    assert!(err.to_string().contains("reply code 4"), "{err}");
    assert!(matches!(
        CoreError::of(&err),
        Some(CoreError::TargetRefused(_))
    ));
    server.abort();
}

#[tokio::test]
async fn tcp_connect_cancellation_drops_the_server_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let expected = expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), TCP_PORT);
        read_request(&mut control, &expected).await;
        let mut buf = [0u8; 8];
        matches!(control.read(&mut buf).await, Ok(0))
    });
    let outbound = client(port);
    let env = test_env();
    let cx = dial_cx(&env);
    let result = tokio::time::timeout(
        Duration::from_millis(100),
        outbound.connect(&cx, &Address::new(DST, TCP_PORT)),
    )
    .await;
    assert!(result.is_err(), "connect did not wait for the handshake");
    let eof = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("server connection did not close")
        .unwrap();
    assert!(eof, "the cancelled connect left the connection open");
}

#[tokio::test]
async fn xor_stream_handles_short_writes_backpressure_and_reads_unchanged() {
    let (near, mut far) = tokio::io::duplex(8);
    let mut stream = XorStream {
        inner: Box::new(near),
        scratch: Vec::new(),
    };
    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let payload_len = payload.len();
    let expected: Vec<u8> = payload.iter().map(|byte| byte ^ 0x01).collect();
    let reader = tokio::spawn(async move {
        let mut got = vec![0u8; payload_len];
        let mut filled = 0;
        while filled < got.len() {
            let take = (got.len() - filled).min(7);
            let n = far.read(&mut got[filled..filled + take]).await.unwrap();
            assert!(n > 0);
            filled += n;
            tokio::task::yield_now().await;
        }
        got
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
    })
    .await
    .expect("backpressured write timed out");
    let got = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .expect("reader timed out")
        .unwrap();
    assert_eq!(got, expected);

    let (near, mut far) = tokio::io::duplex(64);
    let mut stream = XorStream {
        inner: Box::new(near),
        scratch: Vec::new(),
    };
    far.write_all(&[0x00, 0x01, 0xfe, 0xff]).await.unwrap();
    let mut raw = [0u8; 4];
    stream.read_exact(&mut raw).await.unwrap();
    assert_eq!(raw, [0x00, 0x01, 0xfe, 0xff]);
}

struct RecordingSink {
    max_accept: usize,
    pending: bool,
    toggle: bool,
    wire: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for RecordingSink {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordingSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.pending && !this.toggle {
            this.toggle = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.toggle = false;
        let take = buf.len().min(this.max_accept);
        this.wire.lock().unwrap().extend_from_slice(&buf[..take]);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for RecordingSink {}

fn synthetic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            (index as u8)
                .wrapping_mul(29)
                .wrapping_add((index >> 8) as u8)
                ^ 0x5a
        })
        .collect()
}

fn assert_xor_output(wire: &Arc<Mutex<Vec<u8>>>, payload: &[u8]) {
    let expected: Vec<u8> = payload.iter().map(|byte| byte ^ 0x01).collect();
    assert_eq!(wire.lock().unwrap().as_slice(), expected.as_slice());
}

#[tokio::test]
async fn xor_stream_grows_lazily_and_stays_bounded_across_64kib() {
    let steps = [
        1usize,
        COPY_BUFFER_SIZE / 2,
        COPY_BUFFER_SIZE / 2 + 1,
        COPY_BUFFER_SIZE,
        COPY_BUFFER_SIZE,
    ];
    let total: usize = steps.iter().sum();
    assert!(total > 2 * COPY_BUFFER_SIZE);
    let payload = synthetic_bytes(total);
    let wire = Arc::new(Mutex::new(Vec::new()));
    let sink = RecordingSink {
        max_accept: usize::MAX,
        pending: false,
        toggle: false,
        wire: wire.clone(),
    };
    let mut stream = XorStream {
        inner: Box::new(sink),
        scratch: Vec::new(),
    };
    let mut offset = 0usize;
    for (index, &len) in steps.iter().enumerate() {
        stream
            .write_all(&payload[offset..offset + len])
            .await
            .unwrap();
        offset += len;
        assert!(stream.scratch.len() <= COPY_BUFFER_SIZE);
        assert!(
            stream.scratch.capacity() <= COPY_BUFFER_SIZE,
            "step {index}: capacity {} exceeds {COPY_BUFFER_SIZE}",
            stream.scratch.capacity()
        );
        if index == 0 {
            assert_eq!(stream.scratch.len(), 1);
            assert!(
                stream.scratch.capacity() < COPY_BUFFER_SIZE / 4,
                "a one-byte write allocated {} bytes",
                stream.scratch.capacity()
            );
        }
    }
    assert_eq!(stream.scratch.len(), COPY_BUFFER_SIZE);
    assert_eq!(stream.scratch.capacity(), COPY_BUFFER_SIZE);
    stream.flush().await.unwrap();
    assert_xor_output(&wire, &payload);
}

#[tokio::test]
async fn xor_stream_short_pending_writes_preserve_output_past_64kib() {
    let total = COPY_BUFFER_SIZE * 2 + 17;
    let payload = synthetic_bytes(total);
    let wire = Arc::new(Mutex::new(Vec::new()));
    let sink = RecordingSink {
        max_accept: 4096,
        pending: true,
        toggle: false,
        wire: wire.clone(),
    };
    let mut stream = XorStream {
        inner: Box::new(sink),
        scratch: Vec::new(),
    };
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.scratch.len(), COPY_BUFFER_SIZE);
    assert!(stream.scratch.capacity() <= COPY_BUFFER_SIZE);
    assert_eq!(wire.lock().unwrap().len(), payload.len());
    assert_xor_output(&wire, &payload);
}

#[tokio::test]
async fn xor_stream_does_not_double_capacity_from_32767_to_32768() {
    let first = COPY_BUFFER_SIZE - 1;
    let second = COPY_BUFFER_SIZE;
    let payload = synthetic_bytes(first + second);
    let wire = Arc::new(Mutex::new(Vec::new()));
    let sink = RecordingSink {
        max_accept: usize::MAX,
        pending: false,
        toggle: false,
        wire: wire.clone(),
    };
    let mut stream = XorStream {
        inner: Box::new(sink),
        scratch: Vec::new(),
    };
    stream.write_all(&payload[..first]).await.unwrap();
    assert!(
        stream.scratch.capacity() <= COPY_BUFFER_SIZE,
        "after {first} bytes capacity is {}",
        stream.scratch.capacity()
    );
    let before = stream.scratch.capacity();
    stream.write_all(&payload[first..]).await.unwrap();
    assert!(
        stream.scratch.capacity() <= COPY_BUFFER_SIZE,
        "after {second} bytes capacity is {}",
        stream.scratch.capacity()
    );
    assert_eq!(stream.scratch.capacity(), before);
    assert_eq!(stream.scratch.len(), COPY_BUFFER_SIZE);
    assert_xor_output(&wire, &payload);
}

#[test]
fn parity_uses_the_low_bit_of_each_session_byte() {
    assert_eq!(parity([0, 0, 0, 0]), 0x20);
    assert_eq!(parity([1, 0, 1, 0]), 0x34);
    assert_eq!(parity([0, 1, 0, 1]), 0x2a);
    assert_eq!(parity([0xff; 4]), 0x3e);
}

#[test]
fn udp_headers_round_trip_and_reject_bad_input() {
    let codec = LeigodUdp {
        session: [0x11, 0x22, 0x33, 0x44],
    };
    let dst = Address::new(DST, 53);
    let payload = b"data";
    let mut pkt = PacketBuf::from_slice(payload);
    codec.encode(&mut pkt, &dst).unwrap();
    assert_eq!(
        pkt.as_slice(),
        [
            0x01, 0x11, 0x22, 0x33, 0x44, 0x34, 0x00, 0x00, 0x00, 0x01, 203, 0, 113, 9, 0, 53,
            b'd', b'a', b't', b'a',
        ]
    );
    let mut head = [0xffu8; 32];
    let len = codec.prefix(&dst, &mut head).unwrap().unwrap();
    assert_eq!(len, 16);
    let mut whole = head[..len].to_vec();
    whole.extend_from_slice(payload);
    assert_eq!(whole, pkt.as_slice());

    let mut inbound = PacketBuf::from_slice(&[0, 0, 0, 1, 198, 51, 100, 7, 0, 53, b'o', b'k']);
    assert_eq!(
        codec.open(&mut inbound).unwrap(),
        Address::new("198.51.100.7", 53)
    );
    assert_eq!(inbound.as_slice(), b"ok");

    for bad in [
        vec![],
        vec![0, 0, 0, 1, 198, 51, 100, 7],
        vec![0, 0, 1, 1, 198, 51, 100, 7, 0, 53, b'x'],
        vec![0, 0, 0, 4, 198, 51, 100, 7, 0, 53, b'x'],
    ] {
        let mut pkt = PacketBuf::from_slice(&bad);
        assert!(codec.open(&mut pkt).is_err(), "{bad:?}");
    }
    for unsupported in [Address::new("2001:db8::1", 53), Address::new("a.test", 53)] {
        let mut pkt = PacketBuf::from_slice(b"x");
        assert!(codec.encode(&mut pkt, &unsupported).is_err());
    }
}

struct UdpRig {
    outbound: Arc<dyn Outbound>,
    udp: UdpSocket,
    server: tokio::task::JoinHandle<()>,
}

async fn udp_rig(session: [u8; 4]) -> UdpRig {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        read_request(&mut control, &expected).await;
        control
            .write_all(&encode_reply(0, 1, tail(session, udp_port)))
            .await
            .unwrap();
        hold_eof(control).await;
    });
    UdpRig {
        outbound: crate::testing::outbound(&outbound_node(port, true)),
        udp,
        server,
    }
}

#[tokio::test]
async fn udp_associate_round_trips_headers_and_payloads() {
    let rig = udp_rig([0x11, 0x22, 0x33, 0x44]).await;
    assert!(rig.outbound.info().udp);
    assert!(!rig.outbound.multi_destination_udp());
    let env = test_env();
    let cx = dial_cx(&env);
    let hint = Address::new(DST, 53);
    let session = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::time::timeout(Duration::from_secs(10), rig.outbound.associate(&cx, &hint))
            .await
            .unwrap()
            .unwrap()
    })
    .await
    .unwrap();

    let payload = [0x00, 0x01, 0xfe, 0xff, b'p'];
    let mut pkt = PacketBuf::from_slice(&payload);
    session.send(&mut pkt, &hint).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, client_addr) =
        tokio::time::timeout(Duration::from_secs(10), rig.udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
    let mut expected = vec![
        0x01, 0x11, 0x22, 0x33, 0x44, 0x34, 0x00, 0x00, 0x00, 0x01, 203, 0, 113, 9, 0, 53,
    ];
    expected.extend_from_slice(&payload);
    assert_eq!(&buf[..n], expected.as_slice());

    let mut inbound = vec![0, 0, 0, 1, 198, 51, 100, 7, 0x01, 0xbb];
    inbound.extend_from_slice(&[0xff, 0x00, 0x7f, 0x80]);
    rig.udp.send_to(&inbound, client_addr).await.unwrap();
    let (reply, from) = tokio::time::timeout(Duration::from_secs(10), recv_packet(&*session))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.as_slice(), &[0xff, 0x00, 0x7f, 0x80]);
    assert_eq!(
        from,
        Address::Socket(SocketAddr::from(([198, 51, 100, 7], 443)))
    );

    session.close();
    tokio::time::timeout(Duration::from_secs(2), rig.server)
        .await
        .expect("closing the session left the control connection open")
        .unwrap();
    let mut pkt = PacketBuf::from_slice(b"after-close");
    let err = session.send(&mut pkt, &hint).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn udp_malformed_or_fragmented_replies_are_dropped_and_receiving_continues() {
    let rig = udp_rig([0x11, 0x22, 0x33, 0x44]).await;
    let env = test_env();
    let cx = dial_cx(&env);
    let dst = Address::new(DST, 53);
    let session = rig.outbound.associate(&cx, &dst).await.unwrap();

    let mut ping = PacketBuf::from_slice(b"ping");
    session.send(&mut ping, &dst).await.unwrap();
    let mut buf = [0u8; 2048];
    let (_, client_addr) = rig.udp.recv_from(&mut buf).await.unwrap();

    let bad = [
        vec![0u8; 3],
        vec![0, 0, 1, 1, 198, 51, 100, 7, 0, 53, b'x'],
        vec![0, 0, 0, 4, 198, 51, 100, 7, 0, 53, b'x'],
        vec![0, 0, 0, 1, 198, 51, 100, 7],
    ];
    for datagram in bad {
        rig.udp.send_to(&datagram, client_addr).await.unwrap();
    }
    let mut good = vec![0, 0, 0, 1, 198, 51, 100, 7, 0, 53];
    good.extend_from_slice(b"good");
    rig.udp.send_to(&good, client_addr).await.unwrap();
    let (reply, from) = tokio::time::timeout(Duration::from_secs(10), recv_packet(&*session))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.as_slice(), b"good");
    assert_eq!(
        from,
        Address::Socket(SocketAddr::from(([198, 51, 100, 7], 53)))
    );
    session.close();
    let _ = rig.server.await;
}

#[tokio::test]
async fn udp_send_rejects_ipv6_and_unresolved_domains() {
    let rig = udp_rig([0x11, 0x22, 0x33, 0x44]).await;
    let env = test_env();
    let cx = dial_cx(&env);
    let dst = Address::new(DST, 53);
    let session = rig.outbound.associate(&cx, &dst).await.unwrap();
    for target in [Address::new("2001:db8::1", 53), Address::new("a.test", 53)] {
        let mut pkt = PacketBuf::from_slice(b"x");
        let err = session.send(&mut pkt, &target).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), rig.udp.recv_from(&mut buf))
            .await
            .is_err()
    );
    session.close();
    let _ = rig.server.await;
}

#[tokio::test]
async fn udp_is_disabled_unless_enabled() {
    for node in [
        json!({
            "name": "lg", "type": "leigod", "server": "127.0.0.1", "port": 9,
            "username": USER, "password": PASS,
        }),
        outbound_node(9, false),
    ] {
        let outbound = crate::testing::outbound(&node);
        assert!(!outbound.info().udp);
        let env = test_env();
        let cx = dial_cx(&env);
        let err = outbound
            .associate(&cx, &Address::new(DST, 53))
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(CoreError::of(&err), Some(CoreError::UdpUnsupported(_))),
            "{err}"
        );
    }
}

#[tokio::test]
async fn udp_control_stays_quiet_and_payloads_are_not_replayed() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        read_request(&mut control, &expected).await;
        control
            .write_all(&encode_reply(0, 1, tail([1, 2, 3, 4], udp_port)))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let early = tokio::time::timeout(Duration::from_millis(60), control.read(&mut buf)).await;
        assert!(early.is_err(), "unexpected control bytes: {early:?}");
        let _ = control.read(&mut buf).await;
    });
    let outbound = crate::testing::outbound(&outbound_node(port, true));
    let env = test_env();
    let cx = dial_cx(&env);
    let dst = Address::new(DST, 53);
    let session = outbound.associate(&cx, &dst).await.unwrap();
    let mut pkt = PacketBuf::from_slice(b"once");
    session.send(&mut pkt, &dst).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[n - 4..n], b"once");
    assert!(
        tokio::time::timeout(Duration::from_millis(150), udp.recv_from(&mut buf))
            .await
            .is_err(),
        "a datagram was replayed or a keepalive was sent"
    );
    session.close();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("control connection did not end")
        .unwrap();
}

#[tokio::test]
async fn udp_server_closing_control_retires_the_session() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        read_request(&mut control, &expected).await;
        control
            .write_all(&encode_reply(0, 1, tail([1, 2, 3, 4], udp_port)))
            .await
            .unwrap();
    });
    let outbound = crate::testing::outbound(&outbound_node(port, true));
    let env = test_env();
    let cx = dial_cx(&env);
    let dst = Address::new(DST, 53);
    let session = outbound.associate(&cx, &dst).await.unwrap();
    server.await.unwrap();
    let mut closed = false;
    for _ in 0..100 {
        let mut pkt = PacketBuf::from_slice(b"x");
        if let Err(err) = session.send(&mut pkt, &dst).await {
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        closed,
        "a closed control connection did not retire the session"
    );
}

#[tokio::test]
async fn udp_sessions_are_isolated_per_destination() {
    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_a = udp_a.local_addr().unwrap().port();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_b = udp_b.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let server = tokio::spawn(async move {
        let mut holds = Vec::new();
        for (session, udp_port) in [
            ([0x01, 0x02, 0x03, 0x04], port_a),
            ([0x05, 0x06, 0x07, 0x08], port_b),
        ] {
            let (mut control, _) = listener.accept().await.unwrap();
            read_request(&mut control, &expected).await;
            control
                .write_all(&encode_reply(0, 1, tail(session, udp_port)))
                .await
                .unwrap();
            holds.push(tokio::spawn(hold_eof(control)));
        }
        for hold in holds {
            let _ = hold.await;
        }
    });
    let outbound = crate::testing::outbound(&outbound_node(control_port, true));
    let env = test_env();
    let cx = dial_cx(&env);
    let dst_a = Address::new("203.0.113.9", 53);
    let dst_b = Address::new("203.0.113.10", 54);
    let session_a = outbound.associate(&cx, &dst_a).await.unwrap();
    let session_b = outbound.associate(&cx, &dst_b).await.unwrap();

    let mut pkt = PacketBuf::from_slice(b"from-a");
    session_a.send(&mut pkt, &dst_a).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = udp_a.recv_from(&mut buf).await.unwrap();
    let mut expected_a = vec![
        0x01, 0x01, 0x02, 0x03, 0x04, 0x34, 0x00, 0x00, 0x00, 0x01, 203, 0, 113, 9, 0, 53,
    ];
    expected_a.extend_from_slice(b"from-a");
    assert_eq!(&buf[..n], expected_a.as_slice());

    let mut pkt = PacketBuf::from_slice(b"from-b");
    session_b.send(&mut pkt, &dst_b).await.unwrap();
    let (n, _) = udp_b.recv_from(&mut buf).await.unwrap();
    let mut expected_b = vec![
        0x01, 0x05, 0x06, 0x07, 0x08, 0x34, 0x00, 0x00, 0x00, 0x01, 203, 0, 113, 10, 0, 54,
    ];
    expected_b.extend_from_slice(b"from-b");
    assert_eq!(&buf[..n], expected_b.as_slice());

    let mut pkt = PacketBuf::from_slice(b"again-a");
    session_a.send(&mut pkt, &dst_a).await.unwrap();
    let (n, _) = udp_a.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[n - 7..n], b"again-a");
    let other = tokio::time::timeout(Duration::from_millis(100), udp_b.recv_from(&mut buf)).await;
    assert!(other.is_err(), "a datagram crossed into the other session");

    session_a.close();
    let mut pkt = PacketBuf::from_slice(b"still-b");
    session_b.send(&mut pkt, &dst_b).await.unwrap();
    let (n, _) = udp_b.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[n - 7..n], b"still-b");
    session_b.close();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("control connections were not cleaned up")
        .unwrap();
}

#[tokio::test]
async fn reset_sessions_closes_old_udp_sessions_and_new_ones_rebuild() {
    let udp_old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_old = udp_old.local_addr().unwrap().port();
    let udp_new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port_new = udp_new.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let closed = Arc::new(AtomicUsize::new(0));
    let counter = closed.clone();
    let server = tokio::spawn(async move {
        for (session, udp_port) in [
            ([0x01, 0x02, 0x03, 0x04], port_old),
            ([0x05, 0x06, 0x07, 0x08], port_new),
        ] {
            let (mut control, _) = listener.accept().await.unwrap();
            read_request(&mut control, &expected).await;
            control
                .write_all(&encode_reply(0, 1, tail(session, udp_port)))
                .await
                .unwrap();
            let counter = counter.clone();
            tokio::spawn(async move {
                hold_eof(control).await;
                counter.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    let outbound = crate::testing::outbound(&outbound_node(control_port, true));
    let env = test_env();
    let cx = dial_cx(&env);
    let dst = Address::new(DST, 53);
    let first = outbound.associate(&cx, &dst).await.unwrap();
    let mut pkt = PacketBuf::from_slice(b"old");
    first.send(&mut pkt, &dst).await.unwrap();
    let mut buf = [0u8; 2048];
    udp_old.recv_from(&mut buf).await.unwrap();

    outbound.reset_sessions();
    outbound.link_changed();
    let mut pkt = PacketBuf::from_slice(b"closed");
    let err = first.send(&mut pkt, &dst).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    tokio::time::timeout(Duration::from_secs(2), async {
        while closed.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("old control connection was not closed on reset");

    let second = outbound.associate(&cx, &dst).await.unwrap();
    let mut pkt = PacketBuf::from_slice(b"new");
    second.send(&mut pkt, &dst).await.unwrap();
    let (n, _) = udp_new.recv_from(&mut buf).await.unwrap();
    let mut expected_new = vec![
        0x01, 0x05, 0x06, 0x07, 0x08, 0x34, 0x00, 0x00, 0x00, 0x01, 203, 0, 113, 9, 0, 53,
    ];
    expected_new.extend_from_slice(b"new");
    assert_eq!(&buf[..n], expected_new.as_slice());
    second.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while closed.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("new control connection was not cleaned up");
    server.await.unwrap();
}

struct FixedResolver {
    v4: HashMap<&'static str, Ipv4Addr>,
    calls: Mutex<Vec<(String, IpVersion)>>,
}

impl FixedResolver {
    fn new() -> Self {
        let mut v4 = HashMap::new();
        v4.insert("a.test", Ipv4Addr::new(203, 0, 113, 9));
        v4.insert("udp.test", Ipv4Addr::new(203, 0, 113, 9));
        FixedResolver {
            v4,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn called(&self, host: &str, version: IpVersion) -> bool {
        let calls = self.calls.lock().unwrap();
        calls
            .iter()
            .any(|(name, seen)| name == host && *seen == version)
    }
}

#[async_trait]
impl HostResolver for FixedResolver {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        _initiator: Initiator,
    ) -> io::Result<LookupIps> {
        self.calls.lock().unwrap().push((host.to_string(), version));
        let mut found = LookupIps::default();
        match host {
            "v6.test" => found.v6.push(IpAddr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])),
            "localhost" => found.v4.push(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            name => {
                if let Some(ip) = self.v4.get(name) {
                    found.v4.push(IpAddr::V4(*ip));
                }
            }
        }
        Ok(found)
    }
}

#[tokio::test]
async fn target_domains_use_core_resolution_and_reject_ipv6_only_targets() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let expected = expected_request(0x01, Ipv4Addr::new(203, 0, 113, 9), 443);
        read_request(&mut control, &expected).await;
        control
            .write_all(&encode_reply(0, 1, tail([1, 2, 3, 4], 80)))
            .await
            .unwrap();
        hold_eof(control).await;
    });
    let resolver = Arc::new(FixedResolver::new());
    let env = DialEnv {
        resolver: resolver.clone(),
        ..test_env()
    };
    let cx = dial_cx(&env);
    let outbound = client(port);
    let stream = outbound
        .connect(&cx, &Address::new("a.test", 443))
        .await
        .unwrap();
    assert!(resolver.called("a.test", IpVersion::Ipv4));
    drop(stream);

    let env = test_env();
    let cx = dial_cx(&env);
    let err = outbound
        .connect(&cx, &Address::new("2001:db8::1", 443))
        .await
        .map(|_| ())
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound = client(listener.local_addr().unwrap().port());
    let env = DialEnv {
        resolver: resolver.clone(),
        ..test_env()
    };
    let cx = dial_cx(&env);
    let err = outbound
        .connect(&cx, &Address::new("v6.test", 443))
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(CoreError::of(&err).is_some(), "{err}");
    assert!(resolver.called("v6.test", IpVersion::Ipv4));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "an IPv6-only target dialed the proxy"
    );
    server.abort();
}

#[tokio::test]
async fn udp_hints_use_core_resolution_and_reject_ipv6_only_targets() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected = expected_request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53);
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        read_request(&mut control, &expected).await;
        control
            .write_all(&encode_reply(0, 1, tail([1, 2, 3, 4], udp_port)))
            .await
            .unwrap();
        hold_eof(control).await;
    });
    let resolver = Arc::new(FixedResolver::new());
    let env = DialEnv {
        resolver: resolver.clone(),
        ..test_env()
    };
    let cx = dial_cx(&env);
    let outbound = crate::testing::outbound(&outbound_node(port, true));
    let session = outbound
        .associate(&cx, &Address::new("udp.test", 53))
        .await
        .unwrap();
    assert!(resolver.called("udp.test", IpVersion::Ipv4));
    session.close();

    let idle = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound =
        crate::testing::outbound(&outbound_node(idle.local_addr().unwrap().port(), true));
    let err = outbound
        .associate(&cx, &Address::new("v6.test", 53))
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(CoreError::of(&err).is_some(), "{err}");
    assert!(resolver.called("v6.test", IpVersion::Ipv4));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), idle.accept())
            .await
            .is_err(),
        "an IPv6-only UDP target opened a control connection"
    );
    server.abort();
}
