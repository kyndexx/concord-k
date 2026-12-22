use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use concord_common::outbound::DnsLeaf;
use concord_common::stream::{BoxRead, BoxWrite};
use concord_common::stream_buffer::{self, COPY_BUFFER_SIZE, OwnedDrain, StreamBuffer};
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Initiator, IpVersion, LookupIps, Outbound, OutboundInfo,
    OutboundKind, PacketBuf, PacketSession, Stream, UdpIp,
};
use concord_config::proxy::{LeigodOpts, ProxyDef, TlsOpts};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::AbortHandle;

use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Encoder, Opener, ReadHeader, UdpRelay, Watch};
use crate::link::simple_link;
use crate::node::Link;
use crate::util::{invalid_data, lock};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod via_tests;

fn fail(message: &'static str) -> io::Error {
    invalid_data(message)
}

fn ipv4_only() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "leigod supports IPv4 targets only",
    )
}

fn ipv4_answer(found: &LookupIps) -> Option<Ipv4Addr> {
    found
        .v4
        .iter()
        .chain(&found.v6)
        .find_map(|ip| match concord_common::addr::unmap(*ip) {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
}

async fn resolve_ipv4(
    cx: &DialCx<'_>,
    dst: &Address,
    leaf: &DnsLeaf,
) -> io::Result<(Ipv4Addr, u16)> {
    match dst {
        Address::Socket(addr) => match concord_common::addr::unmap(addr.ip()) {
            IpAddr::V4(ip) => Ok((ip, addr.port())),
            IpAddr::V6(_) => Err(ipv4_only()),
        },
        Address::Domain(host, port) => {
            let found = cx
                .env
                .resolver
                .lookup_via(host, IpVersion::Ipv4, cx.initiator, leaf)
                .await?;
            let Some(ip) = ipv4_answer(&found) else {
                return Err(CoreError::IpNotFound(host.to_string()).into());
            };
            Ok((ip, *port))
        }
    }
}

fn socket_ipv4(dst: &Address) -> io::Result<(Ipv4Addr, u16)> {
    match dst {
        Address::Socket(addr) => match concord_common::addr::unmap(addr.ip()) {
            IpAddr::V4(ip) => Ok((ip, addr.port())),
            IpAddr::V6(_) => Err(ipv4_only()),
        },
        Address::Domain(..) => Err(ipv4_only()),
    }
}

async fn read_reply<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<[u8; 6]> {
    let mut head = [0u8; 2];
    io.read_exact(&mut head).await?;
    if head != [0x05, 0x02] {
        return Err(fail("leigod: unexpected handshake prefix"));
    }
    let mut marker = [0u8; 2];
    io.read_exact(&mut marker).await?;
    if marker != [0x01, 0x00] {
        return Err(fail("leigod: unexpected handshake marker"));
    }
    let mut header = [0u8; 4];
    io.read_exact(&mut header).await?;
    for byte in &mut header {
        *byte ^= 0x01;
    }
    let [version, reply, reserved, atyp] = header;
    if version != 0x05 || reserved != 0x00 {
        return Err(fail("leigod: malformed handshake reply"));
    }
    if reply != 0 {
        return Err(
            CoreError::TargetRefused(format!("leigod request failed, reply code {reply}")).into(),
        );
    }
    if atyp != 0x01 {
        return Err(fail("leigod: unsupported reply address type"));
    }
    let mut tail = [0u8; 6];
    io.read_exact(&mut tail).await?;
    for byte in &mut tail {
        *byte ^= 0x01;
    }
    Ok(tail)
}

#[derive(Default)]
struct CloseWake {
    send: AtomicWaker,
    recv: AtomicWaker,
}

impl CloseWake {
    fn wake_all(&self) {
        self.send.wake();
        self.recv.wake();
    }
}

fn closed_error() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

struct Leigod {
    info: OutboundInfo,
    link: Link,
    leaf: DnsLeaf,
    username: String,
    password: String,
    checksum: u8,
    sessions: Arc<Mutex<Vec<Weak<LeigodSession>>>>,
}

impl Leigod {
    async fn resolve_ipv4(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<(Ipv4Addr, u16)> {
        resolve_ipv4(cx, dst, &self.leaf).await
    }

    fn request(&self, cmd: u8, ip: Ipv4Addr, port: u16) -> io::Result<Vec<u8>> {
        let user = self.username.as_bytes();
        let pass = self.password.as_bytes();
        let ulen = u8::try_from(user.len()).map_err(|_| fail("leigod: username too long"))?;
        let plen = u8::try_from(pass.len()).map_err(|_| fail("leigod: password length"))?;
        let mut frame = Vec::with_capacity(18 + user.len() + pass.len());
        frame.extend_from_slice(&[0x05, 0x04, 0x80, 0x02, 0x82, 0x83, 0x01, ulen]);
        frame.extend_from_slice(user);
        frame.push(plen);
        frame.extend_from_slice(pass);
        frame.extend_from_slice(&[0x05, cmd, self.checksum, 0x01]);
        frame.extend_from_slice(&ip.octets());
        frame.extend_from_slice(&port.to_be_bytes());
        Ok(frame)
    }

    async fn server_ip(&self, cx: &DialCx<'_>, peer: Option<SocketAddr>) -> io::Result<IpAddr> {
        if let Some(peer) = peer.filter(|_| !self.link.egress.is_via()) {
            return Ok(peer.ip());
        }
        match &self.link.server {
            Address::Socket(addr) => Ok(addr.ip()),
            Address::Domain(host, _) => {
                let version = self.link.egress.version();
                let found = cx
                    .env
                    .resolver
                    .lookup(host, version, Initiator::Proxy)
                    .await?;
                found
                    .first(version)
                    .ok_or_else(|| CoreError::IpNotFound(host.to_string()).into())
            }
        }
    }
}

#[async_trait]
impl Outbound for Leigod {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let (ip, port) = self.resolve_ipv4(cx, dst).await?;
        let mut stream = self.link.open(cx).await?;
        let frame = self.request(0x01, ip, port)?;
        stream.write_all(&frame).await?;
        stream.flush().await?;
        let _ = read_reply(&mut stream).await?;
        Ok(Box::new(XorStream {
            inner: stream,
            scratch: Vec::new(),
            owned_write: OwnedDrain::default(),
        }))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(CoreError::UdpUnsupported(self.info.name.to_string()).into());
        }
        let _ = self.resolve_ipv4(cx, hint).await?;
        let mut control = self.link.open(cx).await?;
        let frame = self.request(0x03, Ipv4Addr::new(8, 8, 8, 8), 53)?;
        control.write_all(&frame).await?;
        control.flush().await?;
        let [s0, s1, s2, s3, p0, p1] = read_reply(&mut control).await?;
        let session = [s0, s1, s2, s3];
        if session == [0; 4] {
            return Err(fail("leigod: empty udp session"));
        }
        let port = u16::from_be_bytes([p0, p1]);
        if port == 0 {
            return Err(fail("leigod: invalid udp relay port"));
        }
        let node_ip = self.server_ip(cx, control.peer_addr()).await?;
        let relay = SocketAddr::new(node_ip, port);
        let closed = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(CloseWake::default());
        let flag = closed.clone();
        let wake_task = wake.clone();
        let task = self.link.tasks().spawn(async move {
            let mut sink = [0u8; 64];
            loop {
                match control.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            flag.store(true, Ordering::Release);
            wake_task.wake_all();
        });
        let abort = task.abort_handle();
        let watch = Watch::new(closed.clone(), task);
        let relay = UdpRelay::open(
            &self.link.egress,
            cx,
            relay,
            LeigodUdp { session },
            Some(watch),
        )
        .await?;
        let session = Arc::new_cyclic(|self_ref| LeigodSession {
            relay,
            abort,
            closed,
            wake,
            sessions: Arc::clone(&self.sessions),
            self_ref: self_ref.clone(),
        });
        let mut sessions = lock(&self.sessions);
        sessions.retain(|weak| weak.strong_count() > 0);
        sessions.push(Arc::downgrade(&session));
        drop(sessions);
        Ok(session)
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let result = async {
            let found = cx
                .env
                .resolver
                .lookup_via(host, IpVersion::Ipv4, cx.initiator, &self.leaf)
                .await?;
            let Some(ip) = ipv4_answer(&found) else {
                return Err(CoreError::IpNotFound(host.to_string()).into());
            };
            Ok(IpAddr::V4(ip).into())
        }
        .await;
        Some(result)
    }

    fn multi_destination_udp(&self) -> bool {
        false
    }

    fn reset_sessions(&self) {
        let live: Vec<_> = {
            let mut sessions = lock(&self.sessions);
            sessions
                .drain(..)
                .filter_map(|weak| weak.upgrade())
                .collect()
        };
        for session in live {
            session.close();
        }
    }
}

#[cfg(test)]
impl Leigod {
    fn session_count(&self) -> usize {
        lock(&self.sessions).len()
    }
}

struct LeigodSession {
    relay: UdpRelay<LeigodUdp>,
    abort: AbortHandle,
    closed: Arc<AtomicBool>,
    wake: Arc<CloseWake>,
    sessions: Arc<Mutex<Vec<Weak<LeigodSession>>>>,
    self_ref: Weak<LeigodSession>,
}

impl LeigodSession {
    fn settle<T>(
        &self,
        slot: &AtomicWaker,
        cx: &Context<'_>,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match poll {
            Poll::Pending => {
                slot.register(cx.waker());
                if self.closed.load(Ordering::Acquire) {
                    let _ = slot.take();
                    Poll::Ready(Err(closed_error()))
                } else {
                    Poll::Pending
                }
            }
            ready => {
                let _ = slot.take();
                ready
            }
        }
    }

    fn detach(&self) {
        let mut sessions = lock(&self.sessions);
        sessions.retain(|weak| weak.strong_count() > 0 && !weak.ptr_eq(&self.self_ref));
    }
}

impl Drop for LeigodSession {
    fn drop(&mut self) {
        self.detach();
    }
}

impl PacketSession for LeigodSession {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(closed_error()));
        }
        let poll = self.relay.poll_send(cx, pkt, dst);
        self.settle(&self.wake.send, cx, poll)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(closed_error()));
        }
        let poll = self.relay.poll_recv(cx, buf);
        self.settle(&self.wake.recv, cx, poll)
    }

    fn recv_batches(&self) -> bool {
        self.relay.recv_batches()
    }

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &mut concord_common::RecvBatch,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(closed_error()));
        }
        let poll = self.relay.poll_recv_batch(cx, batch);
        self.settle(&self.wake.recv, cx, poll)
    }

    fn next_recv_len(&self) -> io::Result<usize> {
        self.relay.next_recv_len()
    }

    fn close(&self) {
        self.relay.close();
        self.abort.abort();
        self.closed.store(true, Ordering::Release);
        self.wake.wake_all();
        self.detach();
    }

    fn batches(&self) -> bool {
        self.relay.batches()
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &[concord_common::Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(closed_error()));
        }
        let poll = self.relay.poll_send_batch(cx, batch);
        self.settle(&self.wake.send, cx, poll)
    }
}

#[derive(Clone, Copy)]
struct LeigodUdp {
    session: [u8; 4],
}

fn parity(session: [u8; 4]) -> u8 {
    let [a, b, c, d] = session;
    0x20 | ((a & 1) << 4) | ((b & 1) << 3) | ((c & 1) << 2) | ((d & 1) << 1)
}

fn udp_header(session: [u8; 4], dst: &Address) -> io::Result<[u8; 16]> {
    let (ip, port) = socket_ipv4(dst)?;
    let [s0, s1, s2, s3] = session;
    let [a, b, c, d] = ip.octets();
    let [p0, p1] = port.to_be_bytes();
    Ok([
        0x01,
        s0,
        s1,
        s2,
        s3,
        parity(session),
        0x00,
        0x00,
        0x00,
        0x01,
        a,
        b,
        c,
        d,
        p0,
        p1,
    ])
}

fn write_udp_header(session: [u8; 4], dst: &Address, out: &mut [u8]) -> io::Result<usize> {
    let header = udp_header(session, dst)?;
    let Some(slot) = out.get_mut(..header.len()) else {
        return Err(fail("leigod: short udp header buffer"));
    };
    slot.copy_from_slice(&header);
    Ok(header.len())
}

fn read_udp_header(data: &[u8]) -> io::Result<(usize, Address)> {
    let Some(prefix) = data.get(..4) else {
        return Err(fail("leigod: short udp packet"));
    };
    if prefix != b"\x00\x00\x00\x01" {
        return Err(fail("leigod: malformed or fragmented udp packet"));
    }
    let Some(body) = data
        .get(4..10)
        .and_then(|slice| <[u8; 6]>::try_from(slice).ok())
    else {
        return Err(fail("leigod: short udp packet"));
    };
    let [a, b, c, d, p0, p1] = body;
    let ip = Ipv4Addr::new(a, b, c, d);
    let port = u16::from_be_bytes([p0, p1]);
    Ok((10, Address::Socket(SocketAddr::new(ip.into(), port))))
}

impl Encoder for LeigodUdp {
    fn headroom(&self) -> usize {
        16
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let header = udp_header(self.session, dst)?;
        pkt.prepend(header.len()).copy_from_slice(&header);
        Ok(())
    }

    fn prefix(&self, dst: &Address, head: &mut [u8]) -> Option<io::Result<usize>> {
        Some(write_udp_header(self.session, dst, head))
    }
}

impl Opener for LeigodUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let (len, from) = read_udp_header(pkt.as_slice())?;
        pkt.consume(len);
        Ok(from)
    }

    fn header_reader(&self) -> Option<ReadHeader> {
        Some(read_udp_header)
    }
}

fn xor_in_place(buf: &mut [u8]) {
    for byte in buf {
        *byte ^= 0x01;
    }
}

fn xor_write(
    scratch: &mut Vec<u8>,
    buf: &[u8],
    write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let take = buf.len().min(COPY_BUFFER_SIZE);
    if scratch.len() < take {
        if take > COPY_BUFFER_SIZE / 2 && scratch.capacity() < take {
            scratch.reserve_exact(COPY_BUFFER_SIZE - scratch.len());
        }
        scratch.resize(take, 0);
    }
    let Some(chunk) = buf.get(..take) else {
        return Poll::Ready(Ok(0));
    };
    let Some(out) = scratch.get_mut(..take) else {
        return Poll::Ready(Ok(0));
    };
    for (dst, src) in out.iter_mut().zip(chunk) {
        *dst = *src ^ 0x01;
    }
    write(out)
}

struct XorStream {
    inner: BoxStream,
    scratch: Vec<u8>,
    owned_write: OwnedDrain,
}

impl XorStream {
    fn poll_drain_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &mut self.inner;
        self.owned_write
            .poll_drain(|buffer| inner.poll_write_buffer(cx, buffer))
    }
}

impl AsyncRead for XorStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for XorStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        let inner = &mut this.inner;
        xor_write(&mut this.scratch, buf, |out| {
            Pin::new(&mut *inner).poll_write(cx, out)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream for XorStream {
    concord_common::stream_policy!(inner;
        forward: read_requirements, write_requirements, poll_read_buffer, peer_addr;
        own: into_split, poll_write_buffer;
        default: tcp, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let XorStream {
            inner,
            scratch,
            owned_write,
        } = *self;
        let (read, write) = inner.into_split();
        (
            read,
            Box::new(XorWrite {
                inner: write,
                scratch,
                owned_write,
            }),
        )
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_owned(cx))?;
        let len = buffer.len();
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        xor_in_place(buffer.as_mut_slice());
        self.owned_write.start(buffer);
        if let Poll::Ready(Err(err)) = self.poll_drain_owned(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(len))
    }
}

struct XorWrite {
    inner: BoxWrite,
    scratch: Vec<u8>,
    owned_write: OwnedDrain,
}

impl XorWrite {
    fn poll_drain_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &mut self.inner;
        self.owned_write
            .poll_drain(|buffer| stream_buffer::poll_write_buffer(&mut *inner, cx, buffer))
    }
}

impl AsyncWrite for XorWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        let inner = &mut this.inner;
        xor_write(&mut this.scratch, buf, |out| {
            Pin::new(&mut *inner).poll_write(cx, out)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_owned(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn build_leigod(
    def: &ProxyDef,
    opts: &LeigodOpts,
    ctx: &BuildCtx,
) -> Result<Arc<Leigod>, BuildError> {
    if opts.username.is_empty() || opts.username.len() > 255 {
        return Err(BuildError::invalid(
            "leigod: 'username' must be 1 to 255 bytes",
        ));
    }
    if opts.password.len() != 16 {
        return Err(BuildError::invalid(
            "leigod: 'password' must be exactly 16 bytes",
        ));
    }
    let checksum = opts
        .checksum()
        .ok_or_else(|| BuildError::invalid("leigod: 'password' checksum must not be zero"))?;
    let link = simple_link(def, &opts.server, opts.port, &TlsOpts::default(), ctx)?;
    let mut info = link.egress.info(
        OutboundKind::Leigod,
        &opts.server,
        opts.port,
        def.common.udp,
    );
    info.ip_version = IpVersion::Ipv4;
    let leaf = DnsLeaf {
        name: Arc::clone(&info.name),
        addr: Arc::clone(&info.addr),
    };
    Ok(Arc::new(Leigod {
        info,
        link,
        leaf,
        username: opts.username.clone(),
        password: opts.password.clone(),
        checksum,
        sessions: Arc::new(Mutex::new(Vec::new())),
    }))
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &LeigodOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    build_leigod(def, opts, ctx).map(|node| node as Arc<dyn Outbound>)
}
