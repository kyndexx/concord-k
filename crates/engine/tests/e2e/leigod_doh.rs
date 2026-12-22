use std::sync::atomic::AtomicBool;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::TlsAcceptor;

use super::*;

const DOH_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);
const HK_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 88);
const APP_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 99);
const VLESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const LG_USER: &str = "tester";
const LG_PASS: &str = "0123456789abcdef";

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        buf = (buf << 6) | u32::from(val(b)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn dns_reply(query: &[u8], answers: &HashMap<String, Ipv4Addr>) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(pos)?;
        pos += 1;
        if len == 0 {
            break;
        }
        let end = pos + usize::from(len);
        labels.push(
            std::str::from_utf8(query.get(pos..end)?)
                .ok()?
                .to_ascii_lowercase(),
        );
        pos = end;
    }
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    let question_end = pos + 4;
    if question_end > query.len() {
        return None;
    }
    let name = labels.join(".");
    let mut resp = query[..question_end].to_vec();
    resp[2..4].copy_from_slice(&[0x81, 0x80]);
    resp[4..6].copy_from_slice(&[0, 1]);
    resp[8..12].copy_from_slice(&[0, 0, 0, 0]);
    if qtype == 1 {
        if let Some(ip) = answers.get(&name) {
            resp[6..8].copy_from_slice(&[0, 1]);
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            resp.extend_from_slice(&ip.octets());
        } else {
            resp[6..8].copy_from_slice(&[0, 0]);
        }
    } else {
        resp[6..8].copy_from_slice(&[0, 0]);
    }
    Some(resp)
}

async fn udp_nameserver(answers: HashMap<String, Ipv4Addr>) -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let addr = socket.local_addr().unwrap();
    let answers = Arc::new(answers);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if let Some(reply) = dns_reply(&buf[..len], &answers) {
                let _ = socket.send_to(&reply, peer).await;
            }
        }
    });
    addr
}

async fn h2_doh_server(
    host: &'static str,
    answers: HashMap<String, Ipv4Addr>,
) -> (u16, String, Arc<AtomicUsize>) {
    let made = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    let cert_pem = made.cert.pem();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let answers = Arc::new(answers);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let answers = Arc::clone(&answers);
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let answers = Arc::clone(&answers);
                    let counter = Arc::clone(&counter);
                    async move {
                        let query = if req.method() == http::Method::GET {
                            let encoded = req
                                .uri()
                                .query()
                                .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("dns=")))
                                .unwrap_or_default();
                            b64url_decode(encoded)
                        } else {
                            req.into_body()
                                .collect()
                                .await
                                .ok()
                                .map(|b| b.to_bytes().to_vec())
                        };
                        let Some(query) = query else {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        };
                        let Some(body) = dns_reply(&query, &answers) else {
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        };
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/dns-message")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap())
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (port, cert_pem, hits)
}

async fn http_204_server() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

fn remap(table: &HashMap<(Ipv4Addr, u16), u16>, ip: Ipv4Addr, port: u16) -> Option<SocketAddr> {
    if let Some(&local_port) = table.get(&(ip, port)) {
        return Some(SocketAddr::from((Ipv4Addr::LOCALHOST, local_port)));
    }
    if ip == Ipv4Addr::LOCALHOST {
        return Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    None
}

async fn dot_server(
    host: &'static str,
    answers: HashMap<String, Ipv4Addr>,
) -> (u16, String, Arc<AtomicUsize>) {
    let made = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    let cert_pem = made.cert.pem();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let answers = Arc::new(answers);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let answers = Arc::clone(&answers);
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(len) = tls.read_u16().await {
                    let mut query = vec![0u8; usize::from(len)];
                    if tls.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let Some(body) = dns_reply(&query, &answers) else {
                        break;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    if tls
                        .write_u16(u16::try_from(body.len()).unwrap())
                        .await
                        .is_err()
                        || tls.write_all(&body).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (port, cert_pem, hits)
}

fn leigod_parity(session: [u8; 4]) -> u8 {
    let [a, b, c, d] = session;
    0x20 | ((a & 1) << 4) | ((b & 1) << 3) | ((c & 1) << 2) | ((d & 1) << 1)
}

#[derive(Default)]
struct LeigodStats {
    doh_conns: AtomicUsize,
    udp_opened: AtomicUsize,
    udp_closed: AtomicUsize,
    udp_packets: AtomicUsize,
    udp_close: tokio::sync::Notify,
}

async fn mock_leigod(
    routes: Arc<HashMap<(Ipv4Addr, u16), u16>>,
    udp_routes: Arc<HashMap<(Ipv4Addr, u16), u16>>,
    down: Arc<AtomicBool>,
    doh_target: (Ipv4Addr, u16),
    stats: Arc<LeigodStats>,
) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let next_session = Arc::new(AtomicUsize::new(1));
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            if down.load(Ordering::SeqCst) {
                drop(client);
                continue;
            }
            let routes = Arc::clone(&routes);
            let udp_routes = Arc::clone(&udp_routes);
            let stats = Arc::clone(&stats);
            let next_session = Arc::clone(&next_session);
            tokio::spawn(async move {
                let mut prefix = [0u8; 8];
                client.read_exact(&mut prefix).await.ok()?;
                if prefix[..7] != [0x05, 0x04, 0x80, 0x02, 0x82, 0x83, 0x01] {
                    return None;
                }
                let mut user = vec![0u8; usize::from(prefix[7])];
                client.read_exact(&mut user).await.ok()?;
                let plen = client.read_u8().await.ok()?;
                let mut pass = vec![0u8; usize::from(plen)];
                client.read_exact(&mut pass).await.ok()?;
                let mut req = [0u8; 10];
                client.read_exact(&mut req).await.ok()?;
                if user != LG_USER.as_bytes()
                    || pass != LG_PASS.as_bytes()
                    || req[0] != 0x05
                    || req[2] != 0x3d
                    || req[3] != 0x01
                {
                    return None;
                }
                if req[1] == 0x03 {
                    let seq = next_session.fetch_add(1, Ordering::SeqCst) as u32;
                    let session = [
                        ((seq >> 24) as u8).max(1),
                        (seq >> 16) as u8,
                        (seq >> 8) as u8,
                        (seq as u8).max(1),
                    ];
                    let udp_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?);
                    let udp_port = udp_sock.local_addr().ok()?.port();
                    let [p_hi, p_lo] = udp_port.to_be_bytes();
                    let mut wire = vec![0x05, 0x02, 0x01, 0x00];
                    for byte in [
                        0x05u8, 0x00, 0x00, 0x01, session[0], session[1], session[2], session[3],
                        p_hi, p_lo,
                    ] {
                        wire.push(byte ^ 0x01);
                    }
                    client.write_all(&wire).await.ok()?;
                    stats.udp_opened.fetch_add(1, Ordering::SeqCst);
                    let relay_stats = Arc::clone(&stats);
                    let relay_task = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let mut reply_buf = [0u8; 4096];
                        while let Ok((len, peer)) = udp_sock.recv_from(&mut buf).await {
                            if len < 16 {
                                continue;
                            }
                            if buf[0] != 0x01
                                || buf[1..5] != session
                                || buf[5] != leigod_parity(session)
                                || buf[6..10] != [0, 0, 0, 1]
                            {
                                continue;
                            }
                            let ip = Ipv4Addr::new(buf[10], buf[11], buf[12], buf[13]);
                            let dst_port = u16::from_be_bytes([buf[14], buf[15]]);
                            let Some(target) = remap(&udp_routes, ip, dst_port) else {
                                continue;
                            };
                            relay_stats.udp_packets.fetch_add(1, Ordering::SeqCst);
                            let Ok(upstream) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
                            else {
                                continue;
                            };
                            if upstream.send_to(&buf[16..len], target).await.is_err() {
                                continue;
                            }
                            let Ok(Ok((rlen, _))) =
                                timeout(Duration::from_secs(2), upstream.recv_from(&mut reply_buf))
                                    .await
                            else {
                                continue;
                            };
                            let mut packet = Vec::with_capacity(10 + rlen);
                            packet.extend_from_slice(&[0, 0, 0, 1]);
                            packet.extend_from_slice(&ip.octets());
                            packet.extend_from_slice(&dst_port.to_be_bytes());
                            packet.extend_from_slice(&reply_buf[..rlen]);
                            let _ = udp_sock.send_to(&packet, peer).await;
                        }
                    });
                    let mut sink = [0u8; 64];
                    loop {
                        tokio::select! {
                            read = client.read(&mut sink) => match read {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            },
                            () = stats.udp_close.notified() => break,
                        }
                    }
                    relay_task.abort();
                    stats.udp_closed.fetch_add(1, Ordering::SeqCst);
                    return Some(());
                }
                if req[1] != 0x01 {
                    return None;
                }
                let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                let dst_port = u16::from_be_bytes([req[8], req[9]]);
                let target = remap(&routes, ip, dst_port)?;
                if (ip, dst_port) == doh_target {
                    stats.doh_conns.fetch_add(1, Ordering::SeqCst);
                }
                let mut remote = TcpStream::connect(target).await.ok()?;
                let mut wire = vec![0x05, 0x02, 0x01, 0x00];
                for byte in [0x05u8, 0x00, 0x00, 0x01, 198, 51, 100, 1, 0x1f, 0x90] {
                    wire.push(byte ^ 0x01);
                }
                client.write_all(&wire).await.ok()?;
                let (mut cr, mut cw) = client.split();
                let (mut rr, mut rw) = remote.split();
                let c2r = async {
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = cr.read(&mut buf).await?;
                        if n == 0 {
                            rw.shutdown().await?;
                            break;
                        }
                        for b in &mut buf[..n] {
                            *b ^= 0x01;
                        }
                        rw.write_all(&buf[..n]).await?;
                    }
                    std::io::Result::Ok(())
                };
                let r2c = async {
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = rr.read(&mut buf).await?;
                        if n == 0 {
                            cw.shutdown().await?;
                            break;
                        }
                        cw.write_all(&buf[..n]).await?;
                    }
                    std::io::Result::Ok(())
                };
                let _ = tokio::join!(c2r, r2c);
                Some(())
            });
        }
    });
    port
}

async fn mock_vless(
    routes: Arc<HashMap<(Ipv4Addr, u16), u16>>,
    udp_routes: Arc<HashMap<(Ipv4Addr, u16), u16>>,
    doh_target: (Ipv4Addr, u16),
    doh_conns: Arc<AtomicUsize>,
    udp_frames: Arc<AtomicUsize>,
) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let routes = Arc::clone(&routes);
            let udp_routes = Arc::clone(&udp_routes);
            let doh_conns = Arc::clone(&doh_conns);
            let udp_frames = Arc::clone(&udp_frames);
            tokio::spawn(async move {
                let mut head = [0u8; 18];
                client.read_exact(&mut head).await.ok()?;
                if head[0] != 0 {
                    return None;
                }
                let addons_len = usize::from(head[17]);
                if addons_len > 0 {
                    let mut addons = vec![0u8; addons_len];
                    client.read_exact(&mut addons).await.ok()?;
                }
                let cmd = client.read_u8().await.ok()?;
                if cmd == 3 {
                    // Default VlessUdpMode::Xudp: reply header followed by Mux.Cool UDP frames.
                    client.write_all(&[0, 0]).await.ok()?;
                    let mut reply_buf = [0u8; 4096];
                    let mut first_frame = true;
                    while let Ok(meta_len) = client.read_u16().await {
                        let mut meta = vec![0u8; usize::from(meta_len)];
                        if client.read_exact(&mut meta).await.is_err() {
                            break;
                        }
                        if meta.len() < 8 {
                            break;
                        }
                        let (status, option, network) = (meta[2], meta[3], meta[4]);
                        if status == 3 {
                            break;
                        }
                        let expected_status = if first_frame { 1 } else { 2 };
                        if status != expected_status {
                            return None;
                        }
                        first_frame = false;
                        if option & 1 == 0 {
                            continue;
                        }
                        let dst_port = u16::from_be_bytes([meta[5], meta[6]]);
                        let ip = match meta[7] {
                            1 if meta.len() >= 12 => {
                                Ipv4Addr::new(meta[8], meta[9], meta[10], meta[11])
                            }
                            2 if meta.len() >= 9 => {
                                let dlen = usize::from(meta[8]);
                                let host = std::str::from_utf8(meta.get(9..9 + dlen)?).ok()?;
                                if host == "app.test" || host == "fresh.test" {
                                    APP_IP
                                } else {
                                    return None;
                                }
                            }
                            _ => return None,
                        };
                        let Ok(data_len) = client.read_u16().await else {
                            break;
                        };
                        let mut payload = vec![0u8; usize::from(data_len)];
                        if client.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if network != 2 {
                            continue;
                        }
                        let Some(target) = remap(&udp_routes, ip, dst_port) else {
                            continue;
                        };
                        udp_frames.fetch_add(1, Ordering::SeqCst);
                        let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                            continue;
                        };
                        if udp.send_to(&payload, target).await.is_err() {
                            continue;
                        }
                        let Ok(Ok((rlen, _))) =
                            timeout(Duration::from_secs(2), udp.recv_from(&mut reply_buf)).await
                        else {
                            continue;
                        };
                        let mut frame = Vec::with_capacity(16 + rlen);
                        frame.extend_from_slice(&12u16.to_be_bytes());
                        frame.extend_from_slice(&[0, 0, 2, 1, 2]);
                        frame.extend_from_slice(&dst_port.to_be_bytes());
                        frame.push(1);
                        frame.extend_from_slice(&ip.octets());
                        frame.extend_from_slice(&u16::try_from(rlen).unwrap().to_be_bytes());
                        frame.extend_from_slice(&reply_buf[..rlen]);
                        if client.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    return Some(());
                }
                if cmd != 1 {
                    return None;
                }
                let mut port_atyp = [0u8; 3];
                client.read_exact(&mut port_atyp).await.ok()?;
                let dst_port = u16::from_be_bytes([port_atyp[0], port_atyp[1]]);
                let target = match port_atyp[2] {
                    1 => {
                        let mut ip = [0u8; 4];
                        client.read_exact(&mut ip).await.ok()?;
                        let ip = Ipv4Addr::from(ip);
                        let target = remap(&routes, ip, dst_port)?;
                        if (ip, dst_port) == doh_target {
                            doh_conns.fetch_add(1, Ordering::SeqCst);
                        }
                        target
                    }
                    2 => {
                        let len = client.read_u8().await.ok()?;
                        let mut name = vec![0u8; usize::from(len)];
                        client.read_exact(&mut name).await.ok()?;
                        let host = String::from_utf8(name).ok()?;
                        if host == "app.test" || host == "fresh.test" || host == "item.policy.test"
                        {
                            remap(&routes, APP_IP, dst_port)?
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                };
                let mut remote = TcpStream::connect(target).await.ok()?;
                client.write_all(&[0, 0]).await.ok()?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                Some(())
            });
        }
    });
    port
}

async fn dns_query_udp(port: u16, name: &str) -> std::io::Result<[u8; 4]> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    socket
        .send_to(&dns_query(name), (Ipv4Addr::LOCALHOST, port))
        .await?;
    let mut buf = [0u8; 512];
    let (len, _) = timeout(PATIENCE, socket.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timeout"))??;
    let answer = &buf[..len];
    if answer.len() < 16 || (answer[3] & 0x0f) != 0 || (answer[6] == 0 && answer[7] == 0) {
        return Err(std::io::Error::other(format!("no DNS answers: {answer:?}")));
    }
    Ok(answer[answer.len() - 4..].try_into().unwrap())
}

struct Topology {
    bootstrap: SocketAddr,
    doh_port: u16,
    doh_hits: Arc<AtomicUsize>,
    lg1_stats: Arc<LeigodStats>,
    lg2_stats: Arc<LeigodStats>,
    vless_doh_conns: Arc<AtomicUsize>,
    vless_udp_frames: Arc<AtomicUsize>,
    cert_pem: String,
    dns_listen: u16,
    http_204: u16,
    echo: SocketAddr,
    udp_echo: SocketAddr,
    udp_echo_2: SocketAddr,
    lg1_port: u16,
    lg1_down: Arc<AtomicBool>,
    lg2_port: u16,
    vless_port: u16,
}

impl Topology {
    async fn new() -> Self {
        // Bootstrap knows only doh.test; all other hosts must go via DoH.
        let bootstrap_answers = HashMap::from([("doh.test".to_string(), DOH_IP)]);
        let doh_answers = HashMap::from([
            ("hk.node.test".to_string(), HK_IP),
            ("app.test".to_string(), APP_IP),
            ("fresh.test".to_string(), APP_IP),
            ("lg-only.test".to_string(), APP_IP),
            ("item.policy.test".to_string(), APP_IP),
            // Returns a different RFC 5737 IP so sub-case B proves fallback's APP_IP wins.
            ("fb-only.test".to_string(), Ipv4Addr::new(198, 51, 100, 200)),
        ]);
        let bootstrap = udp_nameserver(bootstrap_answers).await;
        let (doh_port, cert_pem, doh_hits) = h2_doh_server("doh.test", doh_answers).await;
        let doh_target = (DOH_IP, doh_port);
        let http_204 = http_204_server().await;
        let echo = tcp_echo().await;
        let udp_echo_addr = udp_echo().await;
        let udp_echo_2 = udp_echo().await;
        let dns_listen = port_to_bind_later();

        // Separate UDP targets so mock_vless and mock_leigod cannot cross-mask each other.
        let vless_udp_routes = Arc::new(HashMap::from([(
            (APP_IP, udp_echo_addr.port()),
            udp_echo_addr.port(),
        )]));
        let lg_udp_routes = Arc::new(HashMap::from([(
            (APP_IP, udp_echo_2.port()),
            udp_echo_2.port(),
        )]));

        let vless_routes = Arc::new(HashMap::from([
            ((APP_IP, echo.port()), echo.port()),
            ((APP_IP, http_204), http_204),
            ((DOH_IP, doh_port), doh_port),
        ]));
        let vless_doh_conns = Arc::new(AtomicUsize::new(0));
        let vless_udp_frames = Arc::new(AtomicUsize::new(0));
        let vless_port = mock_vless(
            vless_routes,
            vless_udp_routes,
            doh_target,
            Arc::clone(&vless_doh_conns),
            Arc::clone(&vless_udp_frames),
        )
        .await;

        let lg_routes = Arc::new(HashMap::from([
            ((DOH_IP, doh_port), doh_port),
            ((HK_IP, vless_port), vless_port),
            ((APP_IP, http_204), http_204),
            ((APP_IP, echo.port()), echo.port()),
        ]));
        let lg1_down = Arc::new(AtomicBool::new(false));
        let lg1_stats = Arc::new(LeigodStats::default());
        let lg2_stats = Arc::new(LeigodStats::default());
        let lg1_port = mock_leigod(
            Arc::clone(&lg_routes),
            Arc::clone(&lg_udp_routes),
            Arc::clone(&lg1_down),
            doh_target,
            Arc::clone(&lg1_stats),
        )
        .await;
        let lg2_port = mock_leigod(
            lg_routes,
            lg_udp_routes,
            Arc::new(AtomicBool::new(false)),
            doh_target,
            Arc::clone(&lg2_stats),
        )
        .await;

        Topology {
            bootstrap,
            doh_port,
            doh_hits,
            lg1_stats,
            lg2_stats,
            vless_doh_conns,
            vless_udp_frames,
            cert_pem,
            dns_listen,
            http_204,
            echo,
            udp_echo: udp_echo_addr,
            udp_echo_2,
            lg1_port,
            lg1_down,
            lg2_port,
            vless_port,
        }
    }

    fn yaml(&self, mode: &str, rules: &str) -> String {
        let dns = format!(
            "  default-nameserver:
    - udp://{bootstrap}
  proxy-server-nameserver:
    - udp://{bootstrap}
  nameserver:
    - https://doh.test:{doh_port}/dns-query
",
            bootstrap = self.bootstrap,
            doh_port = self.doh_port
        );
        self.yaml_with_dns(mode, &self.cert_pem, &dns, rules)
    }

    fn yaml_with_dns(&self, mode: &str, cert_pem: &str, dns_body: &str, rules: &str) -> String {
        let cert_lines: String = cert_pem
            .lines()
            .map(|line| format!("      {line}\n"))
            .collect();
        format!(
            "mode: {mode}
tls:
  custom-certificates:
    - |
{cert_lines}dns:
  enable: true
  listen: 127.0.0.1:{dns_listen}
  enhanced-mode: redir-host
  respect-rules: true
{dns_body}proxies:
  - {{name: LG-1, type: leigod, server: 127.0.0.1, port: {lg1}, username: {LG_USER}, password: {LG_PASS}, udp: true}}
  - {{name: LG-2, type: leigod, server: 127.0.0.1, port: {lg2}, username: {LG_USER}, password: {LG_PASS}, udp: true}}
  - {{name: HK, type: vless, server: hk.node.test, port: {vless}, uuid: {VLESS_UUID}, udp: true, dialer-proxy: 加速节点}}
proxy-groups:
  - {{name: 加速节点, type: select, proxies: [LG-1, LG-2]}}
  - {{name: 节点选择, type: select, proxies: [DIRECT, 加速节点, HK]}}
rules:
{rules}",
            dns_listen = self.dns_listen,
            lg1 = self.lg1_port,
            lg2 = self.lg2_port,
            vless = self.vless_port,
        )
    }

    fn probe_url(&self) -> String {
        format!("http://app.test:{}/generate_204", self.http_204)
    }

    fn direct_probe_url(&self) -> String {
        format!("http://127.0.0.1:{}/generate_204", self.http_204)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_cold_restart_with_proxy_selected() {
    let topo = Topology::new().await;
    let config = topo.yaml("rule", "  - MATCH,节点选择\n");
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "DIRECT".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    // 1. DIRECT selected: DIRECT, 加速节点, HK delay tests all pass and warm ViaLookup pool/cache.
    let direct_delay = rig
        .engine
        .test_delay("DIRECT", &topo.direct_probe_url(), 3000)
        .await;
    assert!(direct_delay.value > 0, "DIRECT delay: {direct_delay:?}");
    let lg_delay = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    assert!(lg_delay.value > 0, "加速节点 delay: {lg_delay:?}");
    let hk_delay = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    assert!(hk_delay.value > 0, "HK delay: {hk_delay:?}");
    assert!(topo.doh_hits.load(Ordering::SeqCst) >= 1);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), 0);

    // 2. Switch 节点选择 to HK: warm pool keeps HK usable.
    assert!(rig.engine.select("节点选择", "HK").await.unwrap().changed);
    let hk_warm = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    assert!(hk_warm.value > 0, "HK warm delay: {hk_warm:?}");
    let mut stream = socks_connect(rig.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port()))
        .await
        .unwrap();
    round_trip(&mut stream).await;

    // 2b. Toggle listeners off/on without network_changed(), then query an uncached domain.
    let doh_before_toggle = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_before_toggle = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_before_toggle = topo.vless_doh_conns.load(Ordering::SeqCst);
    rig.engine.stop_listeners().await;
    rig.engine.start_listeners().await;
    let fresh_url = format!("http://fresh.test:{}/generate_204", topo.http_204);
    let lg_fresh_toggle = rig.engine.test_delay("加速节点", &fresh_url, 3000).await;
    let hk_fresh_toggle = rig.engine.test_delay("HK", &fresh_url, 3000).await;
    assert!(
        lg_fresh_toggle.value > 0,
        "加速节点 toggle delay: {lg_fresh_toggle:?}"
    );
    assert!(
        hk_fresh_toggle.value > 0,
        "HK toggle delay: {hk_fresh_toggle:?}"
    );
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_before_toggle);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_before_toggle);
    assert_eq!(
        topo.vless_doh_conns.load(Ordering::SeqCst),
        vless_before_toggle
    );

    // 3. Stop listeners + network_changed (reset pools & clear DNS cache) + start listeners.
    let doh_before_cold = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_before_cold = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_before_cold = topo.vless_doh_conns.load(Ordering::SeqCst);
    rig.engine.stop_listeners().await;
    rig.engine.network_changed();
    rig.engine.start_listeners().await;
    assert_eq!(rig.selected("节点选择").as_deref(), Some("HK"));

    let hk_cold = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    let lg_cold = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    let doh_after_delay = topo.doh_hits.load(Ordering::SeqCst);
    assert!(hk_cold.value > 0, "HK cold delay: {hk_cold:?}");
    assert!(lg_cold.value > 0, "加速节点 cold delay: {lg_cold:?}");
    assert!(doh_after_delay > doh_before_cold);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_before_cold);
    assert_eq!(
        topo.vless_doh_conns.load(Ordering::SeqCst),
        vless_before_cold
    );

    let dns_cold = dns_query_udp(topo.dns_listen, "app.test").await;
    assert_eq!(dns_cold.unwrap(), APP_IP.octets());
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_after_delay);
    assert!(topo.vless_doh_conns.load(Ordering::SeqCst) > vless_before_cold);

    let tcp_cold = async {
        let mut s =
            socks_connect(rig.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port())).await?;
        s.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        timeout(PATIENCE, s.read_exact(&mut buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "echo timeout"))??;
        Ok::<_, std::io::Error>(buf)
    }
    .await;
    assert_eq!(&tcp_cold.unwrap(), b"ping");
    rig.engine.shutdown().await;

    // 4. Fresh cold engine applying the same profile with 节点选择 = HK already selected.
    let doh_before_fresh = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_before_fresh = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_before_fresh = topo.vless_doh_conns.load(Ordering::SeqCst);
    let rig2 = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig2.apply_with(&config, selected).await.unwrap();
    rig2.engine.start_listeners().await;
    let hk_fresh = rig2.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    let lg_fresh = rig2
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    let doh_after_fresh_delay = topo.doh_hits.load(Ordering::SeqCst);
    assert!(hk_fresh.value > 0, "HK fresh delay: {hk_fresh:?}");
    assert!(lg_fresh.value > 0, "加速节点 fresh delay: {lg_fresh:?}");
    assert!(doh_after_fresh_delay > doh_before_fresh);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_before_fresh);
    assert_eq!(
        topo.vless_doh_conns.load(Ordering::SeqCst),
        vless_before_fresh
    );
    assert_eq!(
        dns_query_udp(topo.dns_listen, "app.test").await.unwrap(),
        APP_IP.octets()
    );
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_after_fresh_delay);
    assert!(topo.vless_doh_conns.load(Ordering::SeqCst) > vless_before_fresh);
    let mut stream = socks_connect(rig2.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port()))
        .await
        .unwrap();
    round_trip(&mut stream).await;
    rig2.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_dead_selected_node_does_not_break_healthy_sibling() {
    let topo = Topology::new().await;
    topo.lg1_down.store(true, Ordering::SeqCst);
    let config = topo.yaml("rule", "  - MATCH,节点选择\n");
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    let lg1 = rig.engine.test_delay("LG-1", &topo.probe_url(), 3000).await;
    assert!(lg1.value <= 0, "dead LG-1 unexpectedly passed: {lg1:?}");
    let lg2 = rig.engine.test_delay("LG-2", &topo.probe_url(), 3000).await;
    assert!(lg2.value > 0, "healthy LG-2 failed: {lg2:?}");
    assert!(topo.doh_hits.load(Ordering::SeqCst) >= 1);
    assert!(topo.lg2_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst), 0);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), 0);
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_explicit_rule_pointing_to_chain_cold_start_succeeds() {
    let topo = Topology::new().await;
    let rules = format!(
        "  - IP-CIDR,{DOH_IP}/32,节点选择\n  - IP-CIDR,{APP_IP}/32,节点选择\n  - MATCH,REJECT\n"
    );
    let config = topo.yaml("rule", &rules);
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    let hk = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    assert!(hk.value > 0, "HK delay under explicit rule: {hk:?}");
    let lg = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    assert!(lg.value > 0, "加速节点 delay under explicit rule: {lg:?}");
    let doh_after_delay = topo.doh_hits.load(Ordering::SeqCst);
    assert!(doh_after_delay >= 1);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), 0);
    assert_eq!(
        dns_query_udp(topo.dns_listen, "app.test").await.unwrap(),
        APP_IP.octets()
    );
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_after_delay);
    assert!(topo.vless_doh_conns.load(Ordering::SeqCst) >= 1);
    let mut stream = socks_connect(rig.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port()))
        .await
        .unwrap();
    round_trip(&mut stream).await;
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_global_mode_cold_start_succeeds() {
    let topo = Topology::new().await;
    let config = topo.yaml("global", "  - MATCH,DIRECT\n");
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("GLOBAL".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    let hk = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    assert!(hk.value > 0, "HK delay in global mode: {hk:?}");
    let lg = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    assert!(lg.value > 0, "加速节点 delay in global mode: {lg:?}");
    let doh_after_delay = topo.doh_hits.load(Ordering::SeqCst);
    assert!(doh_after_delay >= 1);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), 0);
    assert_eq!(
        dns_query_udp(topo.dns_listen, "app.test").await.unwrap(),
        APP_IP.octets()
    );
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_after_delay);
    assert!(topo.vless_doh_conns.load(Ordering::SeqCst) >= 1);
    let mut stream = socks_connect(rig.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port()))
        .await
        .unwrap();
    round_trip(&mut stream).await;
    rig.engine.shutdown().await;
}

async fn socks5_udp_relay(mixed_port: u16) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port))
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    let relay = SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    (control, relay)
}

async fn socks5_udp_send(
    sock: &UdpSocket,
    relay: SocketAddr,
    host: Option<&str>,
    ip: Ipv4Addr,
    port: u16,
    msg: &[u8],
) {
    let mut pkt = vec![0, 0, 0];
    match host {
        Some(name) => {
            pkt.push(3);
            pkt.push(u8::try_from(name.len()).unwrap());
            pkt.extend_from_slice(name.as_bytes());
        }
        None => {
            pkt.push(1);
            pkt.extend_from_slice(&ip.octets());
        }
    }
    pkt.extend_from_slice(&port.to_be_bytes());
    pkt.extend_from_slice(msg);
    sock.send_to(&pkt, relay).await.unwrap();
}

async fn socks5_udp_recv_set(sock: &UdpSocket, expected: &[&[u8]]) {
    let mut remaining: Vec<&[u8]> = expected.to_vec();
    let mut buf = [0u8; 2048];
    while !remaining.is_empty() {
        let (len, _) = timeout(PATIENCE, sock.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("UDP echo timed out; remaining={remaining:?}"))
            .unwrap();
        let pos = remaining
            .iter()
            .position(|msg| len >= msg.len() && &buf[len - msg.len()..len] == *msg)
            .unwrap_or_else(|| {
                panic!(
                    "unexpected UDP reply {:?}; remaining={remaining:?}",
                    &buf[..len]
                )
            });
        remaining.swap_remove(pos);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_udp_and_direct_udp_with_reset_network() {
    let topo = Topology::new().await;
    let rules = format!(
        "  - DST-PORT,{},加速节点\n  - MATCH,节点选择\n",
        topo.udp_echo_2.port()
    );
    let config = topo.yaml("rule", &rules);
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    // Cold restart before UDP checks.
    rig.engine.stop_listeners().await;
    rig.engine.network_changed();
    rig.engine.start_listeners().await;

    let doh_before = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_doh_before = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_doh_before = topo.vless_doh_conns.load(Ordering::SeqCst);
    let (_lg_ctrl, lg_relay) = socks5_udp_relay(rig.mixed).await;
    let lg_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    // 1. Direct Leigod UDP alone with a dedicated domain via resolve_udp -> ViaLookup.
    socks5_udp_send(
        &lg_sock,
        lg_relay,
        Some("lg-only.test"),
        APP_IP,
        topo.udp_echo_2.port(),
        b"lg-dom",
    )
    .await;
    socks5_udp_recv_set(&lg_sock, &[b"lg-dom"]).await;
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_before);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_doh_before);
    assert_eq!(
        topo.vless_doh_conns.load(Ordering::SeqCst),
        vless_doh_before
    );
    let lg_pkts_before = topo.lg1_stats.udp_packets.load(Ordering::SeqCst);
    assert!(lg_pkts_before >= 1);
    assert_eq!(topo.vless_udp_frames.load(Ordering::SeqCst), 0);

    // 2. Chained HK UDP (domain + IP concurrently on one XUDP association).
    let (_hk_ctrl, hk_relay) = socks5_udp_relay(rig.mixed).await;
    let hk_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socks5_udp_send(
        &hk_sock,
        hk_relay,
        Some("app.test"),
        APP_IP,
        topo.udp_echo.port(),
        b"hk-dom",
    )
    .await;
    socks5_udp_send(
        &hk_sock,
        hk_relay,
        None,
        APP_IP,
        topo.udp_echo.port(),
        b"hk-ip",
    )
    .await;
    socks5_udp_recv_set(&hk_sock, &[b"hk-dom", b"hk-ip"]).await;
    let vless_frames_before = topo.vless_udp_frames.load(Ordering::SeqCst);
    assert!(vless_frames_before >= 2);
    let opened_before = topo.lg1_stats.udp_opened.load(Ordering::SeqCst);
    assert!(opened_before >= 1);

    // 3. reset_network() closes all old UDP sessions and rebuilds cleanly on the next datagram.
    rig.engine.reset_network();
    assert!(
        eventually(|| topo.lg1_stats.udp_closed.load(Ordering::SeqCst) >= opened_before).await,
        "reset_network did not close all old Leigod UDP control sessions"
    );
    socks5_udp_send(
        &hk_sock,
        hk_relay,
        Some("app.test"),
        APP_IP,
        topo.udp_echo.port(),
        b"hk-after",
    )
    .await;
    socks5_udp_send(
        &lg_sock,
        lg_relay,
        Some("lg-only.test"),
        APP_IP,
        topo.udp_echo_2.port(),
        b"lg-after",
    )
    .await;
    tokio::join!(
        socks5_udp_recv_set(&hk_sock, &[b"hk-after"]),
        socks5_udp_recv_set(&lg_sock, &[b"lg-after"]),
    );
    assert!(topo.lg1_stats.udp_opened.load(Ordering::SeqCst) > opened_before);
    assert!(topo.lg1_stats.udp_packets.load(Ordering::SeqCst) > lg_pkts_before);
    assert!(topo.vless_udp_frames.load(Ordering::SeqCst) > vless_frames_before);
    assert!(
        lock(&rig.events.seen)
            .iter()
            .all(|ev| !matches!(ev, CoreEvent::DialerLoop(_))),
        "unexpected DialerLoop event: {:?}",
        lock(&rig.events.seen)
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_chain_module1_dns_extensions_cold_start() {
    let topo = Topology::new().await;
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "HK".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);

    // A. prefer-h3: true with implicit DoH.
    let doh_before = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_before = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_before = topo.vless_doh_conns.load(Ordering::SeqCst);
    let dns = format!(
        "  prefer-h3: true
  default-nameserver:
    - udp://{b}
  proxy-server-nameserver:
    - udp://{b}
  nameserver:
    - https://doh.test:{p}/dns-query
",
        b = topo.bootstrap,
        p = topo.doh_port
    );
    let rig = Rig::new();
    rig.apply_with(
        &topo.yaml_with_dns("rule", &topo.cert_pem, &dns, "  - MATCH,节点选择\n"),
        selected.clone(),
    )
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let hk = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    let lg = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    assert!(hk.value > 0, "prefer-h3 HK: {hk:?}");
    assert!(lg.value > 0, "prefer-h3 LG: {lg:?}");
    let doh_mid = topo.doh_hits.load(Ordering::SeqCst);
    assert!(doh_mid > doh_before);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_before);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), vless_before);
    assert_eq!(
        dns_query_udp(topo.dns_listen, "app.test").await.unwrap(),
        APP_IP.octets()
    );
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_mid);
    assert!(topo.vless_doh_conns.load(Ordering::SeqCst) > vless_before);
    rig.engine.shutdown().await;

    // B. Implicit fallback DoH triggered by fallback-filter.ipcidr.
    // Main DoH maps fb-only.test to 198.51.100.200 (unrouted); only fallback DoH maps it to APP_IP.
    let fb_answers = HashMap::from([
        ("hk.node.test".to_string(), HK_IP),
        ("app.test".to_string(), APP_IP),
        ("fb-only.test".to_string(), APP_IP),
    ]);
    let (fb_port, fb_cert, fb_hits) = h2_doh_server("fb.test", fb_answers).await;
    let fb_bootstrap = udp_nameserver(HashMap::from([
        ("doh.test".to_string(), DOH_IP),
        ("fb.test".to_string(), DOH_IP),
    ]))
    .await;
    let fb_vless_routes = Arc::new(HashMap::from([
        ((APP_IP, topo.echo.port()), topo.echo.port()),
        ((APP_IP, topo.http_204), topo.http_204),
        ((DOH_IP, topo.doh_port), topo.doh_port),
        ((DOH_IP, fb_port), fb_port),
    ]));
    let fb_udp_routes = Arc::new(HashMap::new());
    let fb_vless_doh_conns = Arc::new(AtomicUsize::new(0));
    let fb_vless_port = mock_vless(
        fb_vless_routes,
        Arc::clone(&fb_udp_routes),
        (DOH_IP, fb_port),
        Arc::clone(&fb_vless_doh_conns),
        Arc::new(AtomicUsize::new(0)),
    )
    .await;
    let fb_lg_routes = Arc::new(HashMap::from([
        ((DOH_IP, topo.doh_port), topo.doh_port),
        ((DOH_IP, fb_port), fb_port),
        ((HK_IP, fb_vless_port), fb_vless_port),
        ((APP_IP, topo.http_204), topo.http_204),
    ]));
    let fb_lg_stats = Arc::new(LeigodStats::default());
    let fb_lg_port = mock_leigod(
        fb_lg_routes,
        fb_udp_routes,
        Arc::new(AtomicBool::new(false)),
        (DOH_IP, fb_port),
        Arc::clone(&fb_lg_stats),
    )
    .await;
    let fb_certs = format!("{}\n{}", topo.cert_pem, fb_cert);
    let cert_lines: String = fb_certs.lines().map(|l| format!("      {l}\n")).collect();
    let fb_dns_listen = port_to_bind_later();
    let fb_yaml = format!(
        "mode: rule
tls:
  custom-certificates:
    - |
{cert_lines}dns:
  enable: true
  listen: 127.0.0.1:{fb_dns_listen}
  enhanced-mode: redir-host
  respect-rules: true
  default-nameserver:
    - udp://{fb_bootstrap}
  proxy-server-nameserver:
    - udp://{fb_bootstrap}
  nameserver:
    - https://doh.test:{dp}/dns-query
  fallback:
    - https://fb.test:{fb_port}/dns-query
  fallback-filter:
    geoip: false
    ipcidr:
      - 198.51.100.0/24
proxies:
  - {{name: LG-1, type: leigod, server: 127.0.0.1, port: {fb_lg_port}, username: {LG_USER}, password: {LG_PASS}}}
  - {{name: HK, type: vless, server: hk.node.test, port: {fb_vless_port}, uuid: {VLESS_UUID}, dialer-proxy: 加速节点}}
proxy-groups:
  - {{name: 加速节点, type: select, proxies: [LG-1]}}
  - {{name: 节点选择, type: select, proxies: [DIRECT, 加速节点, HK]}}
rules:
  - MATCH,节点选择
",
        dp = topo.doh_port
    );
    let rig = Rig::new();
    rig.apply_with(&fb_yaml, selected.clone()).await.unwrap();
    rig.engine.start_listeners().await;
    let fb_url = format!("http://fb-only.test:{}/generate_204", topo.http_204);
    let lg_fb = rig.engine.test_delay("加速节点", &fb_url, 3000).await;
    assert!(lg_fb.value > 0, "fallback LG fb-only.test: {lg_fb:?}");
    let hk = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    assert!(hk.value > 0, "fallback HK: {hk:?}");
    assert!(fb_hits.load(Ordering::SeqCst) >= 1);
    assert!(fb_lg_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(fb_vless_doh_conns.load(Ordering::SeqCst), 0);
    rig.engine.shutdown().await;

    // C. Implicit nameserver-policy activates ViaLookup even with non-eligible main nameserver.
    let doh_before = topo.doh_hits.load(Ordering::SeqCst);
    let lg1_before = topo.lg1_stats.doh_conns.load(Ordering::SeqCst);
    let vless_before = topo.vless_doh_conns.load(Ordering::SeqCst);
    let dns = format!(
        "  default-nameserver:
    - udp://{b}
  proxy-server-nameserver:
    - udp://{b}
  nameserver:
    - tcp://127.0.0.1:1
  nameserver-policy:
    '+.policy.test': 'https://doh.test:{p}/dns-query'
",
        b = topo.bootstrap,
        p = topo.doh_port
    );
    let rig = Rig::new();
    rig.apply_with(
        &topo.yaml_with_dns("rule", &topo.cert_pem, &dns, "  - MATCH,节点选择\n"),
        selected.clone(),
    )
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let policy_url = format!("http://item.policy.test:{}/generate_204", topo.http_204);
    let lg = rig.engine.test_delay("加速节点", &policy_url, 3000).await;
    assert!(lg.value > 0, "implicit policy LG: {lg:?}");
    assert!(topo.doh_hits.load(Ordering::SeqCst) > doh_before);
    assert!(topo.lg1_stats.doh_conns.load(Ordering::SeqCst) > lg1_before);
    assert_eq!(topo.vless_doh_conns.load(Ordering::SeqCst), vless_before);
    rig.engine.shutdown().await;

    // D. Implicit DoT (tls://dot.test:<port>) in cold start with 节点选择 = HK.
    let dot_answers = HashMap::from([
        ("hk.node.test".to_string(), HK_IP),
        ("app.test".to_string(), APP_IP),
    ]);
    let (dot_port, dot_cert, dot_hits) = dot_server("dot.test", dot_answers).await;
    let dot_bootstrap = udp_nameserver(HashMap::from([("dot.test".to_string(), DOH_IP)])).await;
    let dot_vless_routes = Arc::new(HashMap::from([
        ((APP_IP, topo.echo.port()), topo.echo.port()),
        ((APP_IP, topo.http_204), topo.http_204),
        ((DOH_IP, dot_port), dot_port),
    ]));
    let dot_vless_conns = Arc::new(AtomicUsize::new(0));
    let dot_vless_port = mock_vless(
        dot_vless_routes,
        Arc::new(HashMap::new()),
        (DOH_IP, dot_port),
        Arc::clone(&dot_vless_conns),
        Arc::new(AtomicUsize::new(0)),
    )
    .await;
    let dot_lg_routes = Arc::new(HashMap::from([
        ((DOH_IP, dot_port), dot_port),
        ((HK_IP, dot_vless_port), dot_vless_port),
        ((APP_IP, topo.http_204), topo.http_204),
        ((APP_IP, topo.echo.port()), topo.echo.port()),
    ]));
    let dot_lg_stats = Arc::new(LeigodStats::default());
    let dot_lg_port = mock_leigod(
        dot_lg_routes,
        Arc::new(HashMap::new()),
        Arc::new(AtomicBool::new(false)),
        (DOH_IP, dot_port),
        Arc::clone(&dot_lg_stats),
    )
    .await;
    let cert_lines: String = dot_cert.lines().map(|l| format!("      {l}\n")).collect();
    let dot_dns_listen = port_to_bind_later();
    let dot_yaml = format!(
        "mode: rule
tls:
  custom-certificates:
    - |
{cert_lines}dns:
  enable: true
  listen: 127.0.0.1:{dot_dns_listen}
  enhanced-mode: redir-host
  respect-rules: true
  default-nameserver:
    - udp://{dot_bootstrap}
  proxy-server-nameserver:
    - udp://{dot_bootstrap}
  nameserver:
    - tls://dot.test:{dot_port}
proxies:
  - {{name: LG-1, type: leigod, server: 127.0.0.1, port: {dot_lg_port}, username: {LG_USER}, password: {LG_PASS}}}
  - {{name: HK, type: vless, server: hk.node.test, port: {dot_vless_port}, uuid: {VLESS_UUID}, dialer-proxy: 加速节点}}
proxy-groups:
  - {{name: 加速节点, type: select, proxies: [LG-1]}}
  - {{name: 节点选择, type: select, proxies: [DIRECT, 加速节点, HK]}}
rules:
  - MATCH,节点选择
"
    );
    let rig = Rig::new();
    rig.apply_with(&dot_yaml, selected).await.unwrap();
    rig.engine.start_listeners().await;
    let hk = rig.engine.test_delay("HK", &topo.probe_url(), 3000).await;
    let lg = rig
        .engine
        .test_delay("加速节点", &topo.probe_url(), 3000)
        .await;
    assert!(hk.value > 0, "DoT HK: {hk:?}");
    assert!(lg.value > 0, "DoT LG: {lg:?}");
    let hits_mid = dot_hits.load(Ordering::SeqCst);
    assert!(hits_mid >= 1);
    assert!(dot_lg_stats.doh_conns.load(Ordering::SeqCst) >= 1);
    assert_eq!(dot_vless_conns.load(Ordering::SeqCst), 0);
    assert_eq!(
        dns_query_udp(dot_dns_listen, "app.test").await.unwrap(),
        APP_IP.octets()
    );
    assert!(dot_hits.load(Ordering::SeqCst) > hits_mid);
    assert!(dot_vless_conns.load(Ordering::SeqCst) >= 1);
    let mut stream = socks_connect(rig.mixed, SocketAddr::new(APP_IP.into(), topo.echo.port()))
        .await
        .unwrap();
    round_trip(&mut stream).await;
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leigod_udp_control_eof_retires_the_session_without_a_send() {
    let topo = Topology::new().await;
    let rules = format!(
        "  - DST-PORT,{},加速节点\n  - MATCH,节点选择\n",
        topo.udp_echo_2.port()
    );
    let config = topo.yaml("rule", &rules);
    let rig = Rig::new();
    let selected = BTreeMap::from([
        ("节点选择".to_string(), "DIRECT".to_string()),
        ("加速节点".to_string(), "LG-1".to_string()),
    ]);
    rig.apply_with(&config, selected).await.unwrap();
    rig.engine.start_listeners().await;

    let (_ctrl, relay) = socks5_udp_relay(rig.mixed).await;
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socks5_udp_send(
        &sock,
        relay,
        Some("lg-only.test"),
        APP_IP,
        topo.udp_echo_2.port(),
        b"before",
    )
    .await;
    socks5_udp_recv_set(&sock, &[b"before"]).await;
    let udp_connections = || {
        rig.engine
            .connections()
            .iter()
            .filter(|record| {
                record.meta.network == concord_common::Network::Udp
                    && record.meta.dst_port == topo.udp_echo_2.port()
            })
            .count()
    };
    assert!(eventually(|| udp_connections() >= 1).await);
    topo.lg1_stats.udp_close.notify_one();
    assert!(
        eventually(|| udp_connections() == 0).await,
        "the UDP association stayed after the Leigod control connection closed"
    );
    socks5_udp_send(
        &sock,
        relay,
        Some("lg-only.test"),
        APP_IP,
        topo.udp_echo_2.port(),
        b"after",
    )
    .await;
    socks5_udp_recv_set(&sock, &[b"after"]).await;
    rig.engine.shutdown().await;
}
