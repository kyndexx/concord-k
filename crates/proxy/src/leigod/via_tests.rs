#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    reason = "loopback TLS DoH servers and synthetic leaf routing tests"
)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_common::outbound::DnsLeaf;
use concord_common::scripts::ScriptSlot;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps, NullSink,
    PacketSession,
};
use concord_config::dns::{DnsConfig, parse_upstream};
use concord_config::hosts::HostsConfig;
use concord_dns::{
    NoRules, Resolver, ResolverDeps, UpstreamDialer, UpstreamLookup, UpstreamTunnel,
};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use concord_tls::TrustStore;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

use super::*;

const USER: &str = "tester";
const PASS: &str = "0123456789abcdef";

fn up(text: &str) -> concord_config::dns::Upstream {
    parse_upstream(text).unwrap()
}

fn leaf(name: &str, addr: &str) -> DnsLeaf {
    DnsLeaf {
        name: Arc::from(name),
        addr: Arc::from(addr),
    }
}

fn dial_cx(env: &DialEnv) -> DialCx<'_> {
    DialCx::new(env, Initiator::Direct, None)
}

type DohHandler = Arc<dyn Fn(&Message) -> Option<Message> + Send + Sync>;

fn answer_with(ip: Ipv4Addr) -> DohHandler {
    Arc::new(move |req| {
        let query = req.queries.first()?;
        let mut resp = Message::response(req.metadata.id, hickory_proto::op::OpCode::Query);
        resp.metadata.message_type = MessageType::Response;
        resp.metadata.response_code = ResponseCode::NoError;
        resp.metadata.recursion_available = true;
        resp.add_query(query.clone());
        if query.query_type == RecordType::A {
            resp.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A(ip)),
            ));
        }
        Some(resp)
    })
}

struct DohTls {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn serve_doh(
    name: &'static str,
    handler: DohHandler,
) -> (DohTls, rustls::pki_types::CertificateDer<'static>) {
    let made = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, handler, counter) =
                (acceptor.clone(), Arc::clone(&handler), Arc::clone(&counter));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
                    let Ok(n) = tls.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let text = String::from_utf8_lossy(&buf);
                let first = text.lines().next().unwrap_or_default();
                let encoded = first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|path| path.split_once("dns="))
                    .map(|(_, value)| value.split('&').next().unwrap_or(value))
                    .unwrap_or_default();
                let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
                    return;
                };
                let Ok(req) = Message::from_vec(&bytes) else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let Some(resp) = handler(&req) else {
                    return;
                };
                let body = resp.to_vec().unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (DohTls { addr, hits }, cert)
}

struct MapDialer {
    routes: HashMap<&'static str, SocketAddr>,
    hits: Mutex<Vec<(String, Address)>>,
}

impl MapDialer {
    fn new(routes: HashMap<&'static str, SocketAddr>) -> Arc<Self> {
        Arc::new(MapDialer {
            routes,
            hits: Mutex::new(Vec::new()),
        })
    }

    fn hits(&self) -> Vec<(String, Address)> {
        self.hits.lock().unwrap().clone()
    }
}

impl UpstreamTunnel for MapDialer {
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer> {
        self
    }
}

#[async_trait]
impl UpstreamDialer for MapDialer {
    fn knows(&self, via: &str) -> bool {
        via == "lg" || via == "lg2" || via == "RULES" || via == "DIRECT"
    }

    async fn connect(
        &self,
        via: &str,
        target: &Address,
        _lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        self.hits
            .lock()
            .unwrap()
            .push((via.to_string(), target.clone()));
        if !(via == "lg" || via == "lg2") {
            return Err(io::Error::other("direct/rules path blocked"));
        }
        let host = target
            .domain()
            .ok_or_else(|| io::Error::other(format!("no route for {target}")))?;
        let addr = *self
            .routes
            .get(host)
            .ok_or_else(|| io::Error::other(format!("no route for {target}")))?;
        Ok(Box::new(TcpStream::connect(addr).await?))
    }

    async fn bind_udp(&self, _via: &str, _target: &Address) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other("no udp"))
    }
}

fn resolver_with(
    config: &DnsConfig,
    trust: Arc<TrustStore>,
    dialer: Arc<MapDialer>,
) -> Arc<Resolver> {
    let platform: Arc<NativePlatform> = Arc::new(NativePlatform::new());
    let weak: Weak<dyn UpstreamTunnel> = Arc::downgrade(&dialer) as Weak<dyn UpstreamTunnel>;
    Resolver::new(
        config,
        &HostsConfig::default(),
        ResolverDeps {
            sockets: Arc::new(Sockets::new(platform.clone())),
            trust,
            events: Arc::new(NullSink),
            platform,
            rules: Arc::new(NoRules),
            dialer: weak.clone(),
            sock_opts: Default::default(),
            ipv6: true,
            store_fake_ip: false,
            tasks: crate::testing::test_tasks(),
            scripts: Arc::new(ScriptSlot::default()),
            mesh: None,
            own_dialer: weak,
        },
    )
    .unwrap()
}

async fn via_lookup(resolver: &Resolver, host: &str, leaf: &DnsLeaf) -> io::Result<Vec<IpAddr>> {
    resolver
        .lookup_via(host, IpVersion::Ipv4, Initiator::Other, leaf)
        .await
        .map(|found| found.v4)
}

fn doh_config(urls: &[String]) -> DnsConfig {
    DnsConfig {
        enable: true,
        respect_rules: true,
        nameserver: urls.iter().map(|url| up(url)).collect(),
        default_nameserver: vec![up("udp://127.0.0.1:53")],
        proxy_server_nameserver: vec![up("udp://127.0.0.1:53")],
        ipv6: false,
        ..DnsConfig::default()
    }
}

#[tokio::test]
async fn two_providers_single_combo_and_one_dead_are_independent_through_the_leaf() {
    let (cf, cf_cert) = serve_doh("cf.test", answer_with(Ipv4Addr::new(198, 51, 100, 1))).await;
    let (google, google_cert) =
        serve_doh("google.test", answer_with(Ipv4Addr::new(198, 51, 100, 2))).await;
    let trust = TrustStore::new(&[], vec![cf_cert.clone(), google_cert]);
    let routes = HashMap::from([("cf.test", cf.addr), ("google.test", google.addr)]);
    let dialer = MapDialer::new(routes);
    let url = |host: &str, port: u16| format!("https://{host}:{port}/dns-query");
    let leaf_ref = leaf("lg", "lg.test:443");

    let cf_url = url("cf.test", cf.addr.port());
    let google_url = url("google.test", google.addr.port());

    // Cloudflare alone.
    cf.hits.store(0, Ordering::SeqCst);
    google.hits.store(0, Ordering::SeqCst);
    let resolver = resolver_with(
        &doh_config(std::slice::from_ref(&cf_url)),
        trust.clone(),
        dialer.clone(),
    );
    assert_eq!(
        via_lookup(&resolver, "cf.only.test", &leaf_ref)
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
    );
    assert_eq!(
        (
            cf.hits.load(Ordering::SeqCst),
            google.hits.load(Ordering::SeqCst)
        ),
        (1, 0)
    );

    // Google alone.
    cf.hits.store(0, Ordering::SeqCst);
    google.hits.store(0, Ordering::SeqCst);
    let resolver = resolver_with(
        &doh_config(std::slice::from_ref(&google_url)),
        trust.clone(),
        dialer.clone(),
    );
    assert_eq!(
        via_lookup(&resolver, "google.only.test", &leaf_ref)
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]
    );
    assert_eq!(
        (
            cf.hits.load(Ordering::SeqCst),
            google.hits.load(Ordering::SeqCst)
        ),
        (0, 1)
    );

    // Both together.
    cf.hits.store(0, Ordering::SeqCst);
    google.hits.store(0, Ordering::SeqCst);
    let resolver = resolver_with(
        &doh_config(&[cf_url.clone(), google_url.clone()]),
        trust.clone(),
        dialer.clone(),
    );
    let answer = via_lookup(&resolver, "both.test", &leaf_ref).await.unwrap();
    assert!(
        answer == vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
            || answer == vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))],
        "{answer:?}"
    );
    assert!(cf.hits.load(Ordering::SeqCst) >= 1);
    assert!(google.hits.load(Ordering::SeqCst) >= 1);

    // Google alone dead: must fail independently; Cloudflare alone and the combo still pass.
    let (dead, dead_cert) = serve_doh("dead.test", Arc::new(|_| None)).await;
    let trust = TrustStore::new(&[], vec![cf_cert, dead_cert]);
    let routes = HashMap::from([("cf.test", cf.addr), ("dead.test", dead.addr)]);
    let dialer = MapDialer::new(routes);
    let dead_url = url("dead.test", dead.addr.port());
    let resolver = resolver_with(
        &doh_config(std::slice::from_ref(&dead_url)),
        trust.clone(),
        dialer.clone(),
    );
    assert!(
        via_lookup(&resolver, "dead.only.test", &leaf_ref)
            .await
            .is_err()
    );
    assert!(dead.hits.load(Ordering::SeqCst) >= 1);
    let resolver = resolver_with(
        &doh_config(std::slice::from_ref(&cf_url)),
        trust.clone(),
        dialer.clone(),
    );
    assert_eq!(
        via_lookup(&resolver, "cf.still.test", &leaf_ref)
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
    );
    let resolver = resolver_with(&doh_config(&[cf_url, dead_url]), trust, dialer.clone());
    assert_eq!(
        via_lookup(&resolver, "combo.dead.test", &leaf_ref)
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
    );
    assert!(
        dialer.hits().iter().all(|(via, _)| via == "lg"),
        "{:?}",
        dialer.hits()
    );
}

#[tokio::test]
async fn tls_hostname_is_verified_and_wrong_certificate_fails_without_fallback() {
    let (good, good_cert) = serve_doh("cf.test", answer_with(Ipv4Addr::new(198, 51, 100, 3))).await;
    let (wrong, wrong_cert) =
        serve_doh("wrong.test", answer_with(Ipv4Addr::new(198, 51, 100, 4))).await;
    // Both roots are trusted, but wrong.test is not a name cf.test is valid for.
    let trust = TrustStore::new(&[], vec![good_cert, wrong_cert]);
    let dialer = MapDialer::new(HashMap::from([("cf.test", wrong.addr)]));
    let url = format!("https://cf.test:{}/dns-query", wrong.addr.port());
    let resolver = resolver_with(&doh_config(&[url]), trust.clone(), dialer.clone());
    let err = via_lookup(&resolver, "wrong.cert.test", &leaf("lg", "lg.test:443"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("certificate")
            || err.to_string().to_lowercase().contains("cert")
            || err.to_string().contains("handshake"),
        "{err}"
    );
    assert_eq!(wrong.hits.load(Ordering::SeqCst), 0);

    // The correctly named endpoint still verifies with the same trust store.
    let dialer = MapDialer::new(HashMap::from([("cf.test", good.addr)]));
    let url = format!("https://cf.test:{}/dns-query", good.addr.port());
    let resolver = resolver_with(&doh_config(&[url]), trust, dialer.clone());
    assert_eq!(
        via_lookup(&resolver, "good.cert.test", &leaf("lg", "lg.test:443"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))]
    );
    assert_eq!(good.hits.load(Ordering::SeqCst), 1);
}

async fn serve_dot(
    name: &'static str,
    handler: DohHandler,
) -> (DohTls, rustls::pki_types::CertificateDer<'static>) {
    let made = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, handler, counter) =
                (acceptor.clone(), Arc::clone(&handler), Arc::clone(&counter));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(len) = tls.read_u16().await {
                    let mut buf = vec![0u8; usize::from(len)];
                    if tls.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let Ok(req) = Message::from_vec(&buf) else {
                        break;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let Some(resp) = handler(&req) else {
                        break;
                    };
                    let body = resp.to_vec().unwrap();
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
    (DohTls { addr, hits }, cert)
}

#[tokio::test]
async fn dot_tls_hostname_is_verified_and_wrong_certificate_fails_without_fallback() {
    let (good, good_cert) =
        serve_dot("dot.test", answer_with(Ipv4Addr::new(198, 51, 100, 13))).await;
    let (wrong, wrong_cert) =
        serve_dot("wrong.test", answer_with(Ipv4Addr::new(198, 51, 100, 14))).await;
    let trust = TrustStore::new(&[], vec![good_cert, wrong_cert]);
    let dialer = MapDialer::new(HashMap::from([("dot.test", wrong.addr)]));
    let url = format!("tls://dot.test:{}", wrong.addr.port());
    let resolver = resolver_with(&doh_config(&[url]), trust.clone(), dialer.clone());
    let err = via_lookup(&resolver, "wrong.dot.test", &leaf("lg", "lg.test:443"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("certificate")
            || err.to_string().to_lowercase().contains("cert")
            || err.to_string().contains("handshake"),
        "{err}"
    );
    assert_eq!(wrong.hits.load(Ordering::SeqCst), 0);

    let dialer = MapDialer::new(HashMap::from([("dot.test", good.addr)]));
    let url = format!("tls://dot.test:{}", good.addr.port());
    let resolver = resolver_with(&doh_config(&[url]), trust, dialer.clone());
    assert_eq!(
        via_lookup(&resolver, "good.dot.test", &leaf("lg", "lg.test:443"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13))]
    );
    assert_eq!(good.hits.load(Ordering::SeqCst), 1);
    assert!(dialer.hits().iter().all(|(via, _)| via == "lg"));
}

struct RecordingResolver {
    via_calls: Mutex<Vec<(String, Initiator, IpVersion, DnsLeaf)>>,
    lookup_calls: Mutex<Vec<(String, Initiator, IpVersion)>>,
    ip: Ipv4Addr,
    server_ip: Ipv4Addr,
}

#[async_trait]
impl HostResolver for RecordingResolver {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        self.lookup_calls
            .lock()
            .unwrap()
            .push((host.to_string(), initiator, version));
        let mut found = LookupIps::default();
        if host == "node.test" || host == "localhost" {
            found.v4.push(IpAddr::V4(self.server_ip));
        }
        if found.is_empty() {
            return Err(io::Error::other(format!("no direct lookup of {host}")));
        }
        Ok(found)
    }

    async fn lookup_via(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
        leaf: &DnsLeaf,
    ) -> io::Result<LookupIps> {
        self.via_calls
            .lock()
            .unwrap()
            .push((host.to_string(), initiator, version, leaf.clone()));
        let mut found = LookupIps::default();
        found.v4.push(IpAddr::V4(self.ip));
        Ok(found)
    }
}

#[tokio::test]
async fn leigod_resolves_targets_through_leaf_and_keeps_server_proxy_dns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 41];
        control.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf[32], 0x01);
        assert_eq!(&buf[35..41], &[203, 0, 113, 55, 0x01, 0xbb]);
        let reply = {
            let mut wire = vec![0x05, 0x02, 0x01, 0x00];
            for byte in [0x05, 0u8, 0x00, 0x01] {
                wire.push(byte ^ 0x01);
            }
            for byte in [198u8, 51, 100, 7, 0x1f, 0x90] {
                wire.push(byte ^ 0x01);
            }
            wire
        };
        control.write_all(&reply).await.unwrap();
        let mut rest = [0u8; 8];
        let _ = control.read(&mut rest).await;
    });
    let resolver = Arc::new(RecordingResolver {
        via_calls: Mutex::new(Vec::new()),
        lookup_calls: Mutex::new(Vec::new()),
        ip: Ipv4Addr::new(203, 0, 113, 55),
        server_ip: Ipv4Addr::LOCALHOST,
    });
    let env = DialEnv {
        resolver: resolver.clone(),
        ..crate::testing::test_env()
    };
    let cx = dial_cx(&env);
    let node = json!({
        "name": "lg", "type": "leigod", "server": "node.test", "port": port,
        "username": USER, "password": PASS, "udp": true,
    });
    let outbound = crate::testing::outbound(&node);
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        outbound.connect(&cx, &Address::new("target.test", 443)),
    )
    .await
    .expect("connect timed out")
    .unwrap();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("mock server did not close")
        .unwrap();

    {
        let via = resolver.via_calls.lock().unwrap();
        assert_eq!(via.len(), 1, "{via:?}");
        assert_eq!(via[0].0, "target.test");
        assert_eq!(via[0].1, Initiator::Direct);
        assert_eq!(via[0].2, IpVersion::Ipv4);
        assert_eq!(&*via[0].3.name, "lg");
        assert_eq!(&*via[0].3.addr, format!("node.test:{port}").as_str());
    }
    {
        let lookup = resolver.lookup_calls.lock().unwrap();
        assert!(
            lookup
                .iter()
                .any(|(host, initiator, _)| host == "node.test" && *initiator == Initiator::Proxy),
            "{lookup:?}"
        );
        assert!(
            lookup.iter().all(|(host, _, _)| host != "target.test"),
            "target used ordinary lookup: {lookup:?}"
        );
    }

    // UDP target resolution goes through resolve_udp/lookup_via, not the ordinary lookup.
    let resolved = outbound
        .resolve_udp(&cx, "udp.target.test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.addr, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)));
    {
        let via = resolver.via_calls.lock().unwrap();
        assert!(
            via.iter()
                .any(|(host, _, version, leaf)| host == "udp.target.test"
                    && *version == IpVersion::Ipv4
                    && &*leaf.name == "lg"),
            "{via:?}"
        );
    }
}

#[tokio::test]
async fn leigod_udp_associate_resolves_domain_hint_through_leaf() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 41];
        control.read_exact(&mut req).await.unwrap();
        let mut wire = vec![0x05, 0x02, 0x01, 0x00];
        for byte in [0x05, 0u8, 0x00, 0x01] {
            wire.push(byte ^ 0x01);
        }
        for byte in [
            0x11u8,
            0x22,
            0x33,
            0x44,
            (udp_port >> 8) as u8,
            udp_port as u8,
        ] {
            wire.push(byte ^ 0x01);
        }
        control.write_all(&wire).await.unwrap();
        let mut sink = [0u8; 8];
        let _ = control.read(&mut sink).await;
        let _ = udp;
    });
    let resolver = Arc::new(RecordingResolver {
        via_calls: Mutex::new(Vec::new()),
        lookup_calls: Mutex::new(Vec::new()),
        ip: Ipv4Addr::new(203, 0, 113, 55),
        server_ip: Ipv4Addr::LOCALHOST,
    });
    let env = DialEnv {
        resolver: resolver.clone(),
        ..crate::testing::test_env()
    };
    let cx = dial_cx(&env);
    let node = json!({
        "name": "lg", "type": "leigod", "server": "127.0.0.1", "port": port,
        "username": USER, "password": PASS, "udp": true,
    });
    let outbound = crate::testing::outbound(&node);
    let session = outbound
        .associate(&cx, &Address::new("hint.test", 5301))
        .await
        .unwrap();
    session.close();
    server.await.unwrap();
    let via = resolver.via_calls.lock().unwrap();
    assert!(
        via.iter()
            .any(|(host, _, version, leaf)| host == "hint.test"
                && *version == IpVersion::Ipv4
                && &*leaf.name == "lg"),
        "{via:?}"
    );
    assert!(
        resolver
            .lookup_calls
            .lock()
            .unwrap()
            .iter()
            .all(|(host, initiator, _)| host != "hint.test" || *initiator == Initiator::Proxy),
        "hint used ordinary lookup"
    );
}
