#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "loopback TLS DoH servers and synthetic leaf dialers"
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_common::outbound::DnsLeaf;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, HostResolver, Initiator, IpVersion};
use hickory_proto::op::Message;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

use super::lookup_v4;
use super::support::*;
use crate::{UpstreamDialer, UpstreamTunnel};

struct TlsDoh {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn serve_doh_tls(handler: Handler) -> TlsDoh {
    let (mut tls, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, handler, counter) =
                (acceptor.clone(), Arc::clone(&handler), Arc::clone(&counter));
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let handler = Arc::clone(&handler);
                        let counter = Arc::clone(&counter);
                        async move {
                            let encoded = req
                                .uri()
                                .query()
                                .and_then(|query| {
                                    query.split('&').find_map(|part| part.strip_prefix("dns="))
                                })
                                .unwrap_or_default();
                            let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
                            let dns = Message::from_vec(&bytes).unwrap();
                            counter.fetch_add(1, Ordering::SeqCst);
                            let body = handler(&dns).unwrap().to_vec().unwrap();
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    TlsDoh { addr, hits }
}

type Gate = Option<(String, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>;

struct LeafDialer {
    server: SocketAddr,
    leaves: &'static [&'static str],
    hits: Mutex<Vec<(String, Address)>>,
    recurse: Mutex<Option<(String, Weak<crate::Resolver>)>>,
    gate: Mutex<Gate>,
}

impl LeafDialer {
    fn new(server: SocketAddr, leaves: &'static [&'static str]) -> Arc<Self> {
        Arc::new(LeafDialer {
            server,
            leaves,
            hits: Mutex::new(Vec::new()),
            recurse: Mutex::new(None),
            gate: Mutex::new(None),
        })
    }

    fn hits(&self) -> Vec<(String, Address)> {
        lock(&self.hits).clone()
    }

    fn gate(&self, name: &str) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock(&self.gate) = Some((name.to_string(), entered.clone(), release.clone()));
        (entered, release)
    }
}

impl UpstreamTunnel for LeafDialer {
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer> {
        self
    }
}

#[async_trait]
impl UpstreamDialer for LeafDialer {
    fn knows(&self, via: &str) -> bool {
        self.leaves.contains(&via) || via == "RULES" || via == "DIRECT" || via == "other"
    }

    async fn connect(
        &self,
        via: &str,
        target: &Address,
        _lookup: &dyn crate::UpstreamLookup,
    ) -> io::Result<BoxStream> {
        lock(&self.hits).push((via.to_string(), target.clone()));
        let recurse = lock(&self.recurse).clone();
        if let Some((name, resolver)) = recurse
            && name == via
        {
            let resolver = resolver.upgrade().unwrap();
            let leaf = DnsLeaf {
                name: Arc::from(via),
                addr: Arc::from("lg.test:443"),
            };
            let _ = resolver
                .lookup_via("nested.test", IpVersion::Ipv4, Initiator::Other, &leaf)
                .await?;
        }
        let gate = lock(&self.gate).take();
        if let Some((name, entered, release)) = gate
            && name == via
        {
            entered.notify_one();
            release.notified().await;
        }
        if !self.leaves.contains(&via) {
            return Err(io::Error::other(format!("direct path blocked for {via}")));
        }
        let stream = TcpStream::connect(self.server).await?;
        Ok(Box::new(stream))
    }

    async fn bind_udp(
        &self,
        via: &str,
        _target: &Address,
    ) -> io::Result<Arc<dyn concord_common::PacketSession>> {
        Err(io::Error::other(format!("no udp through {via}")))
    }
}

fn leaf(name: &str) -> DnsLeaf {
    DnsLeaf {
        name: Arc::from(name),
        addr: Arc::from(format!("{name}.test:443")),
    }
}

fn build_via(
    config: &concord_config::dns::DnsConfig,
    dialer: &Arc<LeafDialer>,
) -> Arc<crate::Resolver> {
    let sink = Arc::new(Sink::default());
    let mut deps = deps(&sink);
    let weak: Weak<dyn UpstreamTunnel> = Arc::downgrade(dialer) as Weak<dyn UpstreamTunnel>;
    deps.dialer = weak;
    crate::Resolver::new(config, &concord_config::hosts::HostsConfig::default(), deps).unwrap()
}

async fn via_v4(
    resolver: &Arc<crate::Resolver>,
    host: &str,
    leaf: &DnsLeaf,
) -> io::Result<Vec<IpAddr>> {
    resolver
        .lookup_via(host, IpVersion::Ipv4, Initiator::Other, leaf)
        .await
        .map(|found| found.v4)
}

#[tokio::test]
async fn implicit_main_doh_respect_rules_is_carried_by_the_asking_leaf() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 1))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(server.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);

    assert_eq!(
        via_v4(&resolver, "a.via.test", &leaf("lg")).await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
    );
    let hits = dialer.hits();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].0, "lg");
    assert_eq!(hits[0].1, Address::new("doh.test", server.addr.port()));
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);

    // The ordinary main resolver still follows respect-rules and is not carried by the leaf.
    let err = lookup_v4(&resolver, "a.via.test").await;
    // `lookup_v4` in support resolves Initiator::App -> main group via rules, blocked by the dialer.
    assert!(err.is_err());
    let hits = dialer.hits();
    assert_eq!(hits.last().unwrap().0, "RULES");
}

#[tokio::test]
async fn explicit_fragment_and_respect_rules_false_are_not_overridden() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 2))).await;
    let dialer = LeafDialer::new(server.addr, &["lg", "other"]);
    let direct_url = format!(
        "https://doh.test:{}/dns-query#DIRECT&skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[direct_url]);
    cfg.respect_rules = true;
    let resolver = build_via(&cfg, &dialer);
    let err = via_v4(&resolver, "explicit.via.test", &leaf("lg"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("direct path blocked"), "{err}");
    assert_eq!(dialer.hits().last().unwrap().0, "DIRECT");

    let rules_url = format!(
        "https://doh.test:{}/dns-query#RULES&skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[rules_url]);
    cfg.respect_rules = true;
    let resolver = build_via(&cfg, &dialer);
    let err = via_v4(&resolver, "explicit.rules.test", &leaf("lg"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("direct path blocked"), "{err}");
    assert_eq!(dialer.hits().last().unwrap().0, "RULES");

    let other_url = format!(
        "https://doh.test:{}/dns-query#other&skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[other_url]);
    cfg.respect_rules = true;
    let resolver = build_via(&cfg, &dialer);
    assert_eq!(
        via_v4(&resolver, "explicit.other.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
    );
    assert_eq!(dialer.hits().last().unwrap().0, "other");

    // respect-rules: false keeps the implicit DIRECT path (here reachable through a synthetic
    // bootstrap resolving the DoH host to the local TLS server).
    let bootstrap = serve_udp(answer_with(Ipv4Addr::LOCALHOST), Duration::ZERO).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = false;
    cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
    let resolver = build_via(&cfg, &dialer);
    let before = dialer.hits().len();
    assert_eq!(
        via_v4(&resolver, "direct.via.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
    );
    assert_eq!(dialer.hits().len(), before);
}

#[tokio::test]
async fn explicit_nameserver_policy_is_preserved() {
    let main = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 3))).await;
    let policy = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 4))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        main.addr.port()
    );
    let policy_url = format!(
        "https://policy.test:{}/dns-query#DIRECT&skip-cert-verify=true",
        policy.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    cfg.nameserver_policy = vec![concord_config::dns::PolicyEntry {
        key: concord_config::dns::PolicyKey::Domain("+.policy.test".into()),
        servers: vec![up(&policy_url)],
    }];
    let dialer = LeafDialer::new(main.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    let err = via_v4(&resolver, "name.policy.test", &leaf("lg"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("direct path blocked"), "{err}");
    let hits = dialer.hits();
    assert_eq!(hits.last().unwrap().0, "DIRECT");
    assert_eq!(policy.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn non_doh_h3_and_local_upstreams_are_not_carried_by_the_leaf() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 5))).await;
    let bootstrap = serve_udp(answer_with(Ipv4Addr::LOCALHOST), Duration::ZERO).await;
    let dialer = LeafDialer::new(server.addr, &["lg"]);
    let cases = [
        format!("tcp://127.0.0.1:{}", server.addr.port()),
        format!(
            "https://127.0.0.1:{}/dns-query#skip-cert-verify=true",
            server.addr.port()
        ),
        format!(
            "https://doh.test:{}/dns-query#h3=true&skip-cert-verify=true",
            server.addr.port()
        ),
        format!(
            "quic://doh.test:{}#skip-cert-verify=true",
            server.addr.port()
        ),
        "https://[2606:4700:4700::1111]/dns-query#skip-cert-verify=true".to_string(),
    ];
    for url in cases {
        let mut cfg = config(std::slice::from_ref(&url));
        cfg.respect_rules = true;
        cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
        let resolver = build_via(&cfg, &dialer);
        let _ = via_v4(&resolver, "kept.via.test", &leaf("lg")).await;
        let hits = dialer.hits();
        assert!(hits.iter().all(|(via, _)| via != "lg"), "{url}: {hits:?}");
    }

    // With prefer-h3: true, implicit DoH still uses TCP DoH through the asking leaf.
    let mut cfg = config(&[format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    )]);
    cfg.respect_rules = true;
    cfg.prefer_h3 = true;
    cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
    let resolver = build_via(&cfg, &dialer);
    assert_eq!(
        via_v4(&resolver, "h3-pref.via.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]
    );
    assert_eq!(dialer.hits().last().unwrap().0, "lg");

    // An explicit #other fragment under prefer-h3: true still uses its own fragment route.
    let mut cfg = config(&[format!(
        "https://doh.test:{}/dns-query#other&skip-cert-verify=true",
        server.addr.port()
    )]);
    cfg.respect_rules = true;
    cfg.prefer_h3 = true;
    cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
    let resolver = build_via(&cfg, &dialer);
    let _ = via_v4(&resolver, "h3-other.via.test", &leaf("lg")).await;
    assert_eq!(dialer.hits().last().unwrap().0, "other");
}

#[tokio::test]
async fn clear_cache_rejects_the_stale_in_flight_writeback() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 12))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(server.addr, &["slow"]);
    let resolver = build_via(&cfg, &dialer);
    let (entered, release) = dialer.gate("slow");
    let slow = tokio::spawn({
        let resolver = Arc::clone(&resolver);
        async move { via_v4(&resolver, "stale.via.test", &leaf("slow")).await }
    });
    entered.notified().await;
    resolver.clear_cache();
    release.notify_one();
    let answer = tokio::time::timeout(Duration::from_secs(5), slow)
        .await
        .expect("in-flight query stalled across clear")
        .unwrap()
        .unwrap();
    assert_eq!(answer, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12))]);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        via_v4(&resolver, "stale.via.test", &leaf("slow"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12))]
    );
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        2,
        "the pre-clear in-flight answer was cached"
    );
}

#[tokio::test]
async fn evicting_a_via_group_does_not_break_its_in_flight_query() {
    static LEAVES: &[&str] = &["slow", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8"];
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 11))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(server.addr, LEAVES);
    let resolver = build_via(&cfg, &dialer);
    let (entered, release) = dialer.gate("slow");
    let slow = tokio::spawn({
        let resolver = Arc::clone(&resolver);
        async move { via_v4(&resolver, "slow.via.test", &leaf("slow")).await }
    });
    entered.notified().await;
    for name in &LEAVES[1..] {
        assert_eq!(
            via_v4(&resolver, "other.via.test", &leaf(name))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11))]
        );
    }
    release.notify_one();
    let answer = tokio::time::timeout(Duration::from_secs(5), slow)
        .await
        .expect("in-flight query stalled after eviction")
        .unwrap()
        .unwrap();
    assert_eq!(answer, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11))]);
}

#[tokio::test]
async fn via_cache_is_isolated_per_leaf_from_main_and_cleared() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 6))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    cfg.cache_max_size = 1;
    let dialer = LeafDialer::new(server.addr, &["lg1", "lg2"]);
    let resolver = build_via(&cfg, &dialer);

    let answer = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6))];
    assert_eq!(
        via_v4(&resolver, "cache.via.test", &leaf("lg1"))
            .await
            .unwrap(),
        answer
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        via_v4(&resolver, "cache.via.test", &leaf("lg1"))
            .await
            .unwrap(),
        answer
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        via_v4(&resolver, "cache.via.test", &leaf("lg2"))
            .await
            .unwrap(),
        answer
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 2);

    // With a one-entry total budget, the other leaf's entry was evicted rather than kept alongside.
    assert_eq!(
        via_v4(&resolver, "cache.via.test", &leaf("lg1"))
            .await
            .unwrap(),
        answer
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 3);

    // The main lookup does not see the leaf cache and follows its blocked rules route.
    assert!(lookup_v4(&resolver, "cache.via.test").await.is_err());

    resolver.clear_cache();
    assert_eq!(
        via_v4(&resolver, "cache.via.test", &leaf("lg1"))
            .await
            .unwrap(),
        answer
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_leaf_lookup_cannot_recurse_through_the_same_leaf() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 7))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(server.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    *lock(&dialer.recurse) = Some(("lg".into(), Arc::downgrade(&resolver)));
    let started = std::time::Instant::now();
    let err = via_v4(&resolver, "loop.via.test", &leaf("lg"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("loop"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn implicit_fallback_uses_leaf_and_explicit_fallback_keeps_its_route() {
    let main = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 9, 9))).await;
    let fallback = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 10))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        main.addr.port()
    );
    let fallback_url = format!(
        "https://fallback.test:{}/dns-query#skip-cert-verify=true",
        fallback.addr.port()
    );
    let mut cfg = config(std::slice::from_ref(&url));
    cfg.respect_rules = true;
    cfg.fallback = vec![up(&fallback_url)];
    cfg.fallback_filter.ipcidr = vec![concord_config::net::IpCidr::parse("10.0.0.0/8").unwrap()];
    let dialer = LeafDialer::new(main.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    assert_eq!(
        via_v4(&resolver, "fallback.via.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 9, 9))]
    );
    let hits = dialer.hits();
    assert!(hits.iter().all(|(via, _)| via == "lg"), "{hits:?}");
    assert_eq!(main.hits.load(Ordering::SeqCst), 2);

    // Explicit #RULES and #DIRECT fallback entries keep their fragment route.
    for (fragment, expected_via) in [("RULES", "RULES"), ("DIRECT", "DIRECT")] {
        let mut cfg = config(std::slice::from_ref(&url));
        cfg.respect_rules = true;
        cfg.fallback = vec![up(&format!(
            "https://fallback.test:{}/dns-query#{fragment}&skip-cert-verify=true",
            fallback.addr.port()
        ))];
        cfg.fallback_filter.ipcidr =
            vec![concord_config::net::IpCidr::parse("10.0.0.0/8").unwrap()];
        let dialer = LeafDialer::new(main.addr, &["lg"]);
        let resolver = build_via(&cfg, &dialer);
        let err = via_v4(&resolver, "explicit-fallback.via.test", &leaf("lg"))
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(dialer.hits().last().unwrap().0, expected_via);
    }

    // ViaLookup also activates when only fallback is an implicit DoH/DoT upstream.
    let mut cfg = config(&[format!("tcp://127.0.0.1:{}", main.addr.port())]);
    cfg.respect_rules = true;
    cfg.fallback = vec![up(&fallback_url)];
    let dialer = LeafDialer::new(fallback.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    assert!(resolver.via.is_some());
}

async fn serve_dot_tls(handler: Handler) -> TlsDoh {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (tls, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, handler, counter) =
                (acceptor.clone(), Arc::clone(&handler), Arc::clone(&counter));
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(len) = stream.read_u16().await {
                    let mut buf = vec![0u8; usize::from(len)];
                    if stream.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let Ok(req) = Message::from_vec(&buf) else {
                        break;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = handler(&req) else {
                        break;
                    };
                    let body = crate::msg::encode(&reply).unwrap();
                    if stream
                        .write_u16(u16::try_from(body.len()).unwrap())
                        .await
                        .is_err()
                        || stream.write_all(&body).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    TlsDoh { addr, hits }
}

#[tokio::test]
async fn implicit_policy_and_dot_use_leaf_and_activate_via_lookup() {
    let policy_srv = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 14))).await;
    let policy_url = format!(
        "https://policy.test:{}/dns-query#skip-cert-verify=true",
        policy_srv.addr.port()
    );
    let mut cfg = config(&[format!("tcp://127.0.0.1:{}", policy_srv.addr.port())]);
    cfg.respect_rules = true;
    cfg.nameserver_policy = vec![concord_config::dns::PolicyEntry {
        key: concord_config::dns::PolicyKey::Domain("+.policy.test".into()),
        servers: vec![up(&policy_url)],
    }];
    let dialer = LeafDialer::new(policy_srv.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    assert_eq!(
        via_v4(&resolver, "item.policy.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 14))]
    );
    assert_eq!(dialer.hits().last().unwrap().0, "lg");

    let dot = serve_dot_tls(answer_with(Ipv4Addr::new(10, 0, 0, 15))).await;
    let dot_url = format!("tls://dot.test:{}#skip-cert-verify=true", dot.addr.port());
    let mut cfg = config(&[dot_url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(dot.addr, &["lg"]);
    let resolver = build_via(&cfg, &dialer);
    assert_eq!(
        via_v4(&resolver, "dot.via.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15))]
    );
    assert_eq!(dot.hits.load(Ordering::SeqCst), 1);
    assert_eq!(dialer.hits().last().unwrap().0, "lg");
}

#[tokio::test]
async fn a_leaf_lookup_keeps_hosts_entries() {
    let server = serve_doh_tls(answer_with(Ipv4Addr::new(10, 0, 0, 8))).await;
    let url = format!(
        "https://doh.test:{}/dns-query#skip-cert-verify=true",
        server.addr.port()
    );
    let mut cfg = config(&[url]);
    cfg.respect_rules = true;
    let dialer = LeafDialer::new(server.addr, &["lg"]);
    let sink = Arc::new(Sink::default());
    let mut resolver_deps = deps(&sink);
    let weak: Weak<dyn UpstreamTunnel> = Arc::downgrade(&dialer) as Weak<dyn UpstreamTunnel>;
    resolver_deps.dialer = weak;
    let hosts = concord_config::hosts::HostsConfig {
        entries: vec![concord_config::hosts::HostEntry {
            domain: "host.via.test".into(),
            value: concord_config::hosts::HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 9,
            ))]),
        }],
    };
    let resolver = crate::Resolver::new(&cfg, &hosts, resolver_deps).unwrap();
    assert_eq!(
        via_v4(&resolver, "host.via.test", &leaf("lg"))
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]
    );
    assert!(dialer.hits().is_empty());
}
