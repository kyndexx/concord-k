use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::*;
use crate::runtime::Tunnel;
use crate::sniff::{Dispatcher, DispatcherConfig};
use crate::table::ConnTable;
use crate::udp::tests::lifecycle::{GateOutbound, test_runtime_with_profile};
use concord_common::NullSink;
use concord_common::outbound::DnsLeaf;
use concord_net::LoopbackGuard;

const LEAF: &str = "lg";
const LEAF_ADDR: &str = "198.51.100.1:443";

fn leaf(addr: &str) -> DnsLeaf {
    DnsLeaf {
        name: Arc::from(LEAF),
        addr: Arc::from(addr),
    }
}

fn leaf_profile(rules: &str) -> concord_config::Profile {
    concord_config::load_str(
        &format!(
            "proxies:\n  - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             proxy-groups:\n  - {{name: Outer, type: select, proxies: [DIRECT, {LEAF}]}}\n\
             rules: {rules}\n"
        ),
        &Default::default(),
    )
    .unwrap()
}

fn rule_runtime(rules: &str) -> (Tunnel, Arc<Runtime>, Arc<GateOutbound>) {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        leaf_profile(rules),
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    (tunnel, runtime, direct)
}

struct Bootstrap;

#[async_trait]
impl UpstreamLookup for Bootstrap {
    async fn lookup(&self, target: &Address) -> io::Result<Address> {
        if target.ip().is_some() {
            return Ok(target.clone());
        }
        Ok(Address::new("192.0.2.2", target.port()))
    }
}

#[tokio::test]
async fn a_mixed_hosts_answer_never_leaves_an_l3_upstream_a_name() {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let leaf = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        "hosts: {ns.test: [192.0.2.1, 198.18.0.9]}
dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, nameserver: [192.0.2.3]}",
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        leaf.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    assert!(runtime.dns.is_fake_ip("198.18.0.9".parse().unwrap()));
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("ns.test", 853);
    let usable = [
        Address::new("192.0.2.1", 853),
        Address::new("192.0.2.2", 853),
    ];
    for _ in 0..128 {
        let _ = dialer.connect("DIRECT", &target, &Bootstrap).await;
        let dst = lock(&leaf.targets).pop().unwrap();
        assert!(usable.contains(&dst), "{dst:?}");
    }
}

async fn retry_through_direct(target: Address) -> Address {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        "dns: {enable: true, enhanced-mode: redir-host, nameserver: [192.0.2.3]}
proxies: [{name: remote, type: socks5, server: 192.0.2.3, port: 1080}]
proxy-groups: [{name: smart, type: smart, proxies: [remote, DIRECT], url: 'http://a.test/'}]",
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    if let Some(ip) = target.ip() {
        runtime.dns.insert_host_by_ip(ip, "ns.test");
    }
    let _ = dialer.connect("smart", &target, &Bootstrap).await;
    let mut targets = lock(&direct.targets);
    assert_eq!(targets.len(), 1);
    targets.pop().unwrap()
}

#[tokio::test]
async fn smart_retry_through_direct_bootstraps_the_upstream_name() {
    let dst = retry_through_direct(Address::new("ns.test", 853)).await;
    assert_eq!(dst, Address::new("192.0.2.2", 853));
}

#[tokio::test]
async fn smart_retry_through_direct_keeps_an_upstream_address_with_a_mapping() {
    let target = Address::new("192.0.2.1", 853);
    assert_eq!(retry_through_direct(target.clone()).await, target);
}

#[tokio::test]
async fn a_failed_bootstrap_leaves_the_next_smart_member_its_turn() {
    struct FailedBootstrap(OnceLock<Address>);

    #[async_trait]
    impl UpstreamLookup for FailedBootstrap {
        async fn lookup(&self, target: &Address) -> io::Result<Address> {
            self.0.set(target.clone()).unwrap();
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        "proxies:
  - {name: first, type: socks5, server: 192.0.2.3, port: 1080}
  - {name: last, type: socks5, server: 192.0.2.4, port: 1080}
proxy-groups: [{name: smart, type: smart, proxies: [first, DIRECT, last], url: 'http://a.test/'}]",
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("ns.test", 853);
    let lookup = FailedBootstrap(OnceLock::new());
    let err = dialer
        .connect("smart", &target, &lookup)
        .await
        .err()
        .unwrap();
    assert_eq!(lookup.0.get(), Some(&target));
    assert!(lock(&direct.targets).is_empty());
    assert_eq!(err.to_string(), "udp-only gate last");
}

#[tokio::test]
async fn a_leaf_lookup_is_carried_by_the_exact_leigod_leaf_for_match_direct() {
    let (_tunnel, runtime, _direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate lg"), "{err}");

    // A same-named leaf whose server address changed is refused, never silently used.
    let err = dialer
        .connect_leaf(&leaf("198.51.100.9:443"), &target, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("does not name the asking Leigod node"),
        "{err}"
    );
}

#[tokio::test]
async fn a_leaf_lookup_keeps_explicit_rules_and_local_addresses() {
    let (_tunnel, runtime, direct) = rule_runtime("['IP-CIDR,192.0.2.2/32,REJECT','MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate REJECT"), "{err}");
    assert!(lock(&direct.targets).is_empty());

    let (_tunnel, runtime, direct) = rule_runtime("['IP-CIDR,192.0.2.2/32,DIRECT','MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(
        lock(&direct.targets).as_slice(),
        std::slice::from_ref(&target)
    );

    let (_tunnel, runtime, direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let local = Address::new("192.168.1.5", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &local, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(lock(&direct.targets).as_slice(), &[local]);
}

struct AaaaOnly;

#[async_trait]
impl UpstreamLookup for AaaaOnly {
    async fn lookup(&self, target: &Address) -> io::Result<Address> {
        if target.ip().is_some() {
            return Ok(target.clone());
        }
        Ok(Address::new("2001:db8::1", target.port()))
    }
}

struct Mapped;

#[async_trait]
impl UpstreamLookup for Mapped {
    async fn lookup(&self, target: &Address) -> io::Result<Address> {
        if target.ip().is_some() {
            return Ok(target.clone());
        }
        Ok(Address::Socket(SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 2).to_ipv6_mapped()),
            target.port(),
        )))
    }
}

#[tokio::test]
async fn a_leaf_lookup_carries_a_mapped_ipv4_target_to_the_asking_leaf() {
    let (_tunnel, runtime, direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("mapped.test", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Mapped)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
    assert!(lock(&direct.targets).is_empty());
}

#[tokio::test]
async fn a_leaf_lookup_keeps_rules_for_aaaa_only_and_ipv6_targets() {
    let (_tunnel, runtime, direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("v6.test", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &AaaaOnly)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(
        lock(&direct.targets).as_slice(),
        &[Address::new("2001:db8::1", 443)]
    );

    let (_tunnel, runtime, direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let literal = Address::new("2001:db8::2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &literal, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(lock(&direct.targets).as_slice(), &[literal]);
}

#[tokio::test]
async fn a_leaf_lookup_keeps_match_reject() {
    let (_tunnel, runtime, _direct) = rule_runtime("['MATCH,REJECT']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate REJECT"), "{err}");
}

fn chain_runtime(
    mode: TunnelMode,
    rules: &str,
    outer: &str,
    accel: &str,
    global: &str,
) -> (Tunnel, Arc<Runtime>, Arc<GateOutbound>) {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: lg2, type: leigod, server: 198.51.100.2, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
             - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
             - {{name: outer_hop, type: socks5, server: 198.51.100.4, port: 1080, dialer-proxy: hk}}\n\
             - {{name: cyc_a, type: socks5, server: 198.51.100.5, port: 1080, dialer-proxy: CycB}}\n\
             - {{name: cyc_b, type: socks5, server: 198.51.100.6, port: 1080, dialer-proxy: CycA}}\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{accel}, {LEAF}, lg2]}}\n\
             - {{name: CycA, type: select, proxies: [cyc_a, DIRECT]}}\n\
             - {{name: CycB, type: select, proxies: [cyc_b, DIRECT]}}\n\
             - {{name: Outer, type: select, proxies: [{outer}, DIRECT, hk, {LEAF}, lg2, other, outer_hop, cyc_a, REJECT, REJECT-DROP]}}\n\
             - {{name: GLOBAL, type: select, proxies: [{global}, DIRECT, hk, {LEAF}, lg2, REJECT]}}\n\
             rules: {rules}\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode,
        ..Default::default()
    });
    (tunnel, runtime, direct)
}

async fn leaf_dial_err(
    mode: TunnelMode,
    rules: &str,
    outer: &str,
    accel: &str,
    global: &str,
    target: Address,
) -> String {
    let (_tunnel, runtime, _direct) = chain_runtime(mode, rules, outer, accel, global);
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn match_outer_carries_doh_on_asking_leaf_and_keeps_reject() {
    let target = Address::new("192.0.2.2", 443);
    for (outer, accel, expected) in [
        ("hk", LEAF, "udp-only gate lg"),
        ("lg2", LEAF, "udp-only gate lg"),
        ("other", LEAF, "udp-only gate lg"),
        ("REJECT", LEAF, "udp-only gate REJECT"),
        ("REJECT-DROP", LEAF, "udp-only gate REJECT-DROP"),
    ] {
        let err = leaf_dial_err(
            TunnelMode::Rule,
            "['MATCH,Outer']",
            outer,
            accel,
            "DIRECT",
            target.clone(),
        )
        .await;
        assert!(err.contains(expected), "outer={outer}: got {err}");
    }
}

#[tokio::test]
async fn explicit_rule_breaks_leaf_and_leigod_dependencies_and_keeps_independent_targets() {
    let target = Address::new("192.0.2.2", 443);
    let rules = "['IP-CIDR,192.0.2.2/32,Outer','MATCH,DIRECT']";
    for (outer, accel, expected) in [
        ("hk", LEAF, "udp-only gate lg"),
        ("outer_hop", LEAF, "udp-only gate lg"),
        ("outer_hop", "lg2", "udp-only gate lg"),
        ("cyc_a", LEAF, "udp-only gate lg"),
        ("other", LEAF, "udp-only gate other"),
        ("lg2", LEAF, "udp-only gate lg2"),
        (LEAF, LEAF, "udp-only gate lg"),
    ] {
        let err = leaf_dial_err(
            TunnelMode::Rule,
            rules,
            outer,
            accel,
            "DIRECT",
            target.clone(),
        )
        .await;
        assert!(err.contains(expected), "outer={outer}: got {err}");
    }

    // When lg2 is already in THROUGH, carrying DoH through it would recurse; use asking leaf.
    let (_tunnel, runtime, _direct) = chain_runtime(TunnelMode::Rule, rules, "lg2", LEAF, "DIRECT");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let through: Arc<[concord_common::dial::DnsHop]> =
        Arc::from([concord_common::dial::DnsHop::Outbound(Arc::from("lg2"))]);
    let err = concord_common::dial::THROUGH
        .scope(
            through,
            dialer.connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "got {err}");
}

struct ClaimingMesh;

#[async_trait]
impl concord_common::mesh::MeshClaims for ClaimingMesh {
    fn name(&self, _host: &str) -> concord_common::mesh::NameClaim {
        concord_common::mesh::NameClaim::No
    }

    fn addr(&self, ip: std::net::IpAddr) -> Option<Arc<str>> {
        (ip == "192.0.2.2".parse::<std::net::IpAddr>().unwrap()).then(|| Arc::from("peer"))
    }

    fn subnet(&self, _ip: std::net::IpAddr) -> Option<Arc<str>> {
        None
    }

    fn has_subnets(&self) -> bool {
        false
    }

    async fn answer(&self, _host: &str, _query: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::NotConnected.into())
    }

    async fn settled(&self) {}
}

#[tokio::test]
async fn tailscale_leaf_and_claim_keep_rules_and_tailscale_hop_to_leigod_breaks_loop() {
    use crate::udp::tests::lifecycle::test_runtime_with_extras;
    use concord_common::mesh::TAILSCALE;

    let target = Address::new("192.0.2.2", 443);

    // 1. Direct Tailscale leaf keeps its route.
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let ts = GateOutbound::kind(TAILSCALE, OutboundKind::Tailscale);
    let ts_profile = concord_config::load_str(
        &format!(
            "mesh:\n  tailscale: {{enable: true}}\n\
             proxies:\n  - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             rules: ['MATCH,{TAILSCALE}']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_extras(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        ts_profile,
        None,
        vec![ts],
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate TAILSCALE"), "{err}");

    // 2. Mesh-claimed IP keeps its Tailscale route.
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let ts = GateOutbound::kind(TAILSCALE, OutboundKind::Tailscale);
    let runtime = test_runtime_with_extras(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        leaf_profile("['MATCH,DIRECT']"),
        Some(Arc::new(ClaimingMesh)),
        vec![ts],
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate TAILSCALE"), "{err}");

    // 3. Explicit rule hitting a node whose dialer-proxy hops through TAILSCALE to Leigod breaks loop.
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let ts = GateOutbound::kind(TAILSCALE, OutboundKind::Tailscale).with_dialer_proxy("Accel");
    let profile = concord_config::load_str(
        &format!(
            "mesh:\n  tailscale: {{enable: true, dialer-proxy: Accel}}\n\
             proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: over_ts, type: socks5, server: 198.51.100.4, port: 1080, dialer-proxy: {TAILSCALE}}}\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,over_ts','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_extras(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
        None,
        vec![ts],
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");

    // 4. TAILSCALE (no host:port addr) -> load-balance group conservatively breaks loop.
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let ts = GateOutbound::kind(TAILSCALE, OutboundKind::Tailscale).with_dialer_proxy("TsLb");
    let profile = concord_config::load_str(
        &format!(
            "mesh:\n  tailscale: {{enable: true, dialer-proxy: TsLb}}\n\
             proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
             - {{name: over_ts, type: socks5, server: 198.51.100.4, port: 1080, dialer-proxy: {TAILSCALE}}}\n\
             proxy-groups:\n\
             - {{name: TsLb, type: load-balance, strategy: consistent-hashing, proxies: [other, {LEAF}], url: 'http://a.test/'}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,over_ts','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_extras(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
        None,
        vec![ts],
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
}

fn balance_runtime(strategy: &str, dependent: bool) -> (Tunnel, Arc<Runtime>, Arc<GateOutbound>) {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let proxy = if dependent {
        "- {name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}\n"
    } else {
        "- {name: second, type: socks5, server: 198.51.100.5, port: 1080}\n"
    };
    let groups = if dependent {
        format!(
            "- {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             - {{name: lb, type: load-balance, strategy: {strategy}, proxies: [other, hk]}}\n"
        )
    } else {
        format!(
            "- {{name: lb, type: load-balance, strategy: {strategy}, proxies: [other, second]}}\n"
        )
    };
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
             {proxy}\
             proxy-groups:\n\
             {groups}\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    (tunnel, runtime, direct)
}

#[tokio::test]
async fn round_robin_group_with_a_dependent_member_deterministically_uses_the_asking_leaf() {
    let (_tunnel, runtime, _direct) = balance_runtime("round-robin", true);
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
}

#[tokio::test]
async fn other_non_select_groups_with_a_dependent_member_use_the_asking_leaf() {
    let target = Address::new("192.0.2.2", 443);
    for strategy in ["sticky-sessions", "consistent-hashing"] {
        for _ in 0..8 {
            let (_tunnel, runtime, _direct) = balance_runtime(strategy, true);
            let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
            let err = dialer
                .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(
                err.contains("udp-only gate lg"),
                "strategy={strategy}: {err}"
            );
        }
    }
}

#[tokio::test]
async fn concurrent_round_robin_leaf_lookups_use_the_asking_leaf() {
    let (_tunnel, runtime, _direct) = balance_runtime("round-robin", true);
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let asking = leaf(LEAF_ADDR);
    let (left, right) = tokio::join!(
        dialer.connect_leaf(&asking, &target, &Bootstrap),
        dialer.connect_leaf(&asking, &target, &Bootstrap),
    );
    for err in [left, right] {
        let err = err.err().unwrap().to_string();
        assert!(err.contains("udp-only gate lg"), "{err}");
    }
}

#[tokio::test]
async fn smart_group_with_a_leaf_dependent_member_uses_the_asking_leaf() {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
             - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             - {{name: lb, type: smart, proxies: [other, hk], url: 'http://a.test/'}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
}

#[tokio::test]
async fn non_select_group_with_direct_preview_and_dependent_member_uses_the_asking_leaf() {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             - {{name: lb, type: load-balance, strategy: round-robin, proxies: [DIRECT, hk]}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
}

#[tokio::test]
async fn direct_leaf_and_select_stable_direct_keep_rules() {
    let target = Address::new("192.0.2.2", 443);
    for (target_name, rule_target, expected) in [
        ("direct", "DIRECT", "udp-only gate DIRECT"),
        ("stable", "stable", "udp-only gate DIRECT"),
    ] {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
        let direct = GateOutbound::direct(true);
        let profile = concord_config::load_str(
            &format!(
                "proxies:\n\
                 - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
                 - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
                 proxy-groups:\n\
                 - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
                 - {{name: stable, type: select, proxies: [DIRECT, hk]}}\n\
                 rules: ['IP-CIDR,192.0.2.2/32,{rule_target}','MATCH,DIRECT']\n"
            ),
            &Default::default(),
        )
        .unwrap();
        let runtime = test_runtime_with_profile(
            &tunnel,
            tunnel.inner(),
            direct.clone(),
            Dispatcher::new(DispatcherConfig::default()),
            profile,
        );
        tunnel.set_live(LiveOptions {
            mode: TunnelMode::Rule,
            ..Default::default()
        });
        let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
        let err = dialer
            .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
            .await
            .err()
            .unwrap()
            .to_string();
        assert_eq!(err, expected, "{target_name}");
        assert_eq!(
            lock(&direct.targets).as_slice(),
            std::slice::from_ref(&target)
        );
    }
}

#[tokio::test]
async fn protected_tailscale_and_reject_keep_rules_even_with_dependent_members() {
    use crate::udp::tests::lifecycle::test_runtime_with_extras;
    use concord_common::mesh::TAILSCALE;

    let target = Address::new("192.0.2.2", 443);

    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let ts = GateOutbound::kind(TAILSCALE, OutboundKind::Tailscale).with_dialer_proxy("Accel");
    let profile = concord_config::load_str(
        &format!(
            "mesh:\n  tailscale: {{enable: true, dialer-proxy: Accel}}\n\
             proxies:\n    - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             proxy-groups:\n    - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,{TAILSCALE}','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_extras(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
        None,
        vec![ts],
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate TAILSCALE"), "{err}");

    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             - {{name: lb, type: load-balance, strategy: round-robin, proxies: [REJECT, hk]}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate REJECT"), "{err}");
}

#[tokio::test]
async fn another_independent_leigod_member_of_a_non_select_group_keeps_the_rule() {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: lg2, type: leigod, server: 198.51.100.2, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
             proxy-groups:\n\
             - {{name: lb, type: load-balance, strategy: round-robin, proxies: [lg2, other]}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.ends_with("udp-only gate lg2"), "{err}");
}

#[tokio::test]
async fn empty_fallback_member_is_included_in_dependency_checks() {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!(
            "proxies:\n\
             - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
             - {{name: hk, type: vless, server: hk.node.test, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, dialer-proxy: Accel}}\n\
             proxy-providers:\n  empty:\n    type: inline\n    payload: []\n\
             proxy-groups:\n\
             - {{name: Accel, type: select, proxies: [{LEAF}]}}\n\
             - {{name: lb, type: load-balance, strategy: round-robin, use: [empty], empty-fallback: hk}}\n\
             rules: ['IP-CIDR,192.0.2.2/32,lb','MATCH,DIRECT']\n"
        ),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate lg"), "{err}");
}

fn group_chain_profile(groups: &str, rule_target: &str) -> String {
    format!(
        "proxies:\n\
         - {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n\
         - {{name: other, type: socks5, server: 198.51.100.3, port: 1080}}\n\
         - {{name: second, type: socks5, server: 198.51.100.5, port: 1080}}\n\
         proxy-groups:\n\
         {groups}\
         rules: ['IP-CIDR,192.0.2.2/32,{rule_target}','MATCH,DIRECT']\n"
    )
}

fn group_chain_runtime(
    groups: &str,
    rule_target: &str,
) -> (Tunnel, Arc<Runtime>, Arc<GateOutbound>) {
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &group_chain_profile(groups, rule_target),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    (tunnel, runtime, direct)
}

#[tokio::test]
async fn shared_group_dag_is_visited_once() {
    let depth = 24usize;
    let mut groups = String::from(
        "- {name: shared, type: load-balance, strategy: round-robin, proxies: [other, second]}\n",
    );
    groups.push_str(
        "- {name: a1, type: load-balance, strategy: round-robin, proxies: [shared, other]}\n",
    );
    groups.push_str(
        "- {name: b1, type: load-balance, strategy: round-robin, proxies: [shared, second]}\n",
    );
    for level in 2..=depth {
        for name in ["a", "b"] {
            groups.push_str(&format!(
                "- {{name: {name}{level}, type: load-balance, strategy: round-robin, proxies: [a{}, b{}]}}\n",
                level - 1,
                level - 1
            ));
        }
    }
    let top = format!("a{depth}");
    let (_tunnel, runtime, _direct) = group_chain_runtime(&groups, &top);
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap),
    )
    .await
    .expect("shared DAG traversal did not finish")
    .err()
    .unwrap()
    .to_string();
    assert!(
        err.ends_with("udp-only gate other") || err.ends_with("udp-only gate second"),
        "{err}"
    );
}

#[tokio::test]
async fn deep_non_select_group_chain_uses_an_iterative_walk() {
    let depth = 200usize;
    let mut groups = String::from(
        "- {name: g0, type: load-balance, strategy: round-robin, proxies: [other, second]}\n",
    );
    for level in 1..=depth {
        groups.push_str(&format!(
            "- {{name: g{level}, type: load-balance, strategy: round-robin, proxies: [g{}]}}\n",
            level - 1
        ));
    }
    let top = format!("g{depth}");
    let (_tunnel, runtime, _direct) = group_chain_runtime(&groups, &top);
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.ends_with("udp-only gate other") || err.ends_with("udp-only gate second"),
        "{err}"
    );
}

#[tokio::test]
async fn non_select_groups_without_a_leaf_dependency_keep_the_rule() {
    let target = Address::new("192.0.2.2", 443);
    for strategy in ["sticky-sessions", "round-robin", "consistent-hashing"] {
        let (_tunnel, runtime, _direct) = balance_runtime(strategy, false);
        let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
        let err = dialer
            .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("udp-only gate other") || err.contains("udp-only gate second"),
            "strategy={strategy}: {err}"
        );
    }
}

#[tokio::test]
async fn long_acyclic_dialer_proxy_chain_keeps_the_explicit_rule() {
    let mut proxies = format!(
        "- {{name: {LEAF}, type: leigod, server: 198.51.100.1, port: 443, username: tester, password: 0123456789abcdef}}\n"
    );
    for i in 0..17 {
        let next = if i == 0 {
            "DIRECT".to_string()
        } else {
            format!("hop_{}", i - 1)
        };
        proxies.push_str(&format!(
            "- {{name: hop_{i}, type: socks5, server: 198.51.100.{}, port: 1080, dialer-proxy: {next}}}\n",
            10 + i
        ));
    }
    let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let direct = GateOutbound::direct(true);
    let profile = concord_config::load_str(
        &format!("proxies:\n{proxies}rules: ['IP-CIDR,192.0.2.2/32,hop_16','MATCH,DIRECT']\n"),
        &Default::default(),
    )
    .unwrap();
    let runtime = test_runtime_with_profile(
        &tunnel,
        tunnel.inner(),
        direct,
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = dialer
        .connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("udp-only gate hop_16"), "{err}");
}

#[tokio::test]
async fn global_and_direct_modes_carry_doh_on_asking_leaf_with_safety_checks() {
    let target = Address::new("192.0.2.2", 443);
    for (global, expected) in [
        ("hk", "udp-only gate lg"),
        ("DIRECT", "udp-only gate lg"),
        ("REJECT", "udp-only gate REJECT"),
    ] {
        let err = leaf_dial_err(
            TunnelMode::Global,
            "['MATCH,DIRECT']",
            "DIRECT",
            LEAF,
            global,
            target.clone(),
        )
        .await;
        assert!(err.contains(expected), "global={global}: got {err}");
    }

    let err = leaf_dial_err(
        TunnelMode::Direct,
        "['MATCH,REJECT']",
        "REJECT",
        LEAF,
        "REJECT",
        target,
    )
    .await;
    assert!(err.contains("udp-only gate lg"), "direct mode: {err}");

    let local = Address::new("192.168.1.5", 443);
    let err = leaf_dial_err(
        TunnelMode::Direct,
        "['MATCH,REJECT']",
        "REJECT",
        LEAF,
        "REJECT",
        local,
    )
    .await;
    assert!(err.contains("udp-only gate DIRECT"), "direct local: {err}");

    let v6 = Address::new("2001:db8::2", 443);
    let err = leaf_dial_err(
        TunnelMode::Direct,
        "['MATCH,REJECT']",
        "REJECT",
        LEAF,
        "REJECT",
        v6,
    )
    .await;
    assert!(err.contains("udp-only gate DIRECT"), "direct v6: {err}");
}

#[tokio::test]
async fn through_containing_rules_still_allows_local_and_explicit_direct_fallback() {
    let through: Arc<[concord_common::dial::DnsHop]> = Arc::from([
        concord_common::dial::DnsHop::Outbound(Arc::from(RESPECT_RULES)),
        concord_common::dial::DnsHop::Outbound(Arc::from(LEAF)),
    ]);

    let (_tunnel, runtime, direct) = rule_runtime("['MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let local = Address::new("192.168.1.5", 443);
    let err = concord_common::dial::THROUGH
        .scope(
            through.clone(),
            dialer.connect_leaf(&leaf(LEAF_ADDR), &local, &Bootstrap),
        )
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(lock(&direct.targets).as_slice(), &[local]);

    let (_tunnel, runtime, direct) = rule_runtime("['IP-CIDR,192.0.2.2/32,DIRECT','MATCH,Outer']");
    let dialer = runtime.upstreams.general().upgrade().unwrap().begin();
    let target = Address::new("192.0.2.2", 443);
    let err = concord_common::dial::THROUGH
        .scope(
            through,
            dialer.connect_leaf(&leaf(LEAF_ADDR), &target, &Bootstrap),
        )
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("udp-only gate DIRECT"), "{err}");
    assert_eq!(lock(&direct.targets).as_slice(), &[target]);
}
