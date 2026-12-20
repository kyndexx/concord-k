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
