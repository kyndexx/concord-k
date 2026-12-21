//! How a config's resolver reaches an upstream it is told to reach through an outbound or by
//! the rules. The resolver is built before its runtime and outlives the config's time in
//! force. A query takes what it routes with when it begins to dial, the runtime of the
//! resolver's config and the options that runtime runs under, and keeps both until it has
//! dialed: a config that takes over meanwhile changes nothing for it.

use std::io;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use async_trait::async_trait;
use concord_common::outbound::DnsLeaf;
use concord_common::packet::PacketSession;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, InboundKind, Network, OutboundKind, TunnelMode, io_error,
};
use concord_dns::{RESPECT_RULES, UpstreamDialer, UpstreamLookup, UpstreamTunnel};

use crate::flow::{FlowState, MeshUse};
use crate::route::Decision;
use crate::runtime::{Inner, LiveOptions, Runtime};
use crate::target::stream_target;
use crate::tcp;

/// The runtime a config's dialers dial in. While the config is being built it has none,
/// and they dial in the one in force.
struct Seat {
    inner: Weak<Inner>,
    runtime: Mutex<Option<Weak<Runtime>>>,
}

struct DnsUpstream {
    seat: Arc<Seat>,
    mesh_use: MeshUse,
}

/// The dialers of one config's resolver. They go into the runtime built of that config,
/// which is the one they dial in from then on.
pub struct DnsUpstreams {
    seat: Arc<Seat>,
    general: Arc<DnsUpstream>,
    own: OnceLock<Arc<DnsUpstream>>,
}

impl DnsUpstreams {
    pub(crate) fn new(inner: &Arc<Inner>) -> DnsUpstreams {
        let seat = Arc::new(Seat {
            inner: Arc::downgrade(inner),
            runtime: Mutex::new(None),
        });
        DnsUpstreams {
            general: Arc::new(DnsUpstream {
                seat: seat.clone(),
                mesh_use: MeshUse::Allowed,
            }),
            own: OnceLock::new(),
            seat,
        }
    }

    /// What the resolver dials its upstreams through.
    pub fn general(&self) -> Weak<dyn UpstreamTunnel> {
        let dialer: Arc<dyn UpstreamTunnel> = self.general.clone();
        Arc::downgrade(&dialer)
    }

    /// What the lookups a joined network makes for itself dial their upstreams through.
    pub fn own(&self) -> Weak<dyn UpstreamTunnel> {
        let dialer: Arc<dyn UpstreamTunnel> = self
            .own
            .get_or_init(|| {
                Arc::new(DnsUpstream {
                    seat: self.seat.clone(),
                    mesh_use: MeshUse::Barred,
                })
            })
            .clone();
        Arc::downgrade(&dialer)
    }

    pub(crate) fn seat(&self, runtime: &Weak<Runtime>) {
        *lock(&self.seat.runtime) = Some(runtime.clone());
    }
}

/// What a query routes with, taken when it begins to dial.
struct Held {
    inner: Arc<Inner>,
    runtime: Arc<Runtime>,
    live: LiveOptions,
}

impl Seat {
    fn hold(&self) -> Option<Held> {
        let inner = self.inner.upgrade()?;
        if !inner.handles(InboundKind::Inner) {
            return None;
        }
        let runtime = match &*lock(&self.runtime) {
            Some(seated) => seated.upgrade(),
            None => inner.runtime_for(InboundKind::Inner),
        }?;
        let live = runtime.live();
        Some(Held {
            inner,
            runtime,
            live,
        })
    }
}

impl UpstreamTunnel for DnsUpstream {
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer> {
        Arc::new(Dialing {
            held: self.seat.hold(),
            mesh_use: self.mesh_use,
        })
    }
}

struct Dialing {
    held: Option<Held>,
    mesh_use: MeshUse,
}

impl Dialing {
    fn own<'a>(
        &'a self,
        via: &'a str,
        target: &'a Address,
        lookup: Option<&'a dyn UpstreamLookup>,
    ) -> io::Result<(&'a Held, tcp::Own<'a>)> {
        let held = self
            .held
            .as_ref()
            .ok_or_else(|| io_error("the core is not running"))?;
        let own = tcp::Own {
            target,
            proxy: (via != RESPECT_RULES).then_some(via),
            mesh_use: self.mesh_use,
            live: held.live,
            lookup,
        };
        Ok((held, own))
    }
}

#[async_trait]
impl UpstreamDialer for Dialing {
    fn knows(&self, via: &str) -> bool {
        self.held
            .as_ref()
            .is_some_and(|held| held.runtime.outbounds.node(via).is_some())
    }

    async fn connect(
        &self,
        via: &str,
        target: &Address,
        lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        // The rules would look a name up with this resolver, so they are given its address.
        let ruled;
        let target = if via == RESPECT_RULES {
            ruled = lookup.lookup(target).await?;
            &ruled
        } else {
            target
        };
        let (held, own) = self.own(via, target, Some(lookup))?;
        let dialed = tcp::dial_inner(&held.inner, &held.runtime, own).await;
        dialed.map(|(stream, _)| stream)
    }

    async fn connect_leaf(
        &self,
        leaf: &DnsLeaf,
        target: &Address,
        lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        let (held, _) = self.own(&leaf.name, target, Some(lookup))?;
        // The leaf resolves the DoH host with the configured bootstrap before connecting.
        let target = lookup.lookup(target).await?;
        let exact = matches!(
            held.runtime.outbounds.node(&leaf.name),
            Some(concord_group::Node::Leaf(node))
                if node.info().kind == OutboundKind::Leigod
                    && node.info().addr.as_ref() == leaf.addr.as_ref()
                    && node.info().name.as_ref() == leaf.name.as_ref()
        );
        if !exact {
            return Err(io_error(format!(
                "DNS lookup leaf {} does not name the asking Leigod node",
                leaf.name
            )));
        }
        let keep_rules = leaf_keeps_rules(self.mesh_use, held, leaf, &target).await?;
        if keep_rules {
            return self.connect(RESPECT_RULES, &target, lookup).await;
        }
        let (held, own) = self.own(&leaf.name, &target, Some(lookup))?;
        let dialed = tcp::dial_inner(&held.inner, &held.runtime, own).await;
        dialed.map(|(stream, _)| stream)
    }

    async fn bind_udp(&self, via: &str, target: &Address) -> io::Result<Arc<dyn PacketSession>> {
        let (held, own) = self.own(via, target, None)?;
        tcp::associate_inner(&held.inner, &held.runtime, own).await
    }
}

/// Whether the query keeps its rules route instead of the asking leaf: non-IPv4 or non-public
/// addresses (Leigod accepts IPv4 only), REJECT/REJECT-DROP, Tailscale or mesh-claimed targets,
/// and in rule mode an explicit rule whose target is DIRECT or an outbound that does not depend
/// on the asking leaf, an active `THROUGH` hop, or a `dialer-proxy` hop to Leigod.
async fn leaf_keeps_rules(
    mesh_use: MeshUse,
    held: &Held,
    leaf: &DnsLeaf,
    target: &Address,
) -> io::Result<bool> {
    let Some(ip) = target.ip() else {
        return Ok(true);
    };
    let ip = concord_common::addr::unmap(ip);
    if !ip.is_ipv4() || concord_common::addr::is_non_public(ip) {
        return Ok(true);
    }
    let mut flow = tcp::inner_flow(target, Network::Tcp, None);
    flow.mesh_use = mesh_use;
    crate::flow::pre_handle(&mut flow, &held.runtime.dns).map_err(io_error)?;
    let decision = crate::route::route(
        &mut flow,
        &held.runtime,
        &held.live,
        concord_group::Touch::No,
    )
    .await?;
    if matches!(
        decision.leaf.info().kind,
        OutboundKind::Reject | OutboundKind::RejectDrop | OutboundKind::Tailscale
    ) || decision.claim.is_some()
    {
        return Ok(true);
    }
    if held.live.mode != TunnelMode::Rule {
        return Ok(false);
    }
    let explicit = decision
        .rule
        .as_ref()
        .is_some_and(|rule| rule.type_name.as_ref() != "Match");
    if !explicit {
        return Ok(false);
    }
    if decision.leaf.info().kind.is_direct() {
        return Ok(true);
    }
    Ok(!depends_on_leaf_or_leigod(
        held,
        &flow,
        leaf,
        decision.leaf.as_ref(),
    ))
}

fn depends_on_leaf_or_leigod(
    held: &Held,
    flow: &FlowState,
    asking: &DnsLeaf,
    start: &dyn concord_common::Outbound,
) -> bool {
    let through = concord_common::dial::THROUGH
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::from([]));
    let in_through = |name: &str| {
        through.iter().any(|hop| match hop {
            concord_common::dial::DnsHop::Outbound(hop) => hop.as_ref() == name,
            concord_common::dial::DnsHop::Listener(_) => false,
        })
    };
    let mut seen = Vec::<Arc<str>>::new();
    let mut info = start.info().clone();
    // Bounded inline walk (avoids adding an unregistered const under xtask::tunables).
    for depth in 0..16 {
        if info.name.as_ref() == asking.name.as_ref() && info.addr.as_ref() == asking.addr.as_ref()
        {
            return true;
        }
        if in_through(info.name.as_ref()) {
            return true;
        }
        if depth >= 1 && info.kind == OutboundKind::Leigod {
            return true;
        }
        if seen.iter().any(|prev| Arc::ptr_eq(prev, &info.name)) {
            return true;
        }
        seen.push(info.name.clone());
        let Some(next_name) = info.dialer_proxy.as_deref() else {
            return false;
        };
        // Match Outbounds::dial_target by previewing against the node's own server address.
        let next = concord_common::addr::split_host_port(&info.addr).map(|(host, port)| {
            let mut meta = flow.meta.clone();
            meta.dst = Address::new(host, port);
            meta
        });
        let (meta, host) = match &next {
            Some(meta) => (meta, meta.dst.domain()),
            None => {
                if let Some(group) = held.runtime.outbounds.group(next_name)
                    && !matches!(group.policy(), concord_group::Policy::Select { .. })
                {
                    return true;
                }
                (&flow.meta, flow.rule_host().map(AsRef::as_ref))
            }
        };
        match held.runtime.outbounds.preview(next_name, meta, host) {
            concord_group::Resolved::Route { leaf, .. }
            | concord_group::Resolved::Rematch(leaf) => {
                info = leaf.info().clone();
            }
            _ => return false,
        }
    }
    true
}

pub(crate) struct Upstream<'a> {
    pub lookup: &'a dyn UpstreamLookup,
    pub selected: Option<Address>,
}

impl Upstream<'_> {
    /// None asks for bootstrap. Only the hosts pick is shared across different exits.
    pub fn aim(&mut self, rt: &Runtime, flow: &mut FlowState, via: &Decision) -> Option<Address> {
        if let Some(claimed) = via.claimed_target(flow) {
            return Some(claimed);
        }
        let l3 = via.leaf.info().kind.is_l3();
        if l3 && matches!(flow.meta.dst, Address::Socket(_)) {
            return Some(flow.meta.dst.clone());
        }
        let dst = self
            .selected
            .get_or_insert_with(|| stream_target(rt, flow, via));
        (!l3 || dst.ip().is_some()).then(|| dst.clone())
    }
}

#[cfg(test)]
mod tests;
