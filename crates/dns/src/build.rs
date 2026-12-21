use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::outbound::DnsLeaf;
use concord_common::sync::lock;
use concord_common::{DnsMode, EventSink};
use concord_config::dns::{
    DnsConfig, EnhancedMode, FakeIpFilterMode, PolicyEntry, PolicyKey, Upstream, UpstreamScheme,
};
use concord_config::hosts::HostsConfig;

use crate::client::{ClientRef, DisableTypes, EcsClient, Params, RcodeClient, host_port};
use crate::dialer::{BoundListener, Connector, Shared, Via};
use crate::doh::{DohClient, DohTarget};
use crate::doh3::{Doh3Client, PreferH3Client};
use crate::doq::DoqClient;
use crate::dot::DotClient;
use crate::engine::{Resolver, ResolverDeps, ViaCache, rcode_of};
use crate::enhance::Enhancer;
use crate::fakeip::{FakeIpPool, STORE_SIZE, STORED_SIZE};
use crate::hosts::Hosts;
use crate::lru::LruCache;
use crate::matchers::{CidrSet, FilterRule, GeoFallback, Skipper, domain_matchers};
use crate::plain::{PlainClient, Transport};
use crate::resolver::{Group, GroupParts, PolicyItem};
use crate::system::{SystemClient, SystemServers};
use crate::trie::{DomainSet, DomainTrie};
use crate::{DnsError, DomainMatch, IpMatch, RuleEnv};

const FALLBACK_SYSTEM_SERVERS: [&str; 2] = ["114.114.114.114:53", "8.8.8.8:53"];
const MAX_VIA_GROUPS: usize = 8;

fn wrapper_only(key: &str) -> bool {
    matches!(
        key,
        "ecs" | "ecs-override" | "disable-ipv4" | "disable-ipv6"
    ) || key.starts_with("disable-qtype-")
}

/// A client that could not be built, named by the transport the entry was read as: the entry
/// itself may carry an access token in its path.
fn unbuilt(scheme: &str, up: &Upstream, err: std::io::Error) -> DnsError {
    let at = host_port(&up.host, up.port);
    DnsError::config(format!("{scheme}://{at}: {err}"))
}

struct Builder<'a> {
    shared: Arc<Shared>,
    system_client: ClientRef,
    rules: &'a dyn RuleEnv,
    raw: HashMap<String, ClientRef>,
    all: Vec<ClientRef>,
    bootstrap: Option<Arc<Group>>,
    prefer_h3: bool,
}

impl<'a> Builder<'a> {
    fn via(
        config: &DnsConfig,
        rules: &'a dyn RuleEnv,
        system: Arc<SystemServers>,
        shared: Arc<Shared>,
        bootstrap: Arc<Group>,
    ) -> Self {
        let system_client: ClientRef =
            Arc::new(SystemClient::new(system, Arc::clone(&shared), Vec::new()));
        Self {
            shared,
            system_client: Arc::clone(&system_client),
            rules,
            raw: HashMap::new(),
            all: vec![system_client],
            bootstrap: Some(bootstrap),
            prefer_h3: config.prefer_h3,
        }
    }

    fn leaf_lookup(
        &self,
        config: &DnsConfig,
        deps: &ResolverDeps,
        system: Arc<SystemServers>,
        bootstrap: Arc<Group>,
    ) -> Arc<ViaLookup> {
        Arc::new(ViaLookup::new(
            config.clone(),
            Arc::clone(&deps.rules),
            Arc::clone(&deps.events),
            system,
            Arc::clone(&self.shared),
            bootstrap,
        ))
    }

    fn new(config: &DnsConfig, deps: &'a ResolverDeps, system: Arc<SystemServers>) -> Self {
        let shared = Arc::new(Shared::of(deps));
        let default_ns = if config.enable {
            Vec::new()
        } else {
            FALLBACK_SYSTEM_SERVERS
                .iter()
                .filter_map(|text| text.parse::<SocketAddr>().ok())
                .collect()
        };
        let system_client: ClientRef =
            Arc::new(SystemClient::new(system, Arc::clone(&shared), default_ns));
        Self {
            shared,
            system_client: Arc::clone(&system_client),
            rules: deps.rules.as_ref(),
            raw: HashMap::new(),
            all: vec![system_client],
            bootstrap: None,
            prefer_h3: config.prefer_h3,
        }
    }

    fn transport_key(up: &Upstream, via: &Via, bootstrap: bool) -> String {
        let mut params: Vec<(&String, &String)> = up
            .params
            .iter()
            .filter(|(key, _)| !wrapper_only(key))
            .collect();
        params.sort();
        format!(
            "{bootstrap}|{:?}|{}|{}|{}|{via:?}|{params:?}",
            up.scheme, up.host, up.port, up.path
        )
    }

    fn raw_client(&mut self, up: &Upstream, via: Via) -> Result<ClientRef, DnsError> {
        let key = Self::transport_key(up, &via, self.bootstrap.is_some());
        if let Some(client) = self.raw.get(&key) {
            return Ok(Arc::clone(client));
        }
        let is_leaf = matches!(via, Via::Leaf(_));
        let connector = Arc::new(Connector::new(
            Arc::clone(&self.shared),
            via,
            self.bootstrap.clone(),
        ));
        let params = Params(up);
        let client: ClientRef = match &up.scheme {
            UpstreamScheme::Udp => Arc::new(PlainClient::new(
                Transport::Udp,
                up.host.clone(),
                up.port,
                connector,
            )),
            UpstreamScheme::Tcp => Arc::new(PlainClient::new(
                Transport::Tcp,
                up.host.clone(),
                up.port,
                connector,
            )),
            UpstreamScheme::Tls => Arc::new(
                DotClient::new(up.host.clone(), up.port, connector, &params)
                    .map_err(|err| unbuilt("tls", up, err))?,
            ),
            UpstreamScheme::Https | UpstreamScheme::Http => {
                let secure = up.scheme == UpstreamScheme::Https;
                let target = DohTarget {
                    secure,
                    host: up.host.clone(),
                    port: up.port,
                    path: up.path.clone(),
                };
                let scheme = target.scheme();
                let failed = |err| unbuilt(scheme, up, err);
                let h3_only = secure && params.is_true("h3");
                let h3_target = || DohTarget {
                    secure,
                    host: target.host.clone(),
                    port: target.port,
                    path: target.path.clone(),
                };
                if h3_only {
                    Arc::new(Doh3Client::new(target, connector, &params).map_err(failed)?)
                } else if secure && self.prefer_h3 && !is_leaf {
                    let h3 = Arc::new(
                        Doh3Client::new(h3_target(), Arc::clone(&connector), &params)
                            .map_err(failed)?,
                    );
                    let h2 = Arc::new(DohClient::new(target, connector, &params).map_err(failed)?);
                    Arc::new(PreferH3Client::new(h3, h2))
                } else {
                    Arc::new(DohClient::new(target, connector, &params).map_err(failed)?)
                }
            }
            UpstreamScheme::System | UpstreamScheme::Dhcp(_) => Arc::clone(&self.system_client),
            UpstreamScheme::Rcode(code) => Arc::new(RcodeClient::new(rcode_of(*code), &up.host)),
            UpstreamScheme::Quic => Arc::new(
                DoqClient::new(up.host.clone(), up.port, connector, &params)
                    .map_err(|err| unbuilt("quic", up, err))?,
            ),
        };
        self.raw.insert(key, Arc::clone(&client));
        self.all.push(Arc::clone(&client));
        Ok(client)
    }

    fn client(
        &mut self,
        up: &Upstream,
        respect_rules: bool,
        leaf: Option<&DnsLeaf>,
    ) -> Result<ClientRef, DnsError> {
        let via = match leaf {
            Some(leaf) if implicit_leaf_upstream(up, respect_rules) => Via::Leaf(leaf.clone()),
            _ => Via::from_fragment(up.proxy.as_deref(), respect_rules),
        };
        let raw = self.raw_client(up, via)?;
        let params = Params(up);
        Ok(EcsClient::wrap(DisableTypes::wrap(raw, &params), &params))
    }

    fn clients(
        &mut self,
        list: &[Upstream],
        respect_rules: bool,
        leaf: Option<&DnsLeaf>,
    ) -> Result<Vec<ClientRef>, DnsError> {
        list.iter()
            .map(|up| self.client(up, respect_rules, leaf))
            .collect()
    }

    fn policy(
        &mut self,
        entries: &[PolicyEntry],
        respect_rules: bool,
        what: &str,
    ) -> Result<Vec<PolicyItem>, DnsError> {
        self.policy_with(entries, respect_rules, what, None)
    }

    fn policy_with(
        &mut self,
        entries: &[PolicyEntry],
        respect_rules: bool,
        what: &str,
        leaf: Option<&DnsLeaf>,
    ) -> Result<Vec<PolicyItem>, DnsError> {
        let mut items = Vec::new();
        let mut trie: Option<DomainTrie<Vec<ClientRef>>> = None;
        for (index, entry) in entries.iter().enumerate() {
            let clients = self.clients(&entry.servers, respect_rules, leaf)?;
            let matcher = match &entry.key {
                PolicyKey::Domain(pattern) => {
                    trie.get_or_insert_with(DomainTrie::new)
                        .insert(pattern, clients)
                        .map_err(|err| DnsError::config(format!("{what}[{index}]: {err}")))?;
                    continue;
                }
                PolicyKey::GeoSite(name) => self.rules.geosite(name),
                PolicyKey::RuleSet(name) => self.rules.domain_rule_set(name),
            }
            .map_err(|err| DnsError::rule(format!("{what}[{index}]: {err}"), err))?;
            items.extend(trie.take().map(PolicyItem::Trie));
            items.push(PolicyItem::Matcher(matcher, clients));
        }
        items.extend(trie.take().map(PolicyItem::Trie));
        Ok(items)
    }
}

/// A DoH/DoT entry is carried by the asking Leigod leaf only when respect-rules chose it
/// implicitly: no explicit fragment, HTTPS or TLS over TCP (not explicit `#h3=true`), a public
/// IPv4 or host target, and not a local or private resolver.
fn implicit_leaf_upstream(up: &Upstream, respect_rules: bool) -> bool {
    respect_rules
        && matches!(up.scheme, UpstreamScheme::Https | UpstreamScheme::Tls)
        && up.proxy.is_none()
        && !Params(up).is_true("h3")
        && supported_leaf_host(&up.host)
}

fn supported_leaf_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    match host.parse::<IpAddr>() {
        Ok(ip @ IpAddr::V4(_)) => !concord_common::addr::is_non_public(ip),
        Ok(IpAddr::V6(_)) => false,
        Err(_) => !is_local_hostname(host),
    }
}

fn is_local_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || !lower.contains('.')
        || [
            ".localhost",
            ".local",
            ".lan",
            ".internal",
            ".home.arpa",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

#[derive(Default)]
struct Filters {
    domain: Vec<Arc<dyn DomainMatch>>,
    ip: Vec<Arc<dyn IpMatch>>,
}

pub(crate) struct ViaEntry {
    group: Arc<Group>,
    clients: Vec<ClientRef>,
}

struct ViaGroups {
    groups: LruCache<DnsLeaf, Arc<ViaEntry>>,
    alive: Vec<Weak<ViaEntry>>,
}

/// Lazy, bounded groups for `Resolver::lookup_via`: one set of clients per leaf (bounded LRU),
/// one shared bounded answer cache keyed by leaf, with generation invalidation on clear.
pub(crate) struct ViaLookup {
    config: DnsConfig,
    rules: Arc<dyn RuleEnv>,
    events: Arc<dyn EventSink>,
    system: Arc<SystemServers>,
    shared: Arc<Shared>,
    bootstrap: Arc<Group>,
    eligible: bool,
    cache: ViaCache,
    groups: Mutex<ViaGroups>,
}

impl ViaLookup {
    pub(crate) fn new(
        config: DnsConfig,
        rules: Arc<dyn RuleEnv>,
        events: Arc<dyn EventSink>,
        system: Arc<SystemServers>,
        shared: Arc<Shared>,
        bootstrap: Arc<Group>,
    ) -> Self {
        let eligible = config.enable
            && config
                .nameserver
                .iter()
                .chain(config.fallback.iter())
                .chain(
                    config
                        .nameserver_policy
                        .iter()
                        .flat_map(|entry| &entry.servers),
                )
                .any(|up| implicit_leaf_upstream(up, config.respect_rules));
        ViaLookup {
            cache: ViaCache::new(&config),
            config,
            rules,
            events,
            system,
            shared,
            bootstrap,
            eligible,
            groups: Mutex::new(ViaGroups {
                groups: LruCache::new(MAX_VIA_GROUPS),
                alive: Vec::new(),
            }),
        }
    }

    pub(crate) fn applies(&self) -> bool {
        self.eligible
    }

    pub(crate) fn group(&self, leaf: &DnsLeaf) -> std::io::Result<(Arc<Group>, Arc<ViaEntry>)> {
        loop {
            let cached = {
                let mut state = lock(&self.groups);
                state.groups.get(leaf).cloned()
            };
            if let Some(entry) = cached {
                return Ok((Arc::clone(&entry.group), entry));
            }
            let entry = build_via_group(self, leaf).map_err(std::io::Error::other)?;
            let mut state = lock(&self.groups);
            if let Some(existing) = state.groups.get(leaf) {
                return Ok((Arc::clone(&existing.group), Arc::clone(existing)));
            }
            if !entry.group.scoped_current() {
                drop(state);
                continue;
            }
            state.alive.retain(|weak| weak.strong_count() > 0);
            state.alive.push(Arc::downgrade(&entry));
            state.groups.insert(leaf.clone(), entry.clone());
            return Ok((Arc::clone(&entry.group), entry));
        }
    }

    pub(crate) fn clear_cache(&self) {
        let alive: Vec<_> = {
            let mut state = lock(&self.groups);
            self.cache.clear();
            state.groups.clear();
            state.alive.retain(|weak| weak.strong_count() > 0);
            state.alive.iter().filter_map(Weak::upgrade).collect()
        };
        for entry in alive {
            entry.group.clear_flights();
        }
    }

    pub(crate) fn reset_clients(&self) {
        let alive: Vec<_> = {
            let mut state = lock(&self.groups);
            state.alive.retain(|weak| weak.strong_count() > 0);
            state.alive.iter().filter_map(Weak::upgrade).collect()
        };
        for entry in alive {
            for client in &entry.clients {
                client.reset();
            }
        }
    }

    pub(crate) fn cache_usage_try(&self) -> Option<(u64, u64, u64)> {
        self.cache.usage_try()
    }
}

fn build_via_group(via: &ViaLookup, leaf: &DnsLeaf) -> Result<Arc<ViaEntry>, DnsError> {
    let config = &via.config;
    let rules = &*via.rules;
    let mut builder = Builder::via(
        config,
        rules,
        Arc::clone(&via.system),
        Arc::clone(&via.shared),
        Arc::clone(&via.bootstrap),
    );
    let respect = config.respect_rules;
    let main = builder.clients(&config.nameserver, respect, Some(leaf))?;
    let policy = builder.policy_with(
        &config.nameserver_policy,
        respect,
        "dns.nameserver-policy",
        Some(leaf),
    )?;
    let fallback = builder.clients(&config.fallback, respect, Some(leaf))?;
    let filters = fallback_filters(config, rules)?;
    let parts = GroupParts {
        main,
        fallback,
        fallback_domain: filters.domain,
        fallback_ip: filters.ip,
        fallback_lazy: config.fallback_lazy_query,
        policy: Arc::new(policy),
        cache_algorithm: config.cache_algorithm,
        cache_size: config.cache_max_size,
        ipv6_timeout: Duration::from_millis(u64::from(config.ipv6_timeout)),
        tasks: builder.shared.tasks.clone(),
    };
    let group = Group::new_scoped(parts, Arc::clone(&via.events), via.cache.scoped(leaf));
    Ok(Arc::new(ViaEntry {
        group,
        clients: builder.all,
    }))
}

fn fallback_filters(config: &DnsConfig, rules: &dyn RuleEnv) -> Result<Filters, DnsError> {
    let mut filters = Filters {
        domain: Vec::new(),
        ip: Vec::new(),
    };
    if config.fallback.is_empty() {
        return Ok(filters);
    }
    let source = &config.fallback_filter;
    if source.geoip && source.geoip_code.is_empty() {
        tracing::warn!(
            "DNS fallback-filter.geoip is on without a geoip-code; the GeoIP filter is skipped"
        );
    } else if source.geoip {
        let lookup = rules.geoip().map_err(|err| {
            DnsError::rule(format!("load GeoIP dns fallback filter error, {err}"), err)
        })?;
        filters
            .ip
            .push(Arc::new(GeoFallback::new(lookup, &source.geoip_code)));
    }
    if !source.ipcidr.is_empty() {
        filters
            .ip
            .push(Arc::new(CidrSet::new(source.ipcidr.clone())));
    }
    if !source.domain.is_empty() {
        let mut set = DomainSet::new();
        for (index, pattern) in source.domain.iter().enumerate() {
            set.insert(pattern).map_err(|err| {
                DnsError::config(format!("DNS FallbackDomain[{index}] format error: {err}"))
            })?;
        }
        filters.domain.push(Arc::new(set));
    }
    for (index, name) in source.geosite.iter().enumerate() {
        filters.domain.push(rules.geosite(name).map_err(|err| {
            DnsError::rule(
                format!("DNS FallbackGeosite[{index}] format error: {err}"),
                err,
            )
        })?);
    }
    Ok(filters)
}

fn skipper(config: &DnsConfig, rules: &dyn RuleEnv) -> Result<Skipper, DnsError> {
    if config.fake_ip_filter_mode == FakeIpFilterMode::Rule {
        let compiled = config
            .fake_ip_filter_rules
            .iter()
            .map(|def| FilterRule::compile(def, rules))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Skipper::Rules(compiled));
    }
    Ok(Skipper::Hosts {
        matchers: domain_matchers(&config.fake_ip_filter, "dns.fake-ip-filter", rules)?,
        whitelist: config.fake_ip_filter_mode == FakeIpFilterMode::Whitelist,
    })
}

fn enhancer(
    config: &DnsConfig,
    ipv6: bool,
    stored: bool,
    rules: &dyn RuleEnv,
    previous: Option<&Resolver>,
) -> Result<Enhancer, DnsError> {
    if !config.enable {
        return Ok(Enhancer::plain(config.use_hosts, ipv6));
    }
    // The previous resolver keeps answering until this one is installed: one pool for both,
    // or its later addresses are handed out again here.
    let pool = |range, old: Option<&Arc<FakeIpPool>>| {
        let new = FakeIpPool::with_size(range, if stored { STORED_SIZE } else { STORE_SIZE })?;
        Ok::<_, DnsError>(match old {
            Some(old) if old.allocates_like(&new) => Arc::clone(old),
            _ => Arc::new(new),
        })
    };
    let mut enhancer = Enhancer::plain(config.use_hosts, ipv6);
    match config.enhanced_mode {
        EnhancedMode::Normal => return Ok(enhancer),
        EnhancedMode::RedirHost => enhancer.mode = DnsMode::RedirHost,
        EnhancedMode::FakeIp => {
            enhancer.mode = DnsMode::FakeIp;
            enhancer.skipper = Some(skipper(config, rules)?);
            enhancer.fake_ttl = config.fake_ip_ttl.max(1);
            let old4 = previous.and_then(|old| old.enhancer.pool4.as_ref());
            let old6 = previous.and_then(|old| old.enhancer.pool6.as_ref());
            let (v4, v6) = config
                .fake_ip_ranges(ipv6)
                .map_err(|err| DnsError::config(err.to_string()))?;
            enhancer.pool4 = v4.map(|r| pool(r, old4)).transpose()?;
            enhancer.pool6 = v6.map(|r| pool(r, old6)).transpose()?;
        }
    }
    Ok(enhancer.with_mapping())
}

impl Resolver {
    /// Builds everything from the configuration; nothing is dialed until the
    /// first question.
    pub fn new(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
    ) -> Result<Arc<Self>, DnsError> {
        Self::replacing(config, hosts, deps, None, None)
    }

    /// As `new`, for the resolver that will take over from `previous`.
    /// `bound` reads the engine's live listener, which can change after the resolver is built.
    pub fn replacing(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
        previous: Option<&Resolver>,
        bound: Option<BoundListener>,
    ) -> Result<Arc<Self>, DnsError> {
        let system = Arc::new(SystemServers::new(deps.platform.clone()));
        let own = match &deps.mesh {
            Some(_) => {
                let own = deps.for_own_lookups();
                let listener = bound.filter(|_| config.enhanced_mode == EnhancedMode::FakeIp);
                let system = system.clone();
                Some(Self::assemble(
                    config, hosts, own, None, system, None, listener,
                )?)
            }
            None => None,
        };
        Self::assemble(config, hosts, deps, own, system, previous, None)
    }

    fn assemble(
        config: &DnsConfig,
        hosts: &HostsConfig,
        deps: ResolverDeps,
        own: Option<Arc<Self>>,
        system: Arc<SystemServers>,
        previous: Option<&Resolver>,
        listener: Option<BoundListener>,
    ) -> Result<Arc<Self>, DnsError> {
        let mut builder = Builder::new(config, &deps, system.clone());
        let tasks = builder.shared.tasks.clone();
        let timeout = Duration::from_millis(u64::from(config.ipv6_timeout));
        let parts =
            |main, fallback, filters: Filters, lazy, policy, config: &DnsConfig| GroupParts {
                main,
                fallback,
                fallback_domain: filters.domain,
                fallback_ip: filters.ip,
                fallback_lazy: lazy,
                policy: Arc::new(policy),
                cache_algorithm: config.cache_algorithm,
                cache_size: config.cache_max_size,
                ipv6_timeout: timeout,
                tasks: tasks.clone(),
            };
        let no_filters = || Filters::default();
        let events = &deps.events;
        let plain = |clients| {
            let parts = parts(clients, Vec::new(), no_filters(), false, Vec::new(), config);
            Group::new(parts, Arc::clone(events))
        };

        let ipv6 = config.ipv6 && deps.ipv6;
        let rules = deps.rules.as_ref();
        let enhancer = enhancer(config, ipv6, deps.store_fake_ip, rules, previous)?;
        let hosts = Hosts::from_config(hosts, config.enable && config.use_system_hosts)?;

        if !config.enable {
            let main = plain(vec![Arc::clone(&builder.system_client)]);
            return Ok(Arc::new(Resolver {
                default: Arc::clone(&main),
                main,
                proxy: None,
                direct: None,
                hosts,
                enhancer,
                ipv6: AtomicBool::new(deps.ipv6),
                clients: builder.all,
                system,
                dial: builder.shared,
                scripts: crate::scripted::ScriptAnswers::new(deps.scripts),
                mesh: deps.mesh.clone(),
                via: None,
                own,
            }));
        }

        let default_clients = builder.clients(&config.default_nameserver, false, None)?;
        let default = plain(default_clients);
        builder.bootstrap = Some(Arc::clone(&default));

        let respect = config.respect_rules;
        let main_clients = builder.clients(&config.nameserver, respect, None)?;
        let main_policy =
            builder.policy(&config.nameserver_policy, respect, "dns.nameserver-policy")?;
        let fallback = builder.clients(&config.fallback, respect, None)?;
        let filters = fallback_filters(config, deps.rules.as_ref())?;
        let main = Group::new(
            parts(
                main_clients,
                fallback,
                filters,
                config.fallback_lazy_query,
                main_policy,
                config,
            ),
            Arc::clone(&deps.events),
        );

        let proxy = if config.proxy_server_nameserver.is_empty() {
            None
        } else {
            let clients = builder.clients(&config.proxy_server_nameserver, false, None)?;
            let policy = builder.policy(
                &config.proxy_server_nameserver_policy,
                false,
                "dns.proxy-server-nameserver-policy",
            )?;
            Some(Group::new(
                parts(clients, Vec::new(), no_filters(), false, policy, config),
                Arc::clone(&deps.events),
            ))
        };

        let direct = if config.direct_nameserver.is_empty() {
            None
        } else {
            let clients = builder.clients(&config.direct_nameserver, false, None)?;
            let mut direct_parts =
                parts(clients, Vec::new(), no_filters(), false, Vec::new(), config);
            if config.direct_nameserver_follow_policy {
                direct_parts.policy = main.policy();
            }
            Some(Group::new(direct_parts, Arc::clone(&deps.events)))
        };

        let via = builder.leaf_lookup(config, &deps, Arc::clone(&system), Arc::clone(&default));
        let resolver = Arc::new(Resolver {
            via: Some(via),
            main,
            proxy,
            direct,
            default,
            hosts,
            enhancer,
            ipv6: AtomicBool::new(deps.ipv6),
            clients: builder.all,
            system,
            dial: builder.shared,
            scripts: crate::scripted::ScriptAnswers::new(deps.scripts),
            mesh: deps.mesh.clone(),
            own,
        });
        if let Some(bound) = listener {
            resolver
                .dial
                .listener
                .get_or_init(|| (bound, Arc::downgrade(&resolver)));
        }
        Ok(resolver)
    }
}
