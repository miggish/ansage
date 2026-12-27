//! The config without secrets and free text, for `ansage report`.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use ansage_bgp::wire::Prefix;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::IgnoredAny};

use crate::anonymize::{Anonymize, Anonymizer, anonymize};

use super::{
    Action, Community, Config, ExportPolicy, Family, Filter, History, ImportPolicy, Kernel,
    LargeCommunityValue, Neighbor, NeighborRole, PrefixRange, RouteSource, Rpki, Rule,
};

/// Stands for a value that was set and is not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removed;

pub const REMOVED: &str = "<removed>";

impl Serialize for Removed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REMOVED)
    }
}

impl<'de> Deserialize<'de> for Removed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| Self)
    }
}

/// [`Config`] as it may leave the host. Both directions of the control
/// socket use this type, so nothing else gets into a report.
#[derive(Debug, Serialize, Deserialize)]
pub struct SharedConfig {
    asn: u32,
    router_id: Ipv4Addr,
    hold_time: u16,
    connect_retry: u64,
    max_connect_retry: u64,
    announce: Vec<Written<Prefix>>,
    announce_managed: Vec<Written<Prefix>>,
    max_prefix_restart: u64,
    control_socket: SocketPath,
    listen: Vec<SocketAddr>,
    graceful_restart: bool,
    restart_time: u16,
    drain_time: u64,
    metrics_listen: Option<SocketAddr>,
    kernel: Option<SharedKernel>,
    /// Missing in reports before 0.10.
    rpki: Option<SharedRpki>,
    history: SharedHistory,
    #[serde(rename = "neighbor")]
    neighbors: Vec<SharedNeighbor>,
    #[serde(rename = "filter")]
    filters: BTreeMap<String, Vec<SharedRule>>,
}

/// A path can hold a user name.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SocketPath {
    Default,
    Off,
    Custom,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharedRpki {
    caches: Vec<SocketAddr>,
    startup_wait: u16,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharedKernel {
    table: u32,
    metric: u32,
    families: Vec<Family>,
    resolve_via_default: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharedHistory {
    events: u32,
    route_events: u32,
    persist: bool,
    persist_routes: bool,
    max_size_mb: u32,
    max_days: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharedNeighbor {
    address: IpAddr,
    port: u16,
    asn: u32,
    hold_time: Option<u16>,
    description: Option<Removed>,
    next_hop_ipv4: Option<Ipv4Addr>,
    next_hop_ipv6: Option<Ipv6Addr>,
    next_hop_ipv6_link_local: Option<Ipv6Addr>,
    extended_next_hop: bool,
    import: ImportPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki: Option<super::OriginPolicy>,
    max_prefixes_ipv4: Option<u32>,
    max_prefixes_ipv6: Option<u32>,
    export: ExportPolicy,
    role: Option<NeighborRole>,
    strict_role: bool,
    default_route: bool,
    password: Option<Removed>,
    password_file: Option<Removed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bfd: Option<super::Bfd>,
    ttl_security: Option<u8>,
    graceful_restart: Option<bool>,
    restart_time: Option<u16>,
    passive: bool,
    drain_prepend: u8,
    install: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharedRule {
    source: Option<RouteSource>,
    from_role: Vec<NeighborRole>,
    from_neighbor: Vec<IpAddr>,
    prefixes: Vec<Written<PrefixRange>>,
    origin_as: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki: Option<super::OriginState>,
    as_path_contains: Vec<u32>,
    as_path_max_len: Option<u32>,
    communities: Vec<Written<Community>>,
    large_communities: Vec<Written<LargeCommunityValue>>,
    action: Action,
    prepend: u8,
    add_communities: Vec<Written<Community>>,
    remove_communities: Vec<Written<Community>>,
    add_large_communities: Vec<Written<LargeCommunityValue>>,
    remove_large_communities: Vec<Written<LargeCommunityValue>>,
    med: Option<u32>,
    local_pref: Option<u32>,
}

anonymize!(SharedConfig {
    replace: [
        router_id,
        announce,
        announce_managed,
        listen,
        metrics_listen,
        rpki,
        neighbors,
        filters
    ],
    asn: [asn],
    keep: [
        hold_time,
        connect_retry,
        max_connect_retry,
        max_prefix_restart,
        control_socket,
        graceful_restart,
        restart_time,
        drain_time,
        kernel,
        history,
    ],
});

anonymize!(SharedRpki {
    replace: [caches],
    asn: [],
    keep: [startup_wait],
});

anonymize!(SharedNeighbor {
    replace: [
        address,
        next_hop_ipv4,
        next_hop_ipv6,
        next_hop_ipv6_link_local,
        import,
        export
    ],
    asn: [asn],
    keep: [
        port,
        hold_time,
        description,
        extended_next_hop,
        rpki,
        max_prefixes_ipv4,
        max_prefixes_ipv6,
        role,
        strict_role,
        default_route,
        password,
        password_file,
        bfd,
        ttl_security,
        graceful_restart,
        restart_time,
        passive,
        drain_prepend,
        install,
    ],
});

anonymize!(SharedRule {
    replace: [
        from_neighbor,
        prefixes,
        communities,
        large_communities,
        add_communities,
        remove_communities,
        add_large_communities,
        remove_large_communities,
    ],
    asn: [origin_as, as_path_contains],
    keep: [
        source,
        rpki,
        from_role,
        as_path_max_len,
        action,
        prepend,
        med,
        local_pref
    ],
});

/// The filters by name.
impl Anonymize for BTreeMap<String, Vec<SharedRule>> {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        *self = std::mem::take(self)
            .into_iter()
            .map(|(name, mut rules)| {
                rules.anonymize(with);
                (with.filter(&name), rules)
            })
            .collect();
    }
}

impl<T: Anonymize> Anonymize for Written<T> {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.0.anonymize(with);
    }
}

// The patterns below name every field without `..`: a new setting does not
// compile until someone decides whether it may be shared.

impl From<&Config> for SharedConfig {
    fn from(config: &Config) -> Self {
        let Config {
            asn,
            router_id,
            hold_time,
            connect_retry,
            max_connect_retry,
            announce,
            announce_managed,
            max_prefix_restart,
            control_socket,
            listen,
            graceful_restart,
            restart_time,
            drain_time,
            metrics_listen,
            kernel,
            rpki,
            history,
            neighbors,
            filters,
            // The file as written, with comments and passwords.
            original: _,
        } = config;
        Self {
            asn: *asn,
            router_id: *router_id,
            hold_time: *hold_time,
            connect_retry: *connect_retry,
            max_connect_retry: *max_connect_retry,
            announce: written(announce),
            announce_managed: written(announce_managed),
            max_prefix_restart: *max_prefix_restart,
            control_socket: match control_socket.to_str() {
                Some("") => SocketPath::Off,
                Some(super::DEFAULT_CONTROL_SOCKET) => SocketPath::Default,
                _ => SocketPath::Custom,
            },
            listen: listen.clone(),
            graceful_restart: *graceful_restart,
            restart_time: *restart_time,
            drain_time: *drain_time,
            metrics_listen: *metrics_listen,
            kernel: kernel.as_ref().map(Into::into),
            rpki: rpki.as_ref().map(Into::into),
            history: history.into(),
            neighbors: neighbors.iter().map(Into::into).collect(),
            filters: filters
                .iter()
                .map(|(name, Filter { rules })| {
                    (name.clone(), rules.iter().map(Into::into).collect())
                })
                .collect(),
        }
    }
}

impl From<&Rpki> for SharedRpki {
    fn from(rpki: &Rpki) -> Self {
        let Rpki {
            caches,
            startup_wait,
        } = rpki;
        Self {
            caches: caches.clone(),
            startup_wait: *startup_wait,
        }
    }
}

impl From<&Kernel> for SharedKernel {
    fn from(kernel: &Kernel) -> Self {
        let Kernel {
            table,
            metric,
            families,
            resolve_via_default,
        } = kernel;
        Self {
            table: *table,
            metric: *metric,
            families: families.clone(),
            resolve_via_default: *resolve_via_default,
        }
    }
}

impl From<&History> for SharedHistory {
    fn from(history: &History) -> Self {
        let History {
            events,
            route_events,
            persist,
            persist_routes,
            max_size_mb,
            max_days,
        } = history;
        Self {
            events: *events,
            route_events: *route_events,
            persist: *persist,
            persist_routes: *persist_routes,
            max_size_mb: *max_size_mb,
            max_days: *max_days,
        }
    }
}

impl From<&Neighbor> for SharedNeighbor {
    fn from(neighbor: &Neighbor) -> Self {
        let Neighbor {
            address,
            port,
            asn,
            hold_time,
            description,
            next_hop_ipv4,
            next_hop_ipv6,
            next_hop_ipv6_link_local,
            extended_next_hop,
            import,
            rpki,
            max_prefixes_ipv4,
            max_prefixes_ipv6,
            export,
            role,
            strict_role,
            default_route,
            password,
            password_file,
            bfd,
            ttl_security,
            graceful_restart,
            restart_time,
            passive,
            drain_prepend,
            install,
        } = neighbor;
        Self {
            address: *address,
            port: *port,
            asn: *asn,
            hold_time: *hold_time,
            description: description.as_ref().map(|_| Removed),
            next_hop_ipv4: *next_hop_ipv4,
            next_hop_ipv6: *next_hop_ipv6,
            next_hop_ipv6_link_local: *next_hop_ipv6_link_local,
            extended_next_hop: *extended_next_hop,
            import: import.clone(),
            rpki: *rpki,
            max_prefixes_ipv4: *max_prefixes_ipv4,
            max_prefixes_ipv6: *max_prefixes_ipv6,
            export: export.clone(),
            role: *role,
            strict_role: *strict_role,
            default_route: *default_route,
            // Loading the config also puts the key from a file here.
            password: password
                .as_ref()
                .filter(|_| password_file.is_none())
                .map(|_| Removed),
            password_file: password_file.as_ref().map(|_| Removed),
            bfd: *bfd,
            ttl_security: *ttl_security,
            graceful_restart: *graceful_restart,
            restart_time: *restart_time,
            passive: *passive,
            drain_prepend: *drain_prepend,
            install: *install,
        }
    }
}

impl From<&Rule> for SharedRule {
    fn from(rule: &Rule) -> Self {
        let Rule {
            source,
            from_role,
            from_neighbor,
            prefixes,
            origin_as,
            rpki,
            as_path_contains,
            as_path_max_len,
            communities,
            large_communities,
            action,
            prepend,
            add_communities,
            remove_communities,
            add_large_communities,
            remove_large_communities,
            med,
            local_pref,
        } = rule;
        Self {
            source: *source,
            from_role: from_role.clone(),
            from_neighbor: from_neighbor.clone(),
            prefixes: written(prefixes),
            origin_as: origin_as.clone(),
            rpki: *rpki,
            as_path_contains: as_path_contains.clone(),
            as_path_max_len: *as_path_max_len,
            communities: written(communities),
            large_communities: written(large_communities),
            action: *action,
            prepend: *prepend,
            add_communities: written(add_communities),
            remove_communities: written(remove_communities),
            add_large_communities: written(add_large_communities),
            remove_large_communities: written(remove_large_communities),
            med: *med,
            local_pref: *local_pref,
        }
    }
}

/// A value in the form the config file has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Written<T>(T);

fn written<T: Copy>(values: &[T]) -> Vec<Written<T>> {
    values.iter().copied().map(Written).collect()
}

impl<T> Serialize for Written<T>
where
    Self: fmt::Display,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Written<Prefix> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map(Self).map_err(serde::de::Error::custom)
    }
}

macro_rules! read_like_the_file {
    ($($type:ty),*) => {$(
        impl<'de> Deserialize<'de> for Written<$type> {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                <$type>::deserialize(deserializer).map(Self)
            }
        }
    )*};
}
read_like_the_file!(PrefixRange, Community, LargeCommunityValue);

impl fmt::Display for Written<Prefix> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for Written<PrefixRange> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let PrefixRange {
            prefix,
            min_len,
            max_len,
        } = self.0;
        write!(f, "{prefix}")?;
        if (min_len, max_len) != (prefix.prefix_len(), prefix.prefix_len()) {
            write!(f, " ge {min_len} le {max_len}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Written<Community> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Community(value) = self.0;
        write!(f, "{}:{}", value >> 16, value & 0xffff)
    }
}

impl fmt::Display for Written<LargeCommunityValue> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let LargeCommunityValue(c) = self.0;
        write!(
            f,
            "{}:{}:{}",
            c.global_admin, c.local_data_1, c.local_data_2
        )
    }
}
