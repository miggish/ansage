//! `ansage report`: one file with what is needed to look into a problem.
//!
//! It may be shared, so nothing is copied from a reply as it is. Every
//! section is read into a type below that has only fields which may be
//! shared, and text goes through [`Checked`] or is [`Removed`].

mod text;

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{ErrorKind, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use ansage_bgp::wire::Prefix;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::client::{self, ClientError};
use crate::{
    anonymize::{Anonymize, Anonymizer, anonymize},
    config::{
        Config, ConfigError, DEFAULT_CONTROL_SOCKET, ExportPolicy, ImportPolicy, NeighborRole,
        REMOVED, Removed, SharedConfig,
    },
    control::{
        NO_KERNEL, TOO_MANY,
        proto::{Authorization, Evidence, HistoryRequest, OriginCheck, Request, RpkiStatus},
    },
    history::{Kind, time},
    output::{errln, out, outln},
    peer::status::Timestamp,
};
use text::{Checked, DownText, Interface, Issue, Release, Word};

const NOTE: &str = "Values shown as <removed> were set and are left out. Times are in milliseconds since 1970 (UTC).";
const MADE_UP: &str = "Addresses, prefixes, AS numbers, filter names and interface names are made up, the same way in the whole report. They belong to nobody involved.";

/// Raised when a field changes its meaning or goes away.
const SCHEMA_VERSION: u32 = 1;
/// The newest events about sessions and our own prefixes.
const EVENTS: usize = 200;
/// For all answers together; the slowest request, about the last reload, can
/// take 20 s.
const TIMEOUT: Duration = Duration::from_secs(40);
/// How long to try again while the daemon has too many clients.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// The packaged config, when neither `--config` nor the daemon names one.
const PACKAGED_CONFIG: &str = "/etc/ansage/ansage.toml";

#[derive(Serialize)]
pub struct Report {
    schema_version: u32,
    /// UTC.
    generated_at: String,
    cli_version: &'static str,
    /// None: there is no summary.
    daemon_version: Option<Checked<Release>>,
    /// Addresses, AS numbers and names are made up.
    anonymized: bool,
    note: String,
    /// Not in the report: free text cannot be redacted reliably.
    log_command: &'static str,
    /// Sections that are null, and why.
    unavailable: BTreeMap<&'static str, String>,
    sections: Sections,
}

#[derive(Default, Serialize)]
struct Sections {
    system: Option<System>,
    /// What the daemon runs with.
    running_config: Option<SharedConfig>,
    /// What the file says now; the daemon may not have loaded it.
    config_on_disk: Option<OnDisk>,
    summary: Option<Summary>,
    doctor: Option<Doctor>,
    neighbors: Option<Vec<Neighbor>>,
    kernel_routes: Option<KernelRoutes>,
    reload: Option<Reload>,
    events: Option<Events>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki_rejections: Option<Vec<Event>>,
}

#[derive(Serialize)]
struct OnDisk {
    source: Source,
    /// Whether the running daemon was started with this file; None: unknown.
    is_daemons_file: Option<bool>,
    /// The config is complete, but the daemon could not load it like this.
    problem: Option<String>,
    config: SharedConfig,
}

/// Who named the config file.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
enum Source {
    #[serde(rename = "--config")]
    Option,
    #[serde(rename = "the running ansage")]
    Daemon,
    #[serde(rename = "the default, as no ansage is running")]
    Packaged,
}

#[derive(Serialize)]
struct System {
    os: Option<String>,
    kernel: Option<String>,
    arch: &'static str,
}

#[derive(Serialize, Deserialize)]
struct Summary {
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki: Option<RpkiStatus>,
    #[serde(skip_serializing)]
    version: Checked<Release>,
    asn: u32,
    router_id: Ipv4Addr,
    started: u64,
    now: u64,
    rib: RouteCounts,
    announce: Vec<Checked<Prefix>>,
    #[serde(default)]
    leases: Vec<Lease>,
    #[serde(default)]
    managed: Vec<Managed>,
    drained: Option<u64>,
    #[serde(default)]
    drained_prefixes: Vec<Drained>,
}

#[derive(Serialize, Deserialize)]
struct RouteCounts {
    prefixes_ipv4: u64,
    prefixes_ipv6: u64,
    attr_sets: u64,
}

#[derive(Serialize, Deserialize)]
struct Lease {
    prefix: Checked<Prefix>,
    remaining_seconds: u64,
}

#[derive(Serialize, Deserialize)]
struct Managed {
    prefix: Checked<Prefix>,
    announced: bool,
}

#[derive(Serialize, Deserialize)]
struct Drained {
    prefix: Checked<Prefix>,
    since: u64,
}

#[derive(Serialize, Deserialize)]
struct Doctor {
    healthy: bool,
    issues: Vec<Checked<Issue>>,
    /// None: the daemon is too old for hints.
    hints: Option<Vec<Hint>>,
    peers: u64,
    disabled: u64,
}

#[derive(Serialize, Deserialize)]
struct Hint {
    id: Checked<Word>,
    neighbor: Option<SocketAddr>,
    #[serde(default)]
    prefixes: Vec<Checked<Prefix>>,
    family: Option<Checked<Word>>,
    rejected: Option<u64>,
    reason: Option<Checked<Word>>,
}

#[derive(Serialize, Deserialize)]
struct Neighbor {
    neighbor: Configured,
    status: Status,
    counters: Counters,
    rib: Option<NeighborRoutes>,
}

#[derive(Serialize, Deserialize)]
struct Configured {
    id: u32,
    address: SocketAddr,
    asn: u32,
    description: Option<Removed>,
    import: ImportPolicy,
    export: ExportPolicy,
    role: Option<NeighborRole>,
    default_route: bool,
    max_prefixes_ipv4: Option<u32>,
    max_prefixes_ipv6: Option<u32>,
    tcp_md5: bool,
    ttl_security: Option<u8>,
    graceful_restart: Option<u16>,
}

#[derive(Serialize, Deserialize)]
struct Status {
    #[serde(skip_serializing_if = "Option::is_none")]
    bfd: Option<Checked<Word>>,
    state: Checked<Word>,
    since: u64,
    local: Option<SocketAddr>,
    session: Option<Session>,
    last_down: Option<LastDown>,
    last_error: Option<LastError>,
    backoff_ms: u64,
    next_connect: Option<u64>,
    disabled: bool,
}

#[derive(Serialize, Deserialize)]
struct Session {
    asn: u32,
    bgp_id: Ipv4Addr,
    hold_time: u16,
    families: Vec<Checked<Word>>,
    route_refresh: bool,
    four_octet_as: bool,
    extended_message: bool,
    extended_next_hop: bool,
    ibgp: bool,
    graceful_restart: Option<GracefulRestart>,
    peer_graceful_restart: Option<GracefulRestart>,
    peer_role: Option<Checked<Word>>,
}

#[derive(Serialize, Deserialize)]
struct GracefulRestart {
    restart_time: u16,
    notification: bool,
    restarting: bool,
    forwarding: Vec<Checked<Word>>,
}

#[derive(Serialize, Deserialize)]
struct LastDown {
    at: u64,
    reason: Checked<Word>,
    notification: Option<NotificationCodes>,
}

/// The codes say what happened; the texts and the data come from the
/// neighbor.
#[derive(Serialize, Deserialize)]
struct NotificationCodes {
    code: u8,
    subcode: u8,
    /// None: it was empty.
    #[serde(default, deserialize_with = "unless_empty")]
    data: Option<Removed>,
    shutdown_text: Option<Removed>,
}

fn unless_empty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Removed>, D::Error> {
    let text = Option::<String>::deserialize(deserializer)?;
    Ok(text.filter(|t| !t.is_empty()).map(|_| Removed))
}

#[derive(Serialize, Deserialize)]
struct LastError {
    at: u64,
    message: Checked<DownText>,
}

#[derive(Serialize, Deserialize)]
struct Counters {
    messages_in: Messages,
    messages_out: Messages,
    prefixes_announced: u64,
    prefixes_withdrawn: u64,
    malformed_updates: u64,
    discarded_attributes: u64,
    decode_errors: u64,
    control_drops: u64,
    data_drops: u64,
    connect_attempts: u64,
    connect_failures: u64,
    incoming_accepted: u64,
    incoming_rejected: u64,
    established: u64,
}

#[derive(Serialize, Deserialize)]
struct Messages {
    open: u64,
    update: u64,
    notification: u64,
    keepalive: u64,
    route_refresh: u64,
}

#[derive(Serialize, Deserialize)]
struct NeighborRoutes {
    received_ipv4: u64,
    received_ipv6: u64,
    advertised_ipv4: u64,
    advertised_ipv6: u64,
    pending: u64,
    initial_sync_done: bool,
    torn_down: bool,
    stale: u64,
}

#[derive(Serialize)]
#[serde(untagged)]
enum KernelRoutes {
    /// No `[kernel]` in the config.
    Off {
        enabled: bool,
    },
    On(KernelStatus),
}

#[derive(Serialize, Deserialize)]
struct KernelStatus {
    table: u32,
    metric: u32,
    resolve_via_default: bool,
    installed_ipv4: u64,
    installed_ipv6: u64,
    failed: u64,
    unresolved: u64,
    shadowed: u64,
    adopted: u64,
    next_hops: Vec<NextHop>,
    /// By errno name.
    errors: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
struct NextHop {
    address: IpAddr,
    link_local: Option<IpAddr>,
    link_dev: Option<Checked<Interface>>,
    id: u32,
    via: Option<IpAddr>,
    dev: Option<Checked<Interface>>,
    routes: u64,
}

#[derive(Serialize, Deserialize)]
struct Reload {
    outcome: Checked<Word>,
    remaining_seconds: Option<u64>,
    /// Can quote the config file.
    error: Option<Removed>,
    disk: Checked<Word>,
    recovery: Checked<Word>,
}

#[derive(Serialize, Deserialize)]
struct Events {
    started: u64,
    now: u64,
    more: bool,
    /// Saved events from before this time are gone.
    deleted_before: Option<u64>,
    events: Vec<Event>,
}

/// An event, a gap or a start of the daemon.
#[derive(Serialize, Deserialize)]
struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    rpki: Option<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    at: Option<u64>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<Kind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<Checked<Prefix>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    neighbor: Option<Checked<IpAddr>>,
    /// Neighbors can share an address. Counted anew by every run.
    #[serde(skip_serializing_if = "Option::is_none")]
    neighbor_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Checked<Word>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<Checked<Word>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<Checked<Word>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<Removed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Kept only if [`Event::is_session`].
    reason: Option<Checked<DownText>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gap: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    started: Option<u64>,
}

impl Event {
    /// Its reason comes from ansage. All others are the operator's words.
    fn is_session(&self) -> bool {
        self.kind == Some(Kind::Neighbor) && self.state.is_some() && self.action.is_none()
    }
}

anonymize!(Sections {
    replace: [
        running_config,
        config_on_disk,
        summary,
        doctor,
        neighbors,
        kernel_routes,
        events,
        rpki_rejections
    ],
    asn: [],
    keep: [system, reload],
});

anonymize!(OnDisk {
    replace: [config],
    asn: [],
    keep: [source, is_daemons_file, problem],
});

anonymize!(RpkiStatus {
    replace: [caches, source, examples, own_examples],
    asn: [],
    keep: [
        synced,
        serial,
        expires_in_seconds,
        vrps_ipv4,
        vrps_ipv6,
        rechecking,
        retained_valid,
        retained_invalid,
        retained_not_found,
        rejected,
        invalid_own
    ]
});
anonymize!(OriginCheck {
    replace: [prefix, evidence],
    asn: [],
    keep: [neighbor_id]
});
anonymize!(Authorization {
    replace: [prefix],
    asn: [asn],
    keep: [max_len]
});
impl Anonymize for Evidence {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        let Self {
            state: _,
            origin_asn,
            covering: _,
            vrps,
        } = self;
        if let Some(asn) = origin_asn {
            with.as_numbers(asn);
        }
        vrps.anonymize(with);
    }
}
anonymize!(Summary {
    replace: [rpki, router_id, announce, leases, managed, drained_prefixes],
    asn: [asn],
    keep: [version, started, now, rib, drained],
});

anonymize!(Lease {
    replace: [prefix],
    asn: [],
    keep: [remaining_seconds],
});

anonymize!(Managed {
    replace: [prefix],
    asn: [],
    keep: [announced],
});

anonymize!(Drained {
    replace: [prefix],
    asn: [],
    keep: [since],
});

anonymize!(Doctor {
    replace: [issues, hints],
    asn: [],
    keep: [healthy, peers, disabled],
});

anonymize!(Hint {
    replace: [neighbor, prefixes],
    asn: [],
    keep: [id, family, rejected, reason],
});

anonymize!(Neighbor {
    replace: [neighbor, status],
    asn: [],
    keep: [counters, rib],
});

anonymize!(Configured {
    replace: [address, import, export],
    asn: [asn],
    keep: [
        id,
        description,
        role,
        default_route,
        max_prefixes_ipv4,
        max_prefixes_ipv6,
        tcp_md5,
        ttl_security,
        graceful_restart,
    ],
});

anonymize!(Status {
    replace: [local, session],
    asn: [],
    keep: [
        state,
        bfd,
        since,
        last_down,
        last_error,
        backoff_ms,
        next_connect,
        disabled
    ],
});

anonymize!(Session {
    replace: [bgp_id],
    asn: [asn],
    keep: [
        hold_time,
        families,
        route_refresh,
        four_octet_as,
        extended_message,
        extended_next_hop,
        ibgp,
        graceful_restart,
        peer_graceful_restart,
        peer_role,
    ],
});

anonymize!(KernelStatus {
    replace: [next_hops],
    asn: [],
    keep: [
        table,
        metric,
        resolve_via_default,
        installed_ipv4,
        installed_ipv6,
        failed,
        unresolved,
        shadowed,
        adopted,
        errors,
    ],
});

anonymize!(NextHop {
    replace: [address, link_local, link_dev, via, dev],
    asn: [],
    keep: [id, routes],
});

anonymize!(Events {
    replace: [events],
    asn: [],
    keep: [started, now, more, deleted_before],
});

anonymize!(Event {
    replace: [rpki, prefix, neighbor],
    asn: [],
    keep: [
        seq,
        at,
        kind,
        neighbor_id,
        state,
        action,
        source,
        user,
        reason,
        gap,
        before,
        started
    ],
});

impl Anonymize for Report {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.sections.anonymize(with);
        self.anonymized = true;
        self.note = format!("{NOTE} {MADE_UP}");
    }
}

impl Anonymize for KernelRoutes {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        match self {
            Self::Off { .. } => {}
            Self::On(status) => status.anonymize(with),
        }
    }
}

/// Why a section is missing: `shared` goes into the report, `full` only to
/// the terminal.
struct Unavailable {
    shared: String,
    full: String,
}

impl From<ClientError> for Unavailable {
    fn from(err: ClientError) -> Self {
        let shared = match &err {
            ClientError::Connect { source, .. } => {
                format!("cannot connect to ansage: {}", system_error(source))
            }
            ClientError::Io(source) => format!("talking to ansage: {}", system_error(source)),
            ClientError::NoSocket(why) => (*why).into(),
            ClientError::NoReply | ClientError::Closed => "ansage closed the connection".into(),
            ClientError::BadReply(_) => "unexpected reply".into(),
            ClientError::Ansage(text) if text.starts_with("bad request") => {
                "the running ansage does not know this request".into()
            }
            ClientError::Ansage(text) if text::is_daemon_error(text) => text.clone(),
            ClientError::Ansage(_) => "ansage answered with an error".into(),
        };
        let full = match &err {
            // The path helps to find the right socket.
            ClientError::Connect { .. } => err.to_string(),
            _ => shared.clone(),
        };
        Self { shared, full }
    }
}

/// The whole message can quote a line of the file, with a password. Output of
/// a report gets shared too, so not even the terminal has it.
fn config_error(path: &Path, err: &ConfigError) -> Unavailable {
    let shared = match err {
        ConfigError::Read { source, .. } => format!("cannot be read: {}", system_error(source)),
        ConfigError::Parse { line, .. } => match line {
            Some(line) => format!("not valid TOML, or an unknown setting, in line {line}"),
            None => "not valid TOML, or an unknown setting".into(),
        },
        ConfigError::Invalid(_) => "not a valid configuration".into(),
    };
    let full = format!(
        "{shared}. For the whole message, which can quote the file: ansage check -c {}",
        path.display()
    );
    Unavailable { shared, full }
}

/// The daemon names the path, so it can be anything.
fn load(path: &Path) -> Section<(SharedConfig, Option<String>)> {
    const MAX_SIZE: u64 = 64 << 20;
    if let Ok(file) = std::fs::metadata(path)
        && (!file.is_file() || file.len() > MAX_SIZE)
    {
        let text = || "not a regular file, or too large".to_string();
        return Err(Unavailable {
            shared: text(),
            full: format!("{}: {}", path.display(), text()),
        });
    }
    let config = Config::load_without_keys(path).map_err(|err| config_error(path, &err))?;
    let problem = Config::load(path).err().map(|err| match err {
        ConfigError::Read { source, .. } => {
            format!("a password_file cannot be read: {}", system_error(&source))
        }
        _ => "a password_file cannot be used".into(),
    });
    Ok(((&config).into(), problem))
}

/// `named`: with `--config`. `guess`: whether the packaged file is likely
/// the one of the daemon that is not running.
fn on_disk(named: Option<&Path>, daemons: Option<PathBuf>, guess: bool) -> Section<OnDisk> {
    let (source, path) = match (named, &daemons) {
        (Some(path), _) => (Source::Option, path),
        (None, Some(path)) => (Source::Daemon, path.as_path()),
        (None, None) if guess => (Source::Packaged, Path::new(PACKAGED_CONFIG)),
        (None, None) => {
            let text = || "not known which file ansage uses".to_string();
            return Err(Unavailable {
                shared: text(),
                full: format!("{}; name it with --config", text()),
            });
        }
    };
    let (config, problem) = load(path)?;
    let real = |path: &Path| std::fs::canonicalize(path).ok();
    let is_daemons_file = daemons
        .as_deref()
        .and_then(|other| Some(real(other)? == real(path)?));
    Ok(OnDisk {
        source,
        is_daemons_file,
        problem,
        config,
    })
}

/// Without words somebody added to it, such as a path.
fn system_error(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => std::io::Error::from_raw_os_error(code).to_string(),
        None => err.kind().to_string(),
    }
}

type Section<T> = Result<T, Unavailable>;
type Answer = Result<Value, ClientError>;

fn read<T: DeserializeOwned>(answer: Answer) -> Section<T> {
    serde_json::from_value(answer?).map_err(|_| {
        // The error can quote a value.
        let text = || "unexpected reply".to_string();
        Unavailable {
            shared: text(),
            full: text(),
        }
    })
}

/// Sends `requests`, a few at a time: the daemon serves only some clients at
/// once, and others need it too. With one at a time a slow answer would hold
/// up all others.
fn ask_all<const N: usize>(
    requests: [Request; N],
    ask: impl Fn(Request) -> Answer + Sync,
) -> [Answer; N] {
    const AT_ONCE: usize = 3;
    let waiting = Mutex::new(requests.into_iter().enumerate());
    let answers = Mutex::new([const { None }; N]);
    thread::scope(|scope| {
        for _ in 0..AT_ONCE {
            scope.spawn(|| {
                loop {
                    let next = waiting.lock().expect("never poisoned").next();
                    let Some((i, request)) = next else { break };
                    let answer = ask(request);
                    answers.lock().expect("never poisoned")[i] = Some(answer);
                }
            });
        }
    });
    let answers = answers.into_inner().expect("never poisoned");
    answers.map(|answer| answer.expect("every request was asked"))
}

/// Everything that can be had. `ask` sends one request to the daemon at the
/// default socket or, if not `default_socket`, at another one.
fn collect(
    config: Option<&Path>,
    default_socket: bool,
    now: Timestamp,
    ask: impl Fn(Request) -> Answer + Sync,
) -> (Report, Vec<(&'static str, String)>) {
    let events = Request::History(HistoryRequest {
        kinds: vec![
            Kind::Neighbor,
            Kind::Announce,
            Kind::Withdraw,
            Kind::Drain,
            Kind::Undrain,
        ],
        limit: Some(EVENTS),
        ..HistoryRequest::default()
    });
    let [running, summary, doctor, neighbors, kernel, reload, events] = ask_all(
        [
            Request::Config,
            Request::Summary,
            Request::Doctor,
            Request::Peers { peer: None },
            Request::Fib,
            Request::ReloadStatus,
            events,
        ],
        &ask,
    );

    /// Apart, so that the path is known even if the config is not.
    #[derive(Deserialize)]
    struct Running {
        path: Option<PathBuf>,
        config: Value,
    }
    let nobody_listens = matches!(
        &summary,
        Err(ClientError::Connect { source, .. })
            if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
    );
    let (path, running) = match read::<Running>(running) {
        Ok(running) => (running.path, read(Ok(running.config))),
        Err(err) => (None, Err(err)),
    };
    let on_disk = on_disk(config, path, default_socket && nobody_listens);
    let kernel = match kernel {
        Err(ClientError::Ansage(text)) if text == NO_KERNEL => {
            Ok(KernelRoutes::Off { enabled: false })
        }
        answer => read(answer).map(KernelRoutes::On),
    };

    let mut missing = Missing::default();
    let mut sections = Sections {
        system: Some(system()),
        running_config: missing.keep("running_config", running),
        config_on_disk: missing.keep("config_on_disk", on_disk),
        summary: missing.keep("summary", read(summary)),
        doctor: missing.keep("doctor", read(doctor)),
        neighbors: missing.keep("neighbors", read(neighbors)),
        kernel_routes: missing.keep("kernel_routes", kernel),
        reload: missing.keep("reload", read(reload)),
        events: missing.keep("events", read(events)),
        rpki_rejections: None,
    };
    // A burst of rejected routes must not crowd session events out of the
    // report.
    if sections.summary.as_ref().is_some_and(|s| s.rpki.is_some()) {
        let [answer] = ask_all(
            [Request::History(HistoryRequest {
                kinds: vec![Kind::Rejected],
                limit: Some(32),
                ..HistoryRequest::default()
            })],
            &ask,
        );
        sections.rpki_rejections =
            missing
                .keep("rpki_rejections", read::<Events>(answer))
                .map(|events| {
                    events
                        .events
                        .into_iter()
                        .filter(|e| e.kind == Some(Kind::Rejected) && e.rpki.is_some())
                        .collect()
                });
    }
    if let Some(KernelRoutes::On(status)) = &mut sections.kernel_routes {
        let (known, other): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut status.errors)
            .into_iter()
            .partition(|(name, _)| text::is_kernel_error(name));
        status.errors = known;
        if !other.is_empty() {
            status.errors.insert(REMOVED.into(), other.values().sum());
        }
    }
    for event in sections
        .events
        .iter_mut()
        .flat_map(|e| &mut e.events)
        .chain(sections.rpki_rejections.iter_mut().flatten())
    {
        // Also an operator can write "stopped".
        if !event.is_session() && event.reason.is_some() {
            event.reason = Some(Checked::removed());
        }
    }
    let report = Report {
        schema_version: SCHEMA_VERSION,
        generated_at: time::format(now).replacen(' ', "T", 1),
        cli_version: env!("CARGO_PKG_VERSION"),
        daemon_version: sections.summary.as_ref().map(|s| s.version.clone()),
        anonymized: false,
        note: NOTE.into(),
        log_command: "journalctl -u ansage --since '1 hour ago'",
        unavailable: missing.shared,
        sections,
    };
    (report, missing.full)
}

#[derive(Default)]
struct Missing {
    shared: BTreeMap<&'static str, String>,
    full: Vec<(&'static str, String)>,
}

impl Missing {
    fn keep<T>(&mut self, name: &'static str, section: Section<T>) -> Option<T> {
        section
            .map_err(|err| {
                self.shared.insert(name, err.shared);
                self.full.push((name, err.full));
            })
            .ok()
    }
}

fn system() -> System {
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|text| {
            let name = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME="))?;
            Some(name.trim_matches(['"', '\'']).to_owned())
        });
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|text| text.trim().to_owned());
    System {
        os,
        kernel,
        arch: std::env::consts::ARCH,
    }
}

/// Sections present even without RPKI.
const SECTIONS: usize = 9;

impl Report {
    fn section_count(&self) -> usize {
        // The rejection sample is only requested with RPKI enabled.
        SECTIONS
            + usize::from(
                self.sections.rpki_rejections.is_some()
                    || self.unavailable.contains_key("rpki_rejections"),
            )
    }
}

/// The socket to ask. An invalid config must not stop the report, it can be
/// the problem; but another ansage than the one meant would mislead.
fn socket_path(socket: Option<PathBuf>, config: Option<&Path>) -> Result<PathBuf, &'static str> {
    /// Everything else in the file may be wrong.
    #[derive(Deserialize)]
    struct Only {
        control_socket: Option<PathBuf>,
    }
    let (None, Some(config)) = (&socket, config) else {
        return Ok(socket.unwrap_or_else(|| DEFAULT_CONTROL_SOCKET.into()));
    };
    let only: Only = std::fs::read_to_string(config)
        .ok()
        .and_then(|text| toml::from_str(&text).ok())
        .ok_or("not asked: the config does not say which socket to use, name it with --socket")?;
    match only.control_socket {
        Some(path) if path.as_os_str().is_empty() => Err("control_socket is turned off"),
        Some(path) => Ok(path),
        None => Ok(DEFAULT_CONTROL_SOCKET.into()),
    }
}

/// Asks again while the daemon has too many clients.
fn patiently(deadline: Instant, ask: impl Fn() -> Answer) -> Answer {
    loop {
        match ask() {
            Err(ClientError::Ansage(text)) if text == TOO_MANY && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(200));
            }
            answer => return answer,
        }
    }
}

pub fn run(
    socket: Option<PathBuf>,
    config: Option<&Path>,
    json: bool,
    anonymize: bool,
) -> ExitCode {
    let anonymizer = match anonymize.then(Anonymizer::new).transpose() {
        Ok(anonymizer) => anonymizer,
        Err(err) => {
            errln!("ansage: {err}");
            return ExitCode::FAILURE;
        }
    };
    let socket = socket_path(socket, config);
    let default = socket.as_deref() == Ok(Path::new(DEFAULT_CONTROL_SOCKET));
    let now = Timestamp::now();
    let deadline = Instant::now() + TIMEOUT;
    let (mut report, missing) = collect(config, default, now, |request| match &socket {
        Ok(path) => patiently(Instant::now() + BUSY_TIMEOUT, || {
            client::request_bounded(path, request.clone(), deadline)
        }),
        Err(why) => Err(ClientError::NoSocket(why)),
    });
    if let Some(mut anonymizer) = anonymizer {
        report.anonymize(&mut anonymizer);
    }
    let mut text = serde_json::to_string_pretty(&report).expect("a report serializes");
    text.push('\n');
    if json {
        out!("{text}");
    } else {
        match write_new(Path::new(""), &file_name(now), &text) {
            Ok(name) => outln!("Report written to {name}"),
            Err(err) => {
                errln!("ansage: cannot write the report here: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    // With --json, stdout is the report.
    let total = report.section_count();
    errln!("Collected: {}/{total} sections", total - missing.len());
    // Without a daemon most have the same error.
    let mut by_error: Vec<(&str, Vec<&str>)> = Vec::new();
    for (name, err) in &missing {
        match by_error.iter_mut().find(|(e, _)| e == err) {
            Some((_, names)) => names.push(name),
            None => by_error.push((err, vec![name])),
        }
    }
    for (err, names) in by_error {
        errln!("Unavailable: {}\n  {}", names.join(", "), err.trim_end());
    }
    if let Some(disk) = &report.sections.config_on_disk {
        if disk.is_daemons_file == Some(false) {
            errln!("Note: the running ansage uses another config file than --config");
        }
        if let Some(problem) = &disk.problem {
            errln!("Note: {problem}");
        }
    }
    errln!(
        "\nPasswords, descriptions and other free text are left out. {}\n\
         Review the report before sharing it.",
        if anonymize {
            "Addresses, AS numbers,\n\
             prefixes, filter names and interface names are replaced by made-up ones. How your\n\
             network is built can still be seen."
        } else {
            "Addresses, AS numbers,\n\
             prefixes, filter names and interface names are in it; --anonymize replaces them."
        }
    );
    ExitCode::SUCCESS
}

/// `ansage-report-20261223-181500`, UTC.
fn file_name(now: Timestamp) -> String {
    let digits: String = time::format(now)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (date, time) = digits.split_at(8);
    format!("ansage-report-{date}-{time}")
}

/// A new file only this user can read, never over an existing one: a second
/// report in the same second gets `-2`. Returns its name.
fn write_new(dir: &Path, name: &str, text: &str) -> std::io::Result<String> {
    for i in 1..100 {
        let name = match i {
            1 => format!("{name}.json"),
            i => format!("{name}-{i}.json"),
        };
        let path = dir.join(&name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        let mut file = match file {
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            file => file?,
        };
        if let Err(err) = file.write_all(text.as_bytes()) {
            // Half a report would look like a whole one.
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        return Ok(name);
    }
    Err(ErrorKind::AlreadyExists.into())
}

#[cfg(test)]
pub(crate) mod tests;
