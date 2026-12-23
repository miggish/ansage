//! `ansage report`: one file with what is needed to look into a problem.
//!
//! It may be shared, so nothing is copied from a reply as it is. Every
//! section is read into a type below that has only fields which may be
//! shared, and text goes through [`Checked`] or is [`Removed`].

mod text;

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
};

use ansage_bgp::wire::Prefix;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::client::{self, ClientError};
use crate::{
    config::{
        Config, ConfigError, DEFAULT_CONTROL_SOCKET, ExportPolicy, ImportPolicy, NeighborRole,
        REMOVED, Removed, SharedConfig,
    },
    control::{
        NO_KERNEL,
        proto::{HistoryRequest, Request},
    },
    history::{Kind, time},
    peer::status::Timestamp,
};
use text::{Checked, DownText, Interface, Issue, Release, Word};

/// Raised when a field changes its meaning or goes away.
const SCHEMA_VERSION: u32 = 1;
/// The newest events about sessions and our own prefixes.
const EVENTS: usize = 200;
/// The packaged config, when neither `--config` nor the daemon names one.
const PACKAGED_CONFIG: &str = "/etc/ansage/ansage.toml";

#[derive(Serialize)]
pub struct Report {
    schema_version: u32,
    /// UTC.
    generated_at: String,
    cli_version: &'static str,
    /// None: the daemon did not answer.
    daemon_version: Option<Checked<Release>>,
    note: &'static str,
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
    config_on_disk: Option<SharedConfig>,
    summary: Option<Summary>,
    doctor: Option<Doctor>,
    neighbors: Option<Vec<Neighbor>>,
    kernel_routes: Option<KernelRoutes>,
    reload: Option<Reload>,
    events: Option<Events>,
}

#[derive(Serialize)]
struct System {
    os: Option<String>,
    kernel: Option<String>,
    arch: &'static str,
}

#[derive(Serialize, Deserialize)]
struct Summary {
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
    #[serde(default)]
    hints: Vec<Hint>,
    peers: u64,
    disabled: u64,
}

#[derive(Serialize, Deserialize)]
struct Hint {
    id: Checked<Word>,
    neighbor: Option<SocketAddr>,
    #[serde(default)]
    prefixes: Vec<Checked<Prefix>>,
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
    events: Vec<Event>,
}

/// An event, a gap or a start of the daemon.
#[derive(Serialize, Deserialize)]
struct Event {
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
        ConfigError::Parse { source, .. } => match error_line(&source.to_string()) {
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
fn load(path: &Path) -> Section<SharedConfig> {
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
    match Config::load(path) {
        Ok(config) => Ok((&config).into()),
        Err(err) => Err(config_error(path, &err)),
    }
}

/// From `TOML parse error at line 2, column 12`.
fn error_line(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("TOML parse error at line ")?;
    rest.split(',').next()?.parse().ok()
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

/// Everything that can be had. `ask` sends one request to the daemon.
fn collect(
    config: Option<&Path>,
    now: Timestamp,
    ask: impl Fn(Request) -> Answer + Sync,
) -> (Report, Vec<(&'static str, String)>) {
    let ask = &ask;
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
    // At the same time: a daemon that hangs lets every request time out.
    let [running, summary, doctor, neighbors, kernel, reload, events] = thread::scope(|scope| {
        [
            Request::Config,
            Request::Summary,
            Request::Doctor,
            Request::Peers { peer: None },
            Request::Fib,
            Request::ReloadStatus,
            events,
        ]
        .map(|request| scope.spawn(move || ask(request)))
        .map(|thread| thread.join().unwrap_or(Err(ClientError::NoReply)))
    });

    #[derive(Deserialize)]
    struct Running {
        path: Option<PathBuf>,
        config: SharedConfig,
    }
    let running: Section<Running> = read(running);
    // Another file than the daemon's would mislead, so the packaged path is
    // only a guess for when there is no daemon to ask.
    let path = match (config, &running, &summary) {
        (Some(path), ..) => Some(path.to_owned()),
        (None, Ok(running), _) => running.path.clone(),
        (None, Err(_), Err(ClientError::Connect { .. })) => Some(PACKAGED_CONFIG.into()),
        (None, Err(_), _) => None,
    };
    let on_disk: Section<SharedConfig> = match &path {
        Some(path) => load(path),
        None => {
            let text = || "the running ansage does not say which file it uses".to_string();
            Err(Unavailable {
                shared: text(),
                full: format!("{}; name it with --config", text()),
            })
        }
    };
    let kernel = match kernel {
        Err(ClientError::Ansage(text)) if text == NO_KERNEL => {
            Ok(KernelRoutes::Off { enabled: false })
        }
        answer => read(answer).map(KernelRoutes::On),
    };

    let mut missing = Missing::default();
    let mut sections = Sections {
        system: Some(system()),
        running_config: missing.keep("running_config", running.map(|r| r.config)),
        config_on_disk: missing.keep("config_on_disk", on_disk),
        summary: missing.keep("summary", read(summary)),
        doctor: missing.keep("doctor", read(doctor)),
        neighbors: missing.keep("neighbors", read(neighbors)),
        kernel_routes: missing.keep("kernel_routes", kernel),
        reload: missing.keep("reload", read(reload)),
        events: missing.keep("events", read(events)),
    };
    if let Some(KernelRoutes::On(status)) = &mut sections.kernel_routes {
        let (known, other): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut status.errors)
            .into_iter()
            .partition(|(name, _)| text::is_kernel_error(name));
        status.errors = known;
        if !other.is_empty() {
            status.errors.insert(REMOVED.into(), other.values().sum());
        }
    }
    for event in sections.events.iter_mut().flat_map(|e| &mut e.events) {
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
        note: "Values shown as <removed> were set and are left out. Times are in milliseconds since 1970 (UTC).",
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

/// How many sections a report can have.
const SECTIONS: usize = 9;

pub fn run(socket: Option<PathBuf>, config: Option<&Path>, json: bool) -> ExitCode {
    // An invalid config must not stop the report: it can be the problem.
    let socket = socket
        .or_else(|| Some(Config::load(config?).ok()?.control_socket))
        // Empty when turned off: connecting fails, and the report says so.
        .unwrap_or_else(|| DEFAULT_CONTROL_SOCKET.into());
    let now = Timestamp::now();
    let (report, missing) = collect(config, now, |request| {
        client::request_bounded(&socket, request)
    });
    let mut text = serde_json::to_string_pretty(&report).expect("a report serializes");
    text.push('\n');
    if json {
        print!("{text}");
    } else {
        let path = file_name(now);
        if let Err(err) = write(Path::new(&path), &text) {
            eprintln!("ansage: cannot write {path}: {err}");
            return ExitCode::FAILURE;
        }
        println!("Report written to {path}");
    }
    // With --json, stdout is the report.
    eprintln!(
        "Collected: {}/{SECTIONS} sections",
        SECTIONS - missing.len()
    );
    // Without a daemon most have the same error.
    let mut by_error: Vec<(&str, Vec<&str>)> = Vec::new();
    for (name, err) in &missing {
        match by_error.iter_mut().find(|(e, _)| e == err) {
            Some((_, names)) => names.push(name),
            None => by_error.push((err, vec![name])),
        }
    }
    for (err, names) in by_error {
        eprintln!("Unavailable: {}\n  {}", names.join(", "), err.trim_end());
    }
    eprintln!(
        "\nPasswords, descriptions and other free text are left out. Addresses, AS numbers,\n\
         prefixes, filter names and interface names are in it. Review the report before\n\
         sharing it."
    );
    ExitCode::SUCCESS
}

/// `ansage-report-20261223-181500.json`, UTC.
fn file_name(now: Timestamp) -> String {
    let digits: String = time::format(now)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (date, time) = digits.split_at(8);
    format!("ansage-report-{date}-{time}.json")
}

/// A new file only this user can read; never over an existing one.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())
}

#[cfg(test)]
pub(crate) mod tests;
