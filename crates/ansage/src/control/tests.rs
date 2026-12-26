use std::{collections::HashMap, net::SocketAddr, time::Duration};

use crate::config::ExportPolicy;

use crate::config::ImportPolicy;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::{answer::matches, *};
use crate::{
    peer::status::{self, NeighborInfo, PeerCommand},
    rib::{self, PeerSettings, Rib, RibConfig, SourceId},
};

/// A socket path no other test uses.
fn socket_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ansage-test-{}-{name}.sock", std::process::id()))
}

fn neighbor(id: SourceId, address: &str) -> NeighborInfo {
    NeighborInfo {
        id,
        address: address.parse().unwrap(),
        asn: 64500 + u32::from(id),
        description: Some(format!("router {id}")),
        import: ImportPolicy::All,
        export: ExportPolicy::Own,
        role: None,
        default_route: false,
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        tcp_md5: false,
        ttl_security: None,
        graceful_restart: None,
    }
}

struct Server {
    path: PathBuf,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    /// Keeps the RIB running; the server only has a weak sender.
    rib: Option<mpsc::Sender<RibMsg>>,
    _reporters: Vec<status::Reporter>,
}

/// A context over a running RIB with neighbors 1 and 2; keep the sender
/// and the reporters alive while it is used.
fn context() -> (Arc<Context>, mpsc::Sender<RibMsg>, Vec<status::Reporter>) {
    context_with(|_| {})
}
fn context_with(
    setup: impl FnOnce(&mut Rib),
) -> (Arc<Context>, mpsc::Sender<RibMsg>, Vec<status::Reporter>) {
    let log = Log::new(100, 100);
    let mut rib = Rib::new(RibConfig {
        local_asn: 64500,
        announce: vec!["192.0.2.0/24".parse().unwrap()],
        managed: Vec::new(),
        max_prefix_restart: Duration::from_secs(300),
        peers: HashMap::from([(1, PeerSettings::default()), (2, PeerSettings::default())]),
        install_families: [false, false],
    });
    setup(&mut rib);
    rib.attach_log(log.clone());
    let (rib_tx, rib_rx) = mpsc::channel(16);
    tokio::spawn(rib::run(rib, rib_rx));

    let mut reporters = Vec::new();
    let mut peers = Vec::new();
    for (id, address) in [(1, "10.0.0.1:179"), (2, "10.0.0.2:1179")] {
        let (reporter, handle) =
            status::peer_channel(neighbor(id, address), Duration::from_secs(5), log.clone());
        reporters.push(reporter);
        peers.push(handle);
    }
    let ctx = Arc::new(Context {
        log,
        queries: Default::default(),
        previews: tokio::sync::Semaphore::new(1),
        disk: None,
        fib: None,
        asn: 64500,
        router_id: Ipv4Addr::new(203, 0, 113, 1),
        started: Timestamp::now(),
        peers: Arc::new(std::sync::RwLock::new(peers)),
        rib: rib_tx.downgrade(),
        reload: None,
        restart: None,
        config_path: None,
    });
    (ctx, rib_tx, reporters)
}

async fn start(name: &str) -> Server {
    let (ctx, rib_tx, reporters) = context();
    let path = socket_path(name);
    let listener = bind(&path).unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run(listener, path.clone(), ctx, shutdown_rx));
    Server {
        path,
        shutdown,
        task,
        rib: Some(rib_tx),
        _reporters: reporters,
    }
}

impl Server {
    async fn stop(self) {
        self.shutdown.send(true).unwrap();
        self.task.await.unwrap();
        assert!(!self.path.exists(), "socket removed on shutdown");
    }
}

struct Client {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl Client {
    async fn connect(path: &Path) -> Self {
        let (reader, writer) = UnixStream::connect(path).await.unwrap().into_split();
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    async fn send(&mut self, line: &str) -> Value {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\n").await.unwrap();
        self.recv().await
    }

    async fn recv(&mut self) -> Value {
        let mut reply = String::new();
        let read = self.reader.read_line(&mut reply);
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("a reply in time")
            .unwrap();
        assert!(reply.ends_with('\n'), "reply is one line: {reply:?}");
        serde_json::from_str(&reply).unwrap()
    }
}

fn error(reply: &Value) -> &str {
    reply["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected an error: {reply}"))
}

/// Only timestamps and the release number vary across test runs.
fn check_v1(mut actual: Value, fixture: &str, timestamps: &[&str]) {
    for path in timestamps {
        let field = actual.pointer_mut(path).unwrap();
        assert!(field.is_u64(), "{path} must be a timestamp");
        *field = Value::from(0);
    }
    if let Some(version) = actual.pointer_mut("/ok/version") {
        assert_eq!(version.as_str(), Some(env!("CARGO_PKG_VERSION")));
        *version = Value::from("test");
    }
    assert_eq!(actual, serde_json::from_str::<Value>(fixture).unwrap());
}

#[tokio::test]
async fn v1_control_contracts() {
    let server = start("contracts").await;
    let mut client = Client::connect(&server.path).await;
    check_v1(
        client.send(r#"{"v":1,"cmd":"summary"}"#).await,
        include_str!("../../../../test/contracts/v1/summary.json"),
        &[
            "/ok/now",
            "/ok/started",
            "/ok/peers/0/since",
            "/ok/peers/1/since",
        ],
    );
    check_v1(
        client.send(r#"{"v":1,"cmd":"peers","peer":"1"}"#).await,
        include_str!("../../../../test/contracts/v1/peers.json"),
        &["/ok/0/status/since"],
    );
    check_v1(
        client
            .send(r#"{"v":1,"cmd":"rib","prefix":"192.0.2.0/24"}"#)
            .await,
        include_str!("../../../../test/contracts/v1/rib.json"),
        &[],
    );
    server.stop().await;
}

#[tokio::test]
async fn summary_peers_and_rib() {
    let server = start("answers").await;
    let mut client = Client::connect(&server.path).await;

    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    let ok = &summary["ok"];
    assert_eq!(ok["asn"], 64500);
    assert_eq!(ok["router_id"], "203.0.113.1");
    assert!(ok.get("leases").is_none());
    assert!(ok.get("managed").is_none());
    assert_eq!(ok["announce"], serde_json::json!(["192.0.2.0/24"]));
    assert_eq!(ok["rib"]["prefixes_ipv4"], 1);
    assert_eq!(ok["peers"][0]["address"], "10.0.0.1:179");
    assert_eq!(ok["peers"][0]["state"], "Idle");
    assert_eq!(ok["peers"][1]["received_ipv4"], 0);

    // Several requests on one connection; filters by ID, IP and IP:port.
    let all = client.send(r#"{"v":1,"cmd":"peers"}"#).await;
    assert_eq!(all["ok"].as_array().unwrap().len(), 2);
    for filter in ["2", "10.0.0.2", "10.0.0.2:1179"] {
        let one = client
            .send(&format!(r#"{{"cmd":"peers","peer":"{filter}"}}"#))
            .await;
        let list = one["ok"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{filter}");
        assert_eq!(list[0]["neighbor"]["id"], 2);
        assert_eq!(list[0]["status"]["backoff_ms"], 5000);
        assert_eq!(list[0]["counters"]["connect_attempts"], 0);
        assert!(list[0]["rib"].is_null(), "no session, no RIB state");
    }
    let none = client
        .send(r#"{"cmd":"peers","peer":"10.0.0.2:179"}"#)
        .await;
    assert!(error(&none).contains("no neighbor matches"));

    let own = client
        .send(r#"{"cmd":"rib","prefix":"192.0.2.0/24"}"#)
        .await;
    let routes = own["ok"]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["source"], "local");
    assert_eq!(routes[0]["best"], true);
    assert_eq!(routes[0]["origin"], "igp");
    assert!(own["ok"]["total"].is_null());

    let list = client.send(r#"{"cmd":"rib"}"#).await;
    assert_eq!(list["ok"]["total"], 1);
    let v6 = client.send(r#"{"cmd":"rib","family":"ipv6"}"#).await;
    assert_eq!(v6["ok"]["total"], 0);

    server.stop().await;
}

#[tokio::test]
async fn bad_requests_get_errors() {
    let server = start("errors").await;
    let mut client = Client::connect(&server.path).await;

    assert!(error(&client.send("not json").await).starts_with("bad request"));
    assert!(error(&client.send(r#"{"cmd":"reboot"}"#).await).starts_with("bad request"));
    assert!(error(&client.send(r#"{"v":2,"cmd":"summary"}"#).await).contains("version 2"));
    let host_bits = client
        .send(r#"{"cmd":"rib","prefix":"192.0.2.1/24"}"#)
        .await;
    assert!(error(&host_bits).contains("192.0.2.1/24"));
    let both = client
        .send(r#"{"cmd":"rib","prefix":"192.0.2.0/24","limit":1}"#)
        .await;
    assert!(error(&both).contains("either"));
    // Still usable after errors.
    assert!(client.send(r#"{"cmd":"summary"}"#).await["ok"].is_object());

    // A line over the limit is refused and the connection closed.
    let mut long = Client::connect(&server.path).await;
    let line = format!(r#"{{"cmd":"peers","peer":"{}"}}"#, "x".repeat(MAX_LINE));
    let reply = long.send(&line).await;
    assert!(error(&reply).contains("longer than"));
    let mut rest = String::new();
    assert_eq!(long.reader.read_line(&mut rest).await.unwrap(), 0, "closed");

    server.stop().await;
}

#[tokio::test]
async fn rib_gone_is_an_error_not_a_hang() {
    let mut server = start("rib-gone").await;
    // Dropping the only strong sender stops the RIB.
    drop(server.rib.take());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = Client::connect(&server.path).await;
    let reply = client.send(r#"{"cmd":"summary"}"#).await;
    assert_eq!(error(&reply), "the RIB is not running");
    server.stop().await;
}

#[tokio::test]
async fn too_many_clients_are_refused() {
    let server = start("crowd").await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut client = Client::connect(&server.path).await;
        // A round trip makes sure the server took this one.
        assert!(client.send(r#"{"cmd":"summary"}"#).await["ok"].is_object());
        held.push(client);
    }
    let mut extra = Client::connect(&server.path).await;
    assert_eq!(error(&extra.recv().await), "too many clients");
    // A slot frees up when a client leaves.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut late = Client::connect(&server.path).await;
    assert!(late.send(r#"{"cmd":"summary"}"#).await["ok"].is_object());
    server.stop().await;
}

#[tokio::test]
async fn bind_replaces_stale_sockets_only() {
    let path = socket_path("stale");
    let _ = std::fs::remove_file(&path);
    // A socket nobody listens on (ansage crashed): replaced.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = bind(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o660);

    // A live socket (another ansage): refused, and left alone.
    let err = bind(&path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    assert!(path.exists());
    drop(listener);
    std::fs::remove_file(&path).unwrap();

    // Not a socket: refused, not deleted.
    std::fs::write(&path, "data").unwrap();
    assert_eq!(
        bind(&path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(path.exists());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn neighbor_filters() {
    let addr: SocketAddr = "[2001:db8::2]:179".parse().unwrap();
    assert!(matches("3", 3, addr));
    assert!(!matches("4", 3, addr));
    assert!(matches("2001:db8::2", 3, addr));
    assert!(matches("[2001:db8::2]:179", 3, addr));
    assert!(!matches("[2001:db8::2]:1179", 3, addr));
    assert!(!matches("router", 3, addr));
}

#[tokio::test]
async fn announce_and_withdraw_at_runtime() {
    let server = start("own").await;
    let mut client = Client::connect(&server.path).await;

    let reply = client
        .send(r#"{"cmd":"announce","prefixes":["198.51.100.0/24","192.0.2.0/24","2001:db8::/32"]}"#)
        .await;
    let ok = &reply["ok"];
    assert_eq!(
        ok["changed"],
        serde_json::json!(["198.51.100.0/24", "2001:db8::/32"])
    );
    assert_eq!(ok["unchanged"], serde_json::json!(["192.0.2.0/24"]));
    assert_eq!(ok["announce"].as_array().unwrap().len(), 3);
    let routes = client
        .send(r#"{"cmd":"rib","prefix":"2001:db8::/32"}"#)
        .await;
    assert_eq!(routes["ok"]["routes"][0]["source"], "local");

    let reply = client
        .send(r#"{"cmd":"withdraw","prefixes":["192.0.2.0/24","203.0.113.0/24"]}"#)
        .await;
    assert_eq!(reply["ok"]["changed"], serde_json::json!(["192.0.2.0/24"]));
    assert_eq!(
        reply["ok"]["unchanged"],
        serde_json::json!(["203.0.113.0/24"])
    );
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    assert_eq!(
        summary["ok"]["announce"],
        serde_json::json!(["198.51.100.0/24", "2001:db8::/32"])
    );

    // Strict parsing, like the config: nothing changes on an error.
    let reply = client
        .send(r#"{"cmd":"announce","prefixes":["192.0.2.0/24","10.0.0.1/8"]}"#)
        .await;
    assert!(error(&reply).contains("10.0.0.1/8"), "{reply}");
    let reply = client.send(r#"{"cmd":"announce","prefixes":[]}"#).await;
    assert!(error(&reply).contains("no prefixes"));
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    assert_eq!(summary["ok"]["announce"].as_array().unwrap().len(), 2);
    server.stop().await;
}

#[tokio::test]
async fn drain_and_undrain() {
    let server = start("drain").await;
    let mut client = Client::connect(&server.path).await;
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    assert!(summary["ok"]["drained"].is_null(), "{summary}");

    let reply = client.send(r#"{"cmd":"drain"}"#).await;
    assert_eq!(reply["ok"]["changed"], true, "{reply}");
    let since = reply["ok"]["drained"].as_u64().unwrap();
    let again = client.send(r#"{"cmd":"drain"}"#).await;
    assert_eq!(again["ok"]["changed"], false);
    // Same drain; the wall-clock conversion may differ by a millisecond.
    assert!(again["ok"]["drained"].as_u64().unwrap().abs_diff(since) <= 1);
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    assert!(summary["ok"]["drained"].is_u64());
    let routes = client
        .send(r#"{"cmd":"rib","prefix":"192.0.2.0/24"}"#)
        .await;
    assert!(
        routes["ok"]["routes"][0].to_string().contains("65535:0"),
        "the own route shows GRACEFUL_SHUTDOWN: {routes}"
    );

    let reply = client.send(r#"{"cmd":"undrain"}"#).await;
    assert_eq!(reply["ok"]["changed"], true);
    assert!(reply["ok"]["drained"].is_null());
    let reply = client.send(r#"{"cmd":"undrain"}"#).await;
    assert_eq!(reply["ok"]["changed"], false);
    server.stop().await;
}

#[tokio::test]
async fn peer_commands_reach_the_peer_task() {
    let mut server = start("peer-cmd").await;
    let mut client = Client::connect(&server.path).await;

    let reply = client
        .send(r#"{"cmd":"peer","peer":"10.0.0.2","action":"disable","reason":"maintenance"}"#)
        .await;
    assert_eq!(reply["ok"]["id"], 2);
    assert_eq!(reply["ok"]["action"], "disable");
    let got = server._reporters[1].commands.try_recv().unwrap();
    assert_eq!(
        got,
        PeerCommand::Disable {
            reason: "maintenance".into()
        }
    );

    let reply = client
        .send(r#"{"cmd":"peer","peer":"1","action":"reset"}"#)
        .await;
    assert_eq!(reply["ok"]["address"], "10.0.0.1:179");
    assert_eq!(
        server._reporters[0].commands.try_recv().unwrap(),
        PeerCommand::Reset
    );

    let reply = client
        .send(r#"{"cmd":"peer","peer":"10.9.9.9","action":"enable"}"#)
        .await;
    assert!(error(&reply).contains("no neighbor"));
    let reply = client
        .send(r#"{"cmd":"peer","peer":"1","action":"enable","reason":"x"}"#)
        .await;
    assert!(error(&reply).contains("only goes with disable"));
    let reply = client
        .send(r#"{"cmd":"peer","peer":"1","action":"explode"}"#)
        .await;
    assert!(error(&reply).contains("bad request"));
    server.stop().await;
}

/// One HTTP request to the metrics listener: status code and body.
async fn http(addr: std::net::SocketAddr, request: &str) -> (u16, String) {
    use tokio::io::AsyncReadExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let code = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, body.to_string())
}

#[tokio::test]
async fn json_api_on_the_metrics_listener() {
    let (ctx, _rib, _reporters) = context();
    let listener = crate::http::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(crate::http::run(listener, ctx, shutdown_rx));
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
    let json = |body: &str| serde_json::from_str::<Value>(body).unwrap();

    let (code, body) = http(addr, &get("/api/summary")).await;
    assert_eq!(code, 200, "{body}");
    let summary = json(&body);
    assert_eq!(summary["asn"], 64500);
    assert_eq!(summary["peers"].as_array().unwrap().len(), 2);

    let (code, body) = http(addr, &get("/api/peers?peer=10.0.0.2")).await;
    assert_eq!(code, 200, "{body}");
    let peers = json(&body);
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["neighbor"]["address"], "10.0.0.2:1179");

    // Percent-encoded prefix; our own route is in the RIB.
    let (code, body) = http(addr, &get("/api/rib?prefix=192.0.2.0%2F24")).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(json(&body)["routes"][0]["prefix"], "192.0.2.0/24", "{body}");
    let (code, body) = http(addr, &get("/api/rib?family=ipv4&limit=5")).await;
    assert_eq!(code, 200, "{body}");

    // Errors: JSON with the reason; unknown names 404; nothing but GET/HEAD.
    let (code, body) = http(addr, &get("/api/peers?peer=10.9.9.9")).await;
    assert_eq!(code, 400);
    assert!(
        json(&body)["error"]
            .as_str()
            .unwrap()
            .contains("no neighbor"),
        "{body}"
    );
    let (code, body) = http(addr, &get("/api/rib?family=ipx")).await;
    assert_eq!(code, 400, "{body}");
    let (code, body) = http(addr, &get("/api/summary?x=1")).await;
    assert_eq!(code, 400, "{body}");
    let (code, _) = http(addr, &get("/api/fib")).await;
    assert_eq!(code, 400, "no [kernel] here");
    for path in ["/api/reload", "/api/restart", "/api/"] {
        assert_eq!(http(addr, &get(path)).await.0, 404, "{path}");
    }
    let post = "POST /api/summary HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(http(addr, post).await.0, 405);
    let (code, body) = http(addr, &get("/metrics")).await;
    assert_eq!(code, 200);
    for sample in [
        r#"ansage_rib_prefixes{family="ipv4"} 1"#,
        r#"ansage_rib_prefixes{family="ipv6"} 0"#,
        r#"ansage_history_entries{buffer="events"} 1"#,
        r#"ansage_history_events_total{buffer="routes"} 0"#,
        r#"ansage_peer_info{neighbor="10.0.0.1:179",asn="64501",description="router 1"} 1"#,
    ] {
        assert!(body.lines().any(|line| line == sample), "missing {sample}");
    }

    // Nothing about files when nothing is saved.
    assert!(!body.contains("ansage_history_write_errors_total"));

    shutdown.send(true).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn event_stream_sends_the_summary_then_peer_changes() {
    let (ctx, _rib, mut reporters) = context();
    let (handles, log) = (ctx.peers.clone(), ctx.log.clone());
    let listener = crate::http::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(crate::http::run(listener, ctx, shutdown_rx));

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/events HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "HTTP/1.1 200 OK\r\n");
    // Next event: (name, data).
    async fn next(reader: &mut BufReader<tokio::net::TcpStream>) -> (String, Value) {
        let (mut name, mut data) = (String::new(), String::new());
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line));
            assert!(read.await.unwrap().unwrap() > 0, "stream ended");
            match line.trim_end().split_once(": ") {
                Some(("event", n)) => name = n.into(),
                Some(("data", d)) => data = d.into(),
                _ if line == "\n" && !name.is_empty() => {
                    return (name, serde_json::from_str(&data).unwrap());
                }
                _ => {}
            }
        }
    }
    let (name, summary) = next(&mut reader).await;
    assert_eq!(name, "summary");
    assert_eq!(summary["peers"].as_array().unwrap().len(), 2);

    reporters[1].error("connect refused");
    let (name, peer) = next(&mut reader).await;
    assert_eq!(name, "peer");
    assert_eq!(peer["neighbor"]["id"], 2);
    assert_eq!(peer["status"]["last_error"]["message"], "connect refused");

    // A reload restarts the neighbor: same ID, new task.
    let old = handles.read().unwrap()[1].clone();
    let (mut restarted, handle) =
        status::peer_channel(old.neighbor.clone(), Duration::from_secs(1), log);
    handles.write().unwrap()[1] = handle;
    assert_eq!(next(&mut reader).await.0, "summary");
    restarted.error("connection reset");
    let (name, peer) = next(&mut reader).await;
    assert_eq!(name, "peer");
    assert_eq!(peer["neighbor"]["id"], 2);
    assert_eq!(peer["status"]["last_error"]["message"], "connection reset");

    // A shutdown ends the stream (and the listener).
    shutdown.send(true).unwrap();
    task.await.unwrap();
    let mut rest = String::new();
    let end = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut rest));
    assert_eq!(end.await.unwrap().unwrap(), 0, "stream closed: {rest:?}");
}

#[tokio::test]
async fn doctor_reports_idle_peers_without_changing_the_rib() {
    let server = start("doctor").await;
    let mut client = Client::connect(&server.path).await;
    let before = client.send(r#"{"cmd":"rib"}"#).await;
    let reply = client.send(r#"{"cmd":"doctor"}"#).await;
    let report = &reply["ok"];
    assert_eq!(report["healthy"], false);
    assert_eq!(report["disabled"], 0);
    assert_eq!(report["peers"], 2);
    assert_eq!(report["issues"].as_array().unwrap().len(), 2);
    assert_eq!(report["kernel"], Value::Null);
    assert_eq!(report["hints"], serde_json::json!([]));
    assert_eq!(report["rib"]["prefixes_ipv4"], 1);
    assert_eq!(client.send(r#"{"cmd":"rib"}"#).await, before);
    server.stop().await;
}

#[tokio::test]
async fn preview_and_apply_send_distinct_daemon_requests() {
    let (mut ctx, _rib, _reporters) = context();
    let (tx, mut rx) = mpsc::channel(1);
    Arc::get_mut(&mut ctx).unwrap().reload = Some(tx);
    for (cmd, action) in [
        ("reload_status", ReloadAction::Status(None)),
        ("reload_preview", ReloadAction::Preview),
        ("reload", ReloadAction::Apply { expect: None }),
        ("confirm", ReloadAction::Confirm),
        ("rollback", ReloadAction::Rollback),
        (
            "reload_confirmed",
            ReloadAction::Timed {
                seconds: 30u32.try_into().unwrap(),
                expect: None,
            },
        ),
        (
            "reload_expected",
            ReloadAction::Apply {
                expect: Some("1a".into()),
            },
        ),
    ] {
        let mut input = serde_json::json!({"cmd":cmd});
        if cmd == "reload_confirmed" {
            assert!(serde_json::from_value::<Envelope>(input.clone()).is_err());
            input["seconds"] = serde_json::json!(0);
            assert!(serde_json::from_value::<Envelope>(input.clone()).is_err());
            input["seconds"] = serde_json::json!(30);
        }
        if cmd == "reload_expected" {
            assert!(serde_json::from_value::<Envelope>(input.clone()).is_err());
            input["id"] = serde_json::json!("1a");
        }
        let envelope: Envelope = serde_json::from_value(input).unwrap();
        let daemon = async {
            let request = rx.recv().await.unwrap();
            assert_eq!(
                std::mem::discriminant(&request.action),
                std::mem::discriminant(&action)
            );
            match request.action {
                ReloadAction::Timed { seconds, expect } => {
                    assert_eq!((seconds.get(), expect), (30, None));
                }
                ReloadAction::Apply { expect } => {
                    let id = (cmd == "reload_expected").then(|| "1a".to_string());
                    assert_eq!(expect, id);
                }
                _ => {}
            }
            request
                .reply
                .send(Ok(serde_json::json!({"added":[]})))
                .unwrap();
        };
        let (reply, ()) = tokio::join!(answer(&ctx, envelope.request), daemon);
        assert_eq!(reply.unwrap(), serde_json::json!({"added":[]}));
    }
}

#[tokio::test]
async fn lease_requires_positive_seconds_and_expires() {
    let server = start("lease").await;
    let mut client = Client::connect(&server.path).await;
    let invalid = client
        .send(r#"{"cmd":"announce_lease","prefixes":["198.51.100.0/24"],"ttl_seconds":0}"#)
        .await;
    assert!(invalid["error"].is_string());
    let reply = client
        .send(r#"{"cmd":"announce_lease","prefixes":["198.51.100.0/24"],"ttl_seconds":1}"#)
        .await;
    assert_eq!(
        reply["ok"]["changed"],
        serde_json::json!(["198.51.100.0/24"])
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let summary = client.send(r#"{"cmd":"summary"}"#).await;
            if summary["ok"]["announce"] == serde_json::json!(["192.0.2.0/24"]) {
                assert!(summary["ok"].get("leases").is_none());
                break;
            }
        }
    })
    .await
    .unwrap();
    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn single_prefixes_drain_next_to_the_whole_daemon() {
    let server = start("drain-prefix").await;
    let mut client = Client::connect(&server.path).await;
    let reply = client
        .send(r#"{"cmd":"drain_prefixes","prefixes":["198.51.100.0/24"]}"#)
        .await;
    assert!(reply["error"].as_str().unwrap().contains("198.51.100.0/24"));
    let reply = client
        .send(r#"{"cmd":"drain_prefixes","prefixes":[]}"#)
        .await;
    assert!(reply["error"].is_string());
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    assert!(summary["ok"].get("drained_prefixes").is_none());

    let reply = client
        .send(r#"{"cmd":"drain_prefixes","prefixes":["192.0.2.0/24"]}"#)
        .await;
    assert_eq!(reply["ok"]["changed"], serde_json::json!(["192.0.2.0/24"]));
    assert!(reply["ok"]["drained"].is_null());
    let summary = client.send(r#"{"cmd":"summary"}"#).await;
    let drained = &summary["ok"]["drained_prefixes"][0];
    assert_eq!(drained["prefix"], "192.0.2.0/24");
    assert!(drained["since"].is_u64());
    assert!(summary["ok"]["drained"].is_null());

    let reply = client
        .send(r#"{"cmd":"undrain_prefixes","prefixes":["192.0.2.0/24"]}"#)
        .await;
    assert_eq!(reply["ok"]["drained_prefixes"], serde_json::json!([]));
    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn watch_streams_events_of_the_chosen_neighbor() {
    let mut server = start("watch").await;
    let mut client = Client::connect(&server.path).await;
    let first = client
        .send(r#"{"cmd":"watch","neighbor":"10.0.0.2"}"#)
        .await;
    assert_eq!(first["ok"]["asn"], 64500, "the summary comes first");

    server._reporters[0].error("connect: refused");
    // Repeated failures are one event.
    server._reporters[1].error("connect: timed out");
    server._reporters[1].error("connect: timed out");
    server._reporters[1].error("connect: refused");
    let event = client.recv().await;
    assert_eq!(event["ok"]["type"], "neighbor");
    assert_eq!(event["ok"]["neighbor"], "10.0.0.2");
    assert_eq!(event["ok"]["neighbor_id"], 2);
    assert_eq!(event["ok"]["state"], "Idle");
    assert_eq!(event["ok"]["reason"], "connect: timed out");
    assert_eq!(client.recv().await["ok"]["reason"], "connect: refused");

    let mut other = Client::connect(&server.path).await;
    let none = other.send(r#"{"cmd":"watch","neighbor":"9"}"#).await;
    assert!(error(&none).contains("no neighbor matches"));
    server.stop().await;
}

#[tokio::test]
async fn watch_clients_leave_room_for_commands() {
    let server = start("watch-limit").await;
    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS {
        let mut client = Client::connect(&server.path).await;
        assert!(client.send(r#"{"cmd":"watch"}"#).await["ok"].is_object());
        streams.push(client);
    }
    let mut client = Client::connect(&server.path).await;
    let refused = client.send(r#"{"cmd":"watch"}"#).await;
    assert!(error(&refused).contains("too many watch clients"));
    let mut clients = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut client = Client::connect(&server.path).await;
        assert!(client.send(r#"{"cmd":"summary"}"#).await["ok"].is_object());
        clients.push(client);
    }
    server.stop().await;
}

#[tokio::test]
async fn changes_are_recorded_with_user_and_reason() {
    let server = start("reasons").await;
    let mut watch = Client::connect(&server.path).await;
    watch.send(r#"{"cmd":"watch"}"#).await;
    let mut client = Client::connect(&server.path).await;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };

    let reply = client
        .send(r#"{"cmd":"withdraw","prefixes":["192.0.2.0/24"],"reason":"disk full"}"#)
        .await;
    assert_eq!(reply["ok"]["reason"], "disk full");
    let event = watch.recv().await["ok"].clone();
    assert_eq!(event["type"], "withdraw");
    assert_eq!(event["prefix"], "192.0.2.0/24");
    assert_eq!(event["source"], "control");
    assert_eq!(event["user"], me);
    assert_eq!(event["reason"], "disk full");

    // Leases: only the first announcement is an event.
    for _ in 0..3 {
        client
            .send(r#"{"cmd":"announce_lease","prefixes":["2001:db8::/48"],"ttl_seconds":60}"#)
            .await;
    }
    let reply = client.send(r#"{"cmd":"drain"}"#).await;
    assert!(reply["ok"].get("reason").is_none());
    let event = watch.recv().await["ok"].clone();
    assert_eq!(event["type"], "announce");
    assert_eq!(event["prefix"], "2001:db8::/48");
    let event = watch.recv().await["ok"].clone();
    assert_eq!(event["type"], "drain");
    assert!(event.get("prefix").is_none() && event.get("reason").is_none());

    for reason in ["x".repeat(257), r"two\nlines".to_string()] {
        let reply = client
            .send(&format!(r#"{{"cmd":"undrain","reason":"{reason}"}}"#))
            .await;
        assert!(error(&reply).contains("reason"));
    }
    server.stop().await;
}

#[tokio::test]
async fn history_over_the_socket_and_http() {
    let (ctx, _rib, mut reporters) = context();
    reporters[0].error("connect: refused");
    ctx.log
        .record_route("2001:db8:5::/48".parse().unwrap(), Some(2), || {
            crate::history::Data::Lost("withdrawn by the neighbor")
        });
    let withdraw = br#"{"cmd":"withdraw","prefixes":["192.0.2.0/24"],"reason":"disk full"}"#;
    handle(&ctx, Some(1000), withdraw).await;
    let ask = async |request: &str| -> Value {
        serde_json::from_str(&handle(&ctx, Some(0), request.as_bytes()).await).unwrap()
    };
    let types = |events: &Value| -> Vec<String> {
        let events = events.as_array().unwrap();
        events
            .iter()
            .map(|e| e["type"].as_str().unwrap_or("start").into())
            .collect()
    };
    let all = ask(r#"{"cmd":"history"}"#).await;
    let (events, more) = (&all["ok"]["events"], &all["ok"]["more"]);
    assert_eq!(
        types(events),
        ["start", "announce", "neighbor", "lost", "withdraw"]
    );
    assert_eq!(
        (more, &events[4]["user"]),
        (&Value::from(false), &Value::from(1000))
    );

    let one =
        ask(r#"{"cmd":"history","prefix":"2001:db8:5::1","neighbor":"10.0.0.2","since":"1h"}"#);
    assert_eq!(types(&one.await["ok"]["events"]), ["start", "lost"]);
    let two = ask(r#"{"cmd":"history","types":["withdraw","announce"],"limit":1}"#).await;
    assert_eq!(types(&two["ok"]["events"]), ["withdraw"]);
    assert_eq!(two["ok"]["more"], true);
    assert!(error(&ask(r#"{"cmd":"history","since":"soon"}"#).await).contains("soon"));
    assert!(error(&ask(r#"{"cmd":"history","prefix":"x"}"#).await).contains("prefix"));

    // Page by page over both, with the filters of the first.
    let next = two["ok"]["next"].as_str().unwrap();
    let request = format!(
        r#"{{"cmd":"history","types":["withdraw","announce"],"limit":1,"before":"{next}"}}"#
    );
    let page = ask(&request).await;
    assert_eq!(types(&page["ok"]["events"]), ["start", "announce"]);
    assert_eq!(page["ok"]["next"], Value::Null);
    let target = format!("/api/history?type=withdraw,announce&limit=1&before={next}");
    let (_, _, body) = crate::http::route(&ctx, "GET", &target).await;
    let reply: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reply["events"], page["ok"]["events"]);
    assert!(error(&ask(r#"{"cmd":"history","before":"x"}"#).await).contains("before \"x\""));

    // The same over HTTP, without the user.
    let (status, _, body) = crate::http::route(
        &ctx,
        "GET",
        "/api/history?prefix=192.0.2.0%2F24&type=withdraw",
    )
    .await;
    assert_eq!(status, "200 OK", "{body}");
    let reply: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reply["events"][1]["reason"], "disk full");
    assert!(reply["events"][1].get("user").is_none());
    for bad in ["type=nope", "limit=x", "foo=1", "since=soon", "before=x"] {
        let (status, _, _) = crate::http::route(&ctx, "GET", &format!("/api/history?{bad}")).await;
        assert_eq!(status, "400 Bad Request", "{bad}");
    }
}

#[tokio::test]
async fn http_streams_history_only_on_request() {
    let (ctx, _rib, mut reporters) = context();
    let listener = crate::http::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(crate::http::run(listener, ctx.clone(), shutdown_rx));
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
    let bad = http(addr, &get("/api/events?history=1&foo=1")).await;
    assert_eq!(bad.0, 400);

    let mut streams = Vec::new();
    // Without history=1 the query is ignored, as it always was.
    for query in ["t=5", "history=1&neighbor=10.0.0.2"] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = get(&format!("/api/events?{query}"));
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while !line.starts_with("data: ") {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
        }
        streams.push(reader);
    }
    let disable = br#"{"cmd":"peer","peer":"2","action":"disable","reason":"maintenance"}"#;
    handle(&ctx, Some(1000), disable).await;
    reporters[1].error("connect: refused");
    let mut seen = Vec::new();
    for reader in &mut streams {
        let mut text = String::new();
        // Both get the peer event; the history comes right after it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout_at(deadline, reader.read_line(&mut line)).await;
            if !matches!(read, Ok(Ok(1..))) {
                break;
            }
            text.push_str(&line);
        }
        seen.push(text);
    }
    assert!(seen[0].contains("event: peer") && !seen[0].contains("event: history"));
    assert_eq!(seen[1].matches("event: history").count(), 2, "{}", seen[1]);
    assert!(seen[1].contains("maintenance") && !seen[1].contains("\"user\""));
    shutdown.send(true).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn history_queries_leave_connections_for_commands() {
    let (ctx, _rib, _reporters) = context();
    let path = socket_path("history-flood");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let listener = bind(&path).unwrap();
    let task = tokio::spawn(run(listener, path.clone(), ctx.clone(), shutdown_rx));
    let mut clients = Vec::new();
    for _ in 0..MAX_CONNECTIONS - 1 {
        clients.push(Client::connect(&path).await);
    }
    // Nobody gets a turn until this is dropped.
    let turn = ctx.queries.turn.acquire().await.unwrap();
    let ask = clients
        .into_iter()
        .map(|mut client| tokio::spawn(async move { client.send(r#"{"cmd":"history"}"#).await }));
    let asked: Vec<_> = ask.collect();
    let mut operator = Client::connect(&path).await;
    let reply = operator
        .send(r#"{"cmd":"withdraw","prefixes":["192.0.2.0/24"]}"#)
        .await;
    assert!(reply["ok"].is_object(), "{reply}");
    // All but a few were told to try again, without waiting for a turn.
    let refused =
        |asked: &[tokio::task::JoinHandle<Value>]| asked.iter().filter(|a| a.is_finished()).count();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while refused(&asked) < MAX_CONNECTIONS - 1 - events::MAX_WAITING
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(turn);
    let mut busy = 0;
    for task in asked {
        let reply = task.await.unwrap();
        busy += usize::from(reply["error"] == events::BUSY);
    }
    assert!(busy >= MAX_CONNECTIONS - 1 - events::MAX_WAITING, "{busy}");
    shutdown.send(true).unwrap();
    task.await.unwrap();
}

/// The daemon confirms a restart and then stops. A reply lost in between
/// made `ansage upgrade` fail although ansage was restarting.
#[tokio::test]
async fn a_shutdown_waits_for_replies_but_not_for_idle_clients() {
    let (mut ctx, _rib, _reporters) = context();
    let (tx, mut restarts) = mpsc::channel::<RestartRequest>(1);
    Arc::get_mut(&mut ctx).unwrap().restart = Some(tx);
    let path = socket_path("last-reply");
    let listener = bind(&path).unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run(listener, path.clone(), ctx, shutdown_rx));

    let mut idle = Client::connect(&path).await;
    idle.send(r#"{"cmd":"summary"}"#).await;
    let mut watching = Client::connect(&path).await;
    watching.send(r#"{"cmd":"watch"}"#).await;
    let mut client = Client::connect(&path).await;
    let request = b"{\"cmd\":\"restart\",\"force\":true}\n";
    client.writer.write_all(request).await.unwrap();
    let confirm = restarts.recv().await.unwrap();

    let start = std::time::Instant::now();
    shutdown.send(true).unwrap();
    // Longer than it takes to end all clients at once.
    tokio::time::sleep(Duration::from_millis(50)).await;
    confirm.send(Ok(())).unwrap();
    assert!(client.recv().await["ok"].is_object());
    task.await.unwrap();
    assert!(start.elapsed() < LAST_REPLIES, "waited for idle clients");
    assert!(!path.exists());
}

/// Secrets in everything a neighbor, an operator or the config can put into
/// a reply. The replies are the real ones, the report has none of them.
#[tokio::test]
async fn reports_have_no_secrets() {
    use super::proto::{HistoryRequest, Request};
    use ansage_bgp::{session::DownReason, wire::Notification};
    const SECRET: &str = "SECRET";
    let hex: String = SECRET.bytes().map(|b| format!("{b:02x}")).collect();

    let (mut ctx, _rib, mut reporters) = context();
    {
        let ctx = Arc::get_mut(&mut ctx).unwrap();
        ctx.config_path = Some("/home/SECRET/ansage.toml".into());
        let mut peers = ctx.peers.write().unwrap();
        peers[0].neighbor.description = Some(SECRET.into());
    }
    reporters[0].error("connect: SECRET");
    reporters[0].error("connect: Connection refused (os error 111)");
    let shutdown = Notification::admin_shutdown(SECRET);
    reporters[0].down(&DownReason::Received(shutdown));
    reporters[1].error("SECRET");
    reporters[1].down(&DownReason::ConnectionClosed);

    let ask = async |request: Request| {
        let reply = answer::answer_user(&ctx, Some(4_242_424), request).await;
        reply.unwrap()
    };
    let reason = || Some(SECRET.to_string());
    let prefixes = || vec!["192.0.2.0/24".to_string()];
    ask(Request::DrainPrefixes {
        prefixes: prefixes(),
        reason: reason(),
    })
    .await;
    ask(Request::Withdraw {
        prefixes: prefixes(),
        reason: reason(),
    })
    .await;
    // Reads like a reason of ansage, and is the operator's all the same.
    ask(Request::Announce {
        prefixes: prefixes(),
        reason: Some("administrative".into()),
    })
    .await;

    let config = crate::config::Config::from_source(
        Path::new("ansage.toml"),
        "asn = 64500 # SECRET
        router_id = '192.0.2.1'
        control_socket = '/home/SECRET/ansage.sock'
        [[neighbor]]
        address = '10.0.0.1'
        asn = 64501
        password = 'SECRET'
        description = 'SECRET'"
            .into(),
    )
    .unwrap();
    let config = serde_json::to_value(crate::config::SharedConfig::from(&config)).unwrap();
    // Already without them when it leaves the daemon.
    assert!(!config.to_string().contains(SECRET), "{config:#}");
    let running = serde_json::json!({"path": ctx.config_path, "config": config});

    let history = Request::History(HistoryRequest::default());
    let replies = [
        ("summary", ask(Request::Summary).await),
        ("doctor", ask(Request::Doctor).await),
        ("peers", ask(Request::Peers { peer: None }).await),
        ("history", ask(history).await),
    ];
    for (name, reply) in &replies {
        let has_secret = reply.to_string().contains(SECRET);
        assert_eq!(has_secret, *name != "doctor", "{name}: {reply:#}");
    }
    let report = crate::cli::report::tests::report(Path::new("/nonexistent"), |request| {
        let name = match request {
            Request::Config => return Ok(running.clone()),
            Request::Summary => "summary",
            Request::Doctor => "doctor",
            Request::Peers { .. } => "peers",
            Request::History(_) => "history",
            _ => return Err(crate::cli::ClientError::Ansage(SECRET.into())),
        };
        Ok(replies.iter().find(|r| r.0 == name).unwrap().1.clone())
    });
    let text = report.to_string();
    for secret in [SECRET, &hex, "4242424"] {
        assert!(!text.contains(secret), "{secret}: {report:#}");
    }

    // What is needed to help is still there.
    let sections = &report["sections"];
    let neighbors = &sections["neighbors"];
    assert_eq!(neighbors[0]["neighbor"]["address"], "10.0.0.1:179");
    assert_eq!(neighbors[0]["neighbor"]["description"], "<removed>");
    let error = &neighbors[0]["status"]["last_error"]["message"];
    assert_eq!(error, "connect: Connection refused (os error 111)");
    let down = &neighbors[0]["status"]["last_down"];
    assert_eq!(down["reason"], "notification received");
    assert_eq!(down["notification"]["subcode"], 2);
    assert_eq!(down["notification"]["shutdown_text"], "<removed>");
    assert_eq!(down["notification"]["data"], "<removed>");
    let down = &neighbors[1]["status"]["last_down"];
    assert_eq!(down["reason"], "connection closed");
    let reasons: Vec<&str> = sections["events"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["reason"].as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "connect: <removed>",
            "connect: Connection refused (os error 111)",
            "notification received: cease (6/2) <removed>",
            "<removed>",
            "connection closed",
            "<removed>",
            "<removed>",
            "<removed>",
        ]
    );
    assert_eq!(sections["summary"]["asn"], 64500);
    assert_eq!(sections["doctor"]["issues"][0], "10.0.0.1:179 is Idle");
    let missing = report["unavailable"].as_object().unwrap();
    let missing: Vec<_> = missing.keys().collect();
    assert_eq!(missing, ["config_on_disk", "kernel_routes", "reload"]);
}

/// A client in another directory has to find the same file.
#[tokio::test]
async fn the_config_path_is_absolute() {
    let (mut ctx, _rib, _reporters) = context();
    let (tx, mut rx) = mpsc::channel::<ReloadRequest>(1);
    {
        let ctx = Arc::get_mut(&mut ctx).unwrap();
        ctx.config_path = Some("ansage.toml".into());
        ctx.reload = Some(tx);
    }
    tokio::spawn(async move {
        let request = rx.recv().await.unwrap();
        assert!(matches!(request.action, ReloadAction::Config));
        let _ = request.reply.send(Ok(Value::Null));
    });
    let reply = answer::answer(&ctx, super::proto::Request::Config).await;
    let expected = std::env::current_dir().unwrap().join("ansage.toml");
    assert_eq!(reply.unwrap()["path"], expected.to_str().unwrap());
}

#[tokio::test]
async fn rpki_http_and_doctor_follow_the_data_in_use() {
    use ansage_rtr::{session::Update as Records, table::VrpTable, wire::Vrp};
    let source = "127.0.0.1:3323".parse().unwrap();
    let vrp = Vrp {
        prefix: "192.0.2.0/24".parse().unwrap(),
        max_len: 24,
        asn: 64511,
    };
    let table = VrpTable::default()
        .apply(Records::Full(vec![vrp]))
        .unwrap()
        .0;
    let (health, rx) = watch::channel((vec![source], Some(source)));
    let (data, snapshots) = watch::channel(Some(crate::rpki::Data {
        source,
        serial: 123,
        expires: std::time::Instant::now() + Duration::from_secs(300),
        table: table.into(),
    }));
    let (ctx, _rib, _reporters) = context_with(|rib| {
        rib.health = Some(rx);
        rib.snapshots = Some(snapshots);
    });
    let listener = crate::http::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(crate::http::run(listener, ctx.clone(), shutdown_rx));
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
    let (_, body) = http(addr, &get("/api/summary")).await;
    let json = serde_json::from_str::<Value>(&body).unwrap();
    assert_eq!(json["rpki"]["invalid_own"], 1);
    assert_eq!(json["rpki"]["serial"], 123);
    let (_, body) = http(addr, &get("/api/rib?prefix=192.0.2.0%2F24")).await;
    let route = &serde_json::from_str::<Value>(&body).unwrap()["routes"][0];
    assert_eq!(route["best"], true);
    assert_eq!(route["rpki"]["state"], "invalid");
    let (_, metrics) = http(addr, &get("/metrics")).await;
    assert!(metrics.contains("ansage_rpki_invalid_own 1"));
    assert!(metrics.contains("ansage_rpki_cache_synced 1"));
    assert!(metrics.contains(r#"ansage_rpki_retained{state="not-found"} 0"#));
    assert!(!metrics.contains("127.0.0.1:3323"));
    health.send_replace((vec![source], None));
    let doctor = diagnostics::doctor(&ctx, &ctx.peers()).await.unwrap();
    assert!(doctor["issues"].to_string().contains("retained data"));
    assert!(doctor["issues"].to_string().contains("remain announced"));
    data.send_replace(None);
    let doctor = diagnostics::doctor(&ctx, &ctx.peers()).await.unwrap();
    assert!(doctor["issues"].to_string().contains("no data"));
    assert_eq!(doctor["rpki"]["invalid_own"], 0);
    let (_, metrics) = http(addr, &get("/metrics")).await;
    assert!(metrics.contains("ansage_rpki_data_available 0"));
    shutdown.send(true).unwrap();
    task.await.unwrap();
}
