use super::*;

/// The report as JSON from what `ask` answers.
pub(crate) fn report(config: &Path, ask: impl Fn(Request) -> Answer + Sync) -> Value {
    let (report, _) = collect(Some(config), true, Timestamp(1_798_049_700_000), ask);
    serde_json::to_value(report).unwrap()
}

fn offline(_: Request) -> Answer {
    Err(ClientError::NoReply)
}

fn config_file(name: &str, text: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ansage-report-{}-{name}", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn works_without_a_daemon() {
    let path = config_file(
        "offline.toml",
        "asn = 64500 # SECRET
        router_id = '192.0.2.1'
        control_socket = '/home/SECRET/ansage.sock'
        announce = ['192.0.2.0/24', '2001:db8::/32']
        [filter.customers]
        [[filter.customers.rule]]
        prefixes = ['198.51.100.0/22 le 24', '2001:db8:1::/48']
        communities = ['64500:200']
        large_communities = ['64500:1:2']
        action = 'accept'
        [[neighbor]]
        address = '192.0.2.2'
        asn = 64501
        description = 'SECRET'
        password = 'SECRET'
        import = 'customers'
        [[neighbor]]
        address = '2001:db8::2'
        asn = 64502",
    );
    let report = report(&path, offline);
    std::fs::remove_file(&path).unwrap();
    assert!(!report.to_string().contains("SECRET"), "{report:#}");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["generated_at"], "2026-12-23T18:15:00Z");
    assert_eq!(report["daemon_version"], Value::Null);
    assert_eq!(report["unavailable"].as_object().unwrap().len(), 7);
    assert_eq!(report["sections"]["summary"], Value::Null);
    assert_eq!(report["sections"].as_object().unwrap().len(), SECTIONS);
    let disk = &report["sections"]["config_on_disk"];
    assert_eq!(disk["source"], "--config");
    assert_eq!(disk["is_daemons_file"], Value::Null);
    let config = &disk["config"];
    assert_eq!(config["control_socket"], "custom");
    let neighbors = &config["neighbor"];
    assert_eq!(neighbors[0]["password"], "<removed>");
    assert_eq!(neighbors[0]["password_file"], Value::Null);
    assert_eq!(neighbors[0]["description"], "<removed>");
    assert_eq!(neighbors[1]["password"], Value::Null);
    assert_eq!(neighbors[1]["address"], "2001:db8::2");
    let rule = &config["filter"]["customers"][0];
    assert_eq!(rule["prefixes"][0], "198.51.100.0/22 ge 22 le 24");
    assert_eq!(rule["prefixes"][1], "2001:db8:1::/48");
    assert_eq!(rule["communities"][0], "64500:200");
    assert_eq!(rule["large_communities"][0], "64500:1:2");
}

#[test]
fn errors_do_not_quote_the_config_or_the_daemon() {
    for (name, text) in [
        ("parse.toml", "asn = 64500\npassword = SECRET"),
        ("unknown.toml", "asn = 64500\nSECRET = 1"),
        (
            "invalid.toml",
            "asn = 64500\nrouter_id = '192.0.2.1'\n[[neighbor]]\naddress = '192.0.2.2'\n\
             asn = 64501\nimport = 'SECRET'",
        ),
    ] {
        let path = config_file(name, text);
        let (report, full) = collect(Some(&path), true, Timestamp(0), |_| {
            Err(ClientError::Ansage("SECRET".into()))
        });
        std::fs::remove_file(&path).unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert!(!report.to_string().contains("SECRET"), "{name}: {report:#}");
        assert_eq!(report["unavailable"].as_object().unwrap().len(), 8);
        // Output on the terminal gets shared too.
        assert!(
            full.iter().all(|(_, err)| !err.contains("SECRET")),
            "{full:?}"
        );
        let (_, disk) = full.iter().find(|m| m.0 == "config_on_disk").unwrap();
        assert!(disk.contains("ansage check -c "), "{disk}");
        if name == "parse.toml" {
            assert!(disk.contains("in line 2"), "{disk}");
        }
    }
}

#[test]
fn one_bad_answer_does_not_stop_the_others() {
    let report = report(Path::new("/nonexistent"), |request| match request {
        Request::ReloadStatus => Ok(serde_json::json!({
            "outcome": "applied", "remaining_seconds": null, "error": "SECRET",
            "disk": "in_sync", "recovery": "disabled", "new_field": "SECRET",
        })),
        Request::Fib => Err(ClientError::Ansage(NO_KERNEL.into())),
        Request::Summary => Ok(serde_json::json!("SECRET")),
        Request::Config => Err(ClientError::Ansage("bad request: SECRET".into())),
        _ => Err(ClientError::NoReply),
    });
    assert!(!report.to_string().contains("SECRET"), "{report:#}");
    let sections = &report["sections"];
    assert_eq!(sections["reload"]["outcome"], "applied");
    assert_eq!(sections["reload"]["error"], "<removed>");
    assert_eq!(sections["kernel_routes"]["enabled"], false);
    let unavailable = &report["unavailable"];
    assert_eq!(unavailable["summary"], "unexpected reply");
    assert_eq!(
        unavailable["running_config"],
        "the running ansage does not know this request"
    );
    assert_eq!(unavailable["kernel_routes"], Value::Null);
}

#[test]
fn files_are_private_and_never_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let name = file_name(Timestamp(1_798_049_700_000));
    assert_eq!(name, "ansage-report-20261223-181500");
    let dir = std::env::temp_dir().join(format!("ansage-reports-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let first = write_new(&dir, &name, "first").unwrap();
    let second = write_new(&dir, &name, "second").unwrap();
    let text = std::fs::read_to_string(dir.join(&first)).unwrap();
    let mode = std::fs::metadata(dir.join(&first))
        .unwrap()
        .permissions()
        .mode();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(first, "ansage-report-20261223-181500.json");
    assert_eq!(second, "ansage-report-20261223-181500-2.json");
    assert_eq!(text, "first");
    assert_eq!(mode & 0o777, 0o600);
}

/// The file of another ansage would mislead.
#[test]
fn the_config_file_is_the_one_of_the_daemon() {
    let path = config_file("daemon.toml", "asn = 64999\nrouter_id = '192.0.2.1'");
    let config = SharedConfig::from(&Config::load(&path).unwrap());
    let running = serde_json::json!({"path": path, "config": config});
    let now = Timestamp(0);
    let (report, _) = collect(None, true, now, |request| match request {
        Request::Config => Ok(running.clone()),
        _ => Err(ClientError::NoReply),
    });
    std::fs::remove_file(&path).unwrap();
    let report = serde_json::to_value(report).unwrap();
    assert_eq!(report["sections"]["config_on_disk"]["config"]["asn"], 64999);

    // An older daemon runs, but does not know the request.
    let (report, _) = collect(None, true, now, |_| {
        Err(ClientError::Ansage("bad request".into()))
    });
    assert_eq!(
        report.unavailable["config_on_disk"],
        "not known which file ansage uses"
    );
}

#[test]
fn values_of_a_bad_reply_are_not_quoted() {
    let (_, full) = collect(Some(Path::new("/nonexistent")), true, Timestamp(0), |_| {
        Ok(serde_json::json!("SECRET"))
    });
    assert_eq!(full.len(), 8);
    assert!(
        full.iter().all(|(_, err)| !err.contains("SECRET")),
        "{full:?}"
    );
}

/// A newer daemon sends more; the known part is still worth having.
#[test]
fn unknown_settings_are_dropped_and_the_rest_is_kept() {
    let path = config_file(
        "newer.toml",
        "asn = 64500\nrouter_id = '192.0.2.1'\n[kernel]\ntable = 200\n[history]\npersist = true",
    );
    let config = SharedConfig::from(&Config::load(&path).unwrap());
    std::fs::remove_file(&path).unwrap();
    let mut config = serde_json::to_value(config).unwrap();
    config["new"] = "SECRET".into();
    config["kernel"]["new"] = "SECRET".into();
    config["history"]["new"] = "SECRET".into();
    let report = report(Path::new("/nonexistent"), |request| match request {
        Request::Config => Ok(serde_json::json!({"path": null, "config": config})),
        _ => offline(request),
    });
    assert!(!report.to_string().contains("SECRET"), "{report:#}");
    let running = &report["sections"]["running_config"];
    assert_eq!(running["kernel"]["table"], 200);
    assert_eq!(running["history"]["persist"], true);
}

#[test]
fn kernel_errors_are_complete_and_known() {
    let report = report(Path::new("/nonexistent"), |request| match request {
        Request::Fib => Ok(serde_json::json!({
            "table": 254, "metric": 20, "resolve_via_default": false,
            "installed_ipv4": 0, "installed_ipv6": 0, "failed": 0, "unresolved": 0,
            "shadowed": 0, "adopted": 0, "next_hops": [],
            "errors": {"EINVAL": 1, "io": 2, "errno 95": 3, "SECRET": 4},
        })),
        _ => offline(request),
    });
    assert_eq!(
        report["sections"]["kernel_routes"]["errors"],
        serde_json::json!({"EINVAL": 1, "io": 2, "errno 95": 3, "<removed>": 4})
    );
}

/// A pipe would block forever.
#[test]
fn only_regular_config_files_are_read() {
    let report = report(Path::new("/dev/zero"), offline);
    assert_eq!(
        report["unavailable"]["config_on_disk"],
        "not a regular file, or too large"
    );
}

#[test]
fn a_config_with_unreadable_keys_is_shown_with_the_problem() {
    let path = config_file(
        "keys.toml",
        "asn = 64500\nrouter_id = '192.0.2.1'\n[[neighbor]]\naddress = '192.0.2.2'\n\
         asn = 64501\npassword_file = '/nonexistent/SECRET'",
    );
    let report = report(&path, offline);
    std::fs::remove_file(&path).unwrap();
    assert!(!report.to_string().contains("SECRET"), "{report:#}");
    let disk = &report["sections"]["config_on_disk"];
    let problem = disk["problem"].as_str().unwrap();
    assert!(
        problem.starts_with("a password_file cannot be read: "),
        "{problem}"
    );
    assert_eq!(disk["config"]["neighbor"][0]["password_file"], "<removed>");
}

#[test]
fn says_when_the_named_file_is_not_the_daemons() {
    let text = "asn = 64500\nrouter_id = '192.0.2.1'";
    let (named, other) = (
        config_file("named.toml", text),
        config_file("other.toml", text),
    );
    let is_daemons_file = |daemons: &Path| {
        // The path counts even if the config itself cannot be read.
        let running = serde_json::json!({"path": daemons, "config": "SECRET"});
        let report = report(&named, |request| match request {
            Request::Config => Ok(running.clone()),
            _ => offline(request),
        });
        report["sections"]["config_on_disk"]["is_daemons_file"].clone()
    };
    let results = (is_daemons_file(&named), is_daemons_file(&other));
    std::fs::remove_file(&named).unwrap();
    std::fs::remove_file(&other).unwrap();
    assert_eq!(results, (true.into(), false.into()));
}

/// The packaged file belongs to the default socket, and only if no daemon
/// has it.
#[test]
fn the_packaged_config_is_only_guessed_without_a_daemon() {
    let unknown = |default_socket, kind: ErrorKind| {
        let (report, _) = collect(None, default_socket, Timestamp(0), |_| {
            Err(ClientError::Connect {
                path: "/x".into(),
                source: kind.into(),
            })
        });
        let why = report.unavailable.get("config_on_disk");
        why.is_some_and(|why| why == "not known which file ansage uses")
    };
    assert!(!unknown(true, ErrorKind::NotFound));
    assert!(!unknown(true, ErrorKind::ConnectionRefused));
    assert!(unknown(true, ErrorKind::PermissionDenied));
    assert!(unknown(false, ErrorKind::NotFound));
}

#[test]
fn asks_the_socket_of_the_named_config_or_none() {
    let socket = |text: &str| {
        let path = config_file("socket.toml", text);
        let socket = socket_path(None, Some(&path));
        std::fs::remove_file(&path).unwrap();
        socket
    };
    // Invalid for other reasons.
    assert_eq!(
        socket("typo = 1\ncontrol_socket = '/b.sock'"),
        Ok("/b.sock".into())
    );
    assert_eq!(socket("asn = 1"), Ok(DEFAULT_CONTROL_SOCKET.into()));
    assert!(socket("control_socket = ''").is_err());
    assert!(socket("control_socket = '/b.sock'\nbroken").is_err());
    assert!(socket_path(None, Some(Path::new("/nonexistent"))).is_err());
    let given = socket_path(Some("/a.sock".into()), Some(Path::new("/nonexistent")));
    assert_eq!(given, Ok("/a.sock".into()));
}

#[test]
fn few_requests_at_once_and_again_when_refused() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let (now, most, asked) = (
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    );
    // Goes on only once three wait, so fewer at once would never end.
    let three = std::sync::Barrier::new(3);
    let answers = ask_all([const { Request::Summary }; 6], |_| {
        most.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
        three.wait();
        now.fetch_sub(1, SeqCst);
        Ok(asked.fetch_add(1, SeqCst).into())
    });
    assert!(answers.iter().all(Result::is_ok));
    assert_eq!((asked.into_inner(), most.into_inner()), (6, 3));

    let tries = AtomicUsize::new(0);
    let answer = patiently(Instant::now() + Duration::from_secs(60), || {
        match tries.fetch_add(1, SeqCst) {
            0 => Err(ClientError::Ansage(TOO_MANY.into())),
            _ => Ok(Value::Null),
        }
    });
    assert!(answer.is_ok());
}

/// Every value that identifies a network is in every place of the replies
/// that can hold it. None is left, and equal ones are still equal.
#[test]
fn anonymized_reports_name_no_network_and_keep_what_belongs_together() {
    use serde_json::json;
    let path = config_file(
        "anonymize.toml",
        "asn = 3320
        router_id = '8.8.4.4'
        announce = ['8.8.0.0/16', '2a02:1234::/32']
        announce_managed = ['8.8.4.0/24']
        listen = ['8.8.4.4:179', '[2a02:1234::4]:179']
        metrics_listen = '8.8.4.4:9100'
 [rpki]
 caches = ['8.8.8.8:3323','[2a02:1234::4]:3323']
        [filter.telekom]
        [[filter.telekom.rule]]
        from_neighbor = ['8.8.8.8']
        prefixes = ['8.8.0.0/16 le 24']
        origin_as = [3320, 6939]
        as_path_contains = [6939]
        communities = ['3320:200']
        large_communities = ['3320:1:2']
        action = 'accept'
        add_communities = ['6939:7']
        remove_communities = ['3320:8']
        add_large_communities = ['6939:3:4']
        remove_large_communities = ['3320:5:6']
        [[neighbor]]
        address = '8.8.8.8'
        asn = 6939
        import = 'telekom'
        export = 'telekom'
        role = 'customer'
        next_hop_ipv4 = '8.8.4.4'
        next_hop_ipv6 = '2a02:1234::4'
        next_hop_ipv6_link_local = 'fe80::1234:4'",
    );
    let config: SharedConfig = (&Config::load(&path).unwrap()).into();
    let config = serde_json::to_value(config).unwrap();
    let messages = json!({"open": 1, "update": 1, "notification": 0, "keepalive": 1,
        "route_refresh": 0});
    let evidence = json!({"state":"invalid","origin_asn":6939,"covering":1,"vrps":[{"prefix":"8.8.0.0/16","asn":3320,"max_len":24}]});
    let (mut report, missing) = collect(Some(&path), true, Timestamp(0), |request| {
        Ok(match request {
            Request::Config => json!({"path": path, "config": config}),
            Request::Summary => json!({
                "rpki": {
                    "caches": ["8.8.8.8:3323", "[2a02:1234::4]:3323"], "source": "8.8.8.8:3323",
                    "serial": 1, "synced": true, "expires_in_seconds": 90, "vrps_ipv4": 1,
                    "vrps_ipv6": 0, "rechecking": false, "invalid_own": 0, "own_examples": [],
                    "retained_valid": 0, "retained_invalid": 1, "retained_not_found": 0,
                    "rejected": 1, "examples": [{"prefix": "8.8.4.0/24", "neighbor_id": 1, "evidence": evidence}]
                },
                "version": "0.9.0", "asn": 3320, "router_id": "8.8.4.4", "started": 1, "now": 2,
                "rib": {"prefixes_ipv4": 1, "prefixes_ipv6": 1, "attr_sets": 1},
                "announce": ["8.8.0.0/16", "2a02:1234::/32"],
                "leases": [{"prefix": "8.8.5.0/24", "remaining_seconds": 5}],
                "managed": [{"prefix": "8.8.4.0/24", "announced": true}],
                "drained": null, "drained_prefixes": [{"prefix": "8.8.4.0/24", "since": 1}],
            }),
            Request::Doctor => json!({
                "healthy": false, "peers": 1, "disabled": 0,
                "issues": ["8.8.8.8:179 is Idle", "Kernel routes failed 1, unresolved 2"],
                "hints": [{"id": "x", "neighbor": "8.8.8.8:179", "prefixes": ["8.8.4.0/24"]}],
            }),
            Request::Peers { .. } => json!([{
                "neighbor": {"id": 1, "address": "8.8.8.8:179", "asn": 6939, "description": null,
                    "import": "telekom", "export": "telekom", "role": null, "default_route": false,
                    "max_prefixes_ipv4": null, "max_prefixes_ipv6": null, "tcp_md5": false,
                    "ttl_security": null, "graceful_restart": null},
                "status": {"state": "Established", "since": 1, "local": "8.8.4.4:4321",
                    "session": {"asn": 6939, "bgp_id": "8.8.8.8", "hold_time": 90,
                        "families": [], "route_refresh": true, "four_octet_as": true,
                        "extended_message": true, "extended_next_hop": false, "ibgp": false,
                        "graceful_restart": null, "peer_graceful_restart": null,
                        "peer_role": null},
                    "last_down": null, "last_error": null, "backoff_ms": 1,
                    "next_connect": null, "disabled": false},
                "counters": {"messages_in": messages, "messages_out": messages,
                    "prefixes_announced": 1, "prefixes_withdrawn": 1, "malformed_updates": 0,
                    "discarded_attributes": 0, "decode_errors": 0, "control_drops": 0,
                    "data_drops": 0, "connect_attempts": 1, "connect_failures": 0,
                    "incoming_accepted": 0, "incoming_rejected": 0, "established": 1},
                "rib": null,
            }]),
            Request::Fib => json!({
                "table": 200, "metric": 20, "resolve_via_default": false, "installed_ipv4": 1,
                "installed_ipv6": 1, "failed": 0, "unresolved": 0, "shadowed": 0, "adopted": 0,
                "errors": {},
                "next_hops": [{"address": "8.8.8.8", "link_local": "fe80::1234:4",
                    "link_dev": "telekom0", "id": 1, "via": "8.8.8.8", "dev": "telekom0",
                    "routes": 1}],
            }),
            Request::ReloadStatus => json!({"outcome": "none", "remaining_seconds": null,
                "error": null, "disk": "in_sync", "recovery": "disabled"}),
            Request::History(req) if req.kinds == [Kind::Rejected] => {
                json!({"started":1,"now":2,"more":false,"events":[
                    {"seq":3,"at":1,"type":"rejected","rpki":evidence,"reason":"SECRET"},
                    {"seq":4,"at":1,"type":"rejected"}
                ]})
            }
            Request::History(_) => json!({"started": 1, "now": 2, "more": false, "events": [
                {"seq": 1, "at": 1, "type": "neighbor", "neighbor": "8.8.8.8", "state": "Idle"},
                {"seq": 2, "at": 1, "type": "announce", "prefix": "8.8.4.0/24"},
            ]}),
            other => panic!("{other:?}"),
        })
    });
    std::fs::remove_file(&path).unwrap();
    assert!(missing.is_empty(), "{missing:?}");

    assert_eq!(report.section_count(), 10);
    let plain = serde_json::to_value(&report).unwrap();
    assert_eq!(plain["anonymized"], false);
    report.anonymize(&mut Anonymizer::with_key([3; 32]));
    let report = serde_json::to_value(&report).unwrap();
    assert_eq!(report["anonymized"], true);
    let text = report.to_string();
    for original in ["8.8.", "2a02", "1234", "3320", "6939", "telekom"] {
        assert!(plain.to_string().contains(original));
        assert!(!text.contains(original), "{original}: {report:#}");
    }

    let s = &report["sections"];
    let (config, summary) = (&s["running_config"], &s["summary"]);
    assert_eq!(config, &s["config_on_disk"]["config"]);
    assert_eq!(config["asn"], summary["asn"]);
    assert_eq!(config["router_id"], summary["router_id"]);
    assert_eq!(config["announce"], summary["announce"]);
    let neighbor = &config["neighbor"][0];
    let address = neighbor["address"].as_str().unwrap();
    assert_eq!(config["rpki"]["caches"], summary["rpki"]["caches"]);
    assert_eq!(summary["rpki"]["source"], format!("{address}:3323"));
    assert_eq!(s["rpki_rejections"].as_array().unwrap().len(), 1);
    assert!(!text.contains("SECRET"));
    let evidence = &s["rpki_rejections"][0]["rpki"];
    assert_eq!(evidence, &summary["rpki"]["examples"][0]["evidence"]);
    assert_eq!(evidence["origin_asn"], neighbor["asn"]);
    assert_eq!(evidence["vrps"][0]["asn"], config["asn"]);
    assert_eq!(evidence["vrps"][0]["prefix"], config["announce"][0]);
    let status = &s["neighbors"][0];
    assert_eq!(status["neighbor"]["address"], format!("{address}:179"));
    assert_eq!(status["status"]["session"]["asn"], neighbor["asn"]);
    assert_eq!(s["doctor"]["issues"][0], format!("{address}:179 is Idle"));
    assert_eq!(
        s["doctor"]["hints"][0]["neighbor"],
        format!("{address}:179")
    );
    assert_eq!(s["events"]["events"][0]["neighbor"], address);
    assert_eq!(
        s["events"]["events"][1]["prefix"],
        config["announce_managed"][0]
    );
    let hop = &s["kernel_routes"]["next_hops"][0];
    assert_eq!(
        (&hop["dev"], &hop["via"]),
        (&json!("interface-1"), &json!(address))
    );
    assert_eq!(neighbor["import"], "filter-1");
    let rule = &config["filter"]["filter-1"][0];
    assert_eq!(rule["from_neighbor"][0], address);
    assert_eq!(rule["origin_as"], json!([config["asn"], neighbor["asn"]]));
    let asn = &config["asn"];
    assert_eq!(rule["communities"][0], format!("{asn}:200"));
    assert_eq!(rule["large_communities"][0], format!("{asn}:1:2"));
}
