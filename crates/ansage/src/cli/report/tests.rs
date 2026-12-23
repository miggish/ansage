use super::*;

/// The report as JSON from what `ask` answers.
pub(crate) fn report(config: &Path, ask: impl Fn(Request) -> Answer + Sync) -> Value {
    let (report, _) = collect(Some(config), Timestamp(1_798_049_700_000), ask);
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
    let config = &report["sections"]["config_on_disk"];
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
            "missing-key.toml",
            "asn = 64500\nrouter_id = '192.0.2.1'\n[[neighbor]]\naddress = '192.0.2.2'\n\
             asn = 64501\npassword_file = '/nonexistent/SECRET'",
        ),
        (
            "invalid.toml",
            "asn = 64500\nrouter_id = '192.0.2.1'\n[[neighbor]]\naddress = '192.0.2.2'\n\
             asn = 64501\nimport = 'SECRET'",
        ),
    ] {
        let path = config_file(name, text);
        let (report, full) = collect(Some(&path), Timestamp(0), |_| {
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
    assert_eq!(
        file_name(Timestamp(1_798_049_700_000)),
        "ansage-report-20261223-181500.json"
    );
    let path = std::env::temp_dir().join(format!("ansage-report-{}.json", std::process::id()));
    write(&path, "first").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    let again = write(&path, "second").unwrap_err();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(text, "first");
}

/// The file of another ansage would mislead.
#[test]
fn the_config_file_is_the_one_of_the_daemon() {
    let path = config_file("daemon.toml", "asn = 64999\nrouter_id = '192.0.2.1'");
    let config = SharedConfig::from(&Config::load(&path).unwrap());
    let running = serde_json::json!({"path": path, "config": config});
    let now = Timestamp(0);
    let (report, _) = collect(None, now, |request| match request {
        Request::Config => Ok(running.clone()),
        _ => Err(ClientError::NoReply),
    });
    std::fs::remove_file(&path).unwrap();
    let report = serde_json::to_value(report).unwrap();
    assert_eq!(report["sections"]["config_on_disk"]["asn"], 64999);

    // An older daemon runs, but does not know the request.
    let (report, _) = collect(None, now, |_| {
        Err(ClientError::Ansage("bad request".into()))
    });
    assert_eq!(
        report.unavailable["config_on_disk"],
        "the running ansage does not say which file it uses"
    );
}

#[test]
fn values_of_a_bad_reply_are_not_quoted() {
    let (_, full) = collect(Some(Path::new("/nonexistent")), Timestamp(0), |_| {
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
