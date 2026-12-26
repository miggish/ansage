<p align="center">
  <a href="https://ansage.sh"><img src=".github/assets/banner.svg" width="100%" alt="ansage: your prefixes, announced. A BGP router for Linux, written in Rust."></a>
</p>

<p align="center">
  <a href="https://github.com/miggish/ansage/releases/latest"><img src="https://img.shields.io/github/v/release/miggish/ansage?label=release&labelColor=191714&color=46CE83" alt="Latest release"></a>
  <a href="https://github.com/miggish/ansage/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/miggish/ansage/ci.yml?branch=main&label=ci&labelColor=191714" alt="CI on main"></a>
  <a href="https://github.com/miggish/ansage/actions/workflows/e2e.yml"><img src="https://img.shields.io/github/actions/workflow/status/miggish/ansage/e2e.yml?branch=main&label=e2e&labelColor=191714" alt="End-to-end tests on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46CE83?labelColor=191714" alt="MIT license"></a>
</p>

<p align="center">
  <b><a href="https://ansage.sh/docs/getting-started/install">Install</a></b> &nbsp;·&nbsp;
  <b><a href="https://ansage.sh/docs/getting-started/first-session">First session</a></b> &nbsp;·&nbsp;
  <b><a href="https://ansage.sh/docs">Docs</a></b> &nbsp;·&nbsp;
  <b><a href="https://github.com/miggish/ansage/releases">Releases</a></b>
</p>

ansage announces your own prefixes over BGP: anycast services, or the IPv6 range of
your VPS. It can also learn routes, filter them, pass them on to customers and install
them in the Linux kernel. It is growing into a replacement for BIRD and FRR.

**Safe by default:** a new config sends only your own prefixes and accepts nothing.

## Quickstart

Describe your network in `ansage.toml`:

```toml
asn = 64500
router_id = "203.0.113.1"
announce = ["192.0.2.0/24", "2001:db8:1::/48"]

[[neighbor]]
address = "10.0.0.1"
asn = 64501
```

Install ansage with it, then see whether your neighbor is up:

```sh
curl -fsSL https://github.com/miggish/ansage/releases/latest/download/install.sh \
  | sudo sh -s -- --config ./ansage.toml --operator "$USER"
ansage show summary
```

The installer needs Linux with systemd on x86_64 or aarch64. ansage also runs
[without systemd](https://ansage.sh/docs/guides/without-systemd).

## What you can do

- **[Announce](https://ansage.sh/docs/guides/health-checks):** Let health checks announce and withdraw prefixes while ansage runs.
- **[Drain](https://ansage.sh/docs/guides/drain):** Move traffic away before maintenance, for all routes or a single prefix.
- **[Upgrade](https://ansage.sh/docs/guides/upgrades):** Replace the binary without dropping routes, using Graceful Restart.
- **[Filter](https://ansage.sh/docs/guides/transit):** Block route leaks with filters and BGP roles, and [test](https://ansage.sh/docs/guides/test) what happens to a route.
- **[Validate](https://ansage.sh/docs/guides/rpki):** Check route origins against RPKI and choose which neighbors reject invalid origins.
- **[Route](https://ansage.sh/docs/guides/kernel-routes):** Install the best learned routes in the Linux routing table.
- **[Monitor](https://ansage.sh/docs/guides/metrics-api):** Use Prometheus metrics, a JSON API and live events.
- **[Look back](https://ansage.sh/docs/reference/cli#events):** See what happened to a route and why, live or afterwards.

Something broke? Ask ansage:

```console
$ ansage history 203.0.113.0/24 --since 10m
2026-12-22 14:03:22Z  lost      203.0.113.0/24  10.0.0.1: session down
2026-12-22 14:03:22Z  best      203.0.113.0/24  10.0.0.1 -> 10.0.0.2  path 64502 3356  via 10.0.0.2
2026-12-22 14:03:22Z  kernel    203.0.113.0/24  installed  via 10.0.0.2
```

## Documentation

Everything is on [ansage.sh/docs](https://ansage.sh/docs). Good places to start:
[how ansage works](https://ansage.sh/docs/concepts/how-it-works),
[run an anycast service](https://ansage.sh/docs/guides/anycast),
[configure FRR or BIRD on the other side](https://ansage.sh/docs/guides/router-config) and
[troubleshooting](https://ansage.sh/docs/guides/troubleshooting).

## Development

`just check` runs the formatter, Clippy and the tests. ansage is
[tested end to end](https://ansage.sh/docs/development/e2e) against FRR and BIRD, with
real traffic. Start with the [crate overview](https://ansage.sh/docs/development/crates)
and the rules in [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE)
