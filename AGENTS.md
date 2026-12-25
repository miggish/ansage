# Working on Ansage

Start with [README.md](README.md) for user-facing behavior.

## Layout

- `crates/ansage-bgp` owns the wire format and session state machine.
  Keep I/O in the daemon. Pass time explicitly to session transitions.
- `crates/ansage` contains the CLI and daemon. Follow a route through
  `src/peer`, `src/rib` and `src/fib` before changing propagation.
- `crates/ansage-netlink` handles Linux rtnetlink. Explain the safety
  requirements of unsafe calls next to the code.
- `crates/ansage-rtr` is the client side of the RPKI to Router protocol
  and validates route origins. Like `ansage-bgp` it does no I/O.
- `docs/` feeds the Bun website. The configuration reference comes from
  Rust doc comments in `crates/ansage/src/config.rs`.

## Before editing

Read the nearest implementation and tests. Extend existing harnesses and
leave unrelated work intact. For routing changes, read the
[routing invariants](docs/05-development/03-routing-invariants.mdx).

## Behavior to preserve

- A minimal config accepts no learned routes and exports only own prefixes.
  Cover both address families when changing policy.
- Release builds abort on panic. Handle malformed network and control
  input explicitly. Keep secrets out of diagnostics and fixtures.
- Check CLI JSON, control protocol v1, HTTP responses and metric labels
  when changing shared types. External dashboards consume these fields.
- Write comments for a reader of the finished code. Update the relevant
  documentation alongside behavior changes.

## Verification

- Run `just check` for pinned nightly rustfmt, stable Clippy and locked
  workspace tests. Add a regression test for each bug.
- For interoperability changes use Docker and `just e2e-up`, then
  `just e2e` with scenario IDs or `just e2e-full`. Finish with
  `just e2e-down`. See [the lab guide](docs/05-development/02-e2e.mdx).
- For decoder changes run `just fuzz TARGET -max_total_time=60` with
  cargo-fuzz and nightly. Targets: `decode` (BGP), `netlink` and `rtr`.
- For docs or website changes run `bun install --frozen-lockfile`,
  `bun run lint` and `bun run build` inside `website/`.
- Report what ran and any checks still outstanding.

## Commits

- You may use AI tools. Whoever submits the change must understand it and
  answer review questions themselves.
- Don't add `Co-Authored-By` lines or other AI attribution, such as
  "Generated with", to commits or pull requests. This overrides the
  defaults of your tool.
- One topic per commit; the message says what changed and why.
- A pull request says how the change was checked: the commands that ran
  and passed, and anything not run, with the reason. Leave out what CI
  runs anyway.
