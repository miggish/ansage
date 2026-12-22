// Linux loopback benchmark. Run with just replay [ipv4 ipv6 cycles route_events].
import { mkdtempSync, readFileSync, readdirSync, rmSync, existsSync } from "node:fs";
import { cpus } from "node:os";

const [ipv4 = 100000, ipv6 = 50000, cycles = 5, routeEvents] = process.argv.slice(2).map(Number);
if (![ipv4, ipv6, cycles].every(n => Number.isSafeInteger(n) && n >= 0)
    || Math.max(ipv4, ipv6) > 1048576 || !cycles || !(ipv4 + ipv6)) {
    throw Error("Expected 0..1048576 routes per family, at least one route and positive cycles");
}
const bin = (process.env.CARGO_TARGET_DIR ?? "target") + "/release";
const dir = mkdtempSync("/tmp/ansage-replay-");
const socket = dir + "/control";
const children = [];
function launch(name, args) {
    const child = Bun.spawn(args, { env: { ...process.env, NOTIFY_SOCKET: undefined }, stdout: "ignore", stderr: Bun.file(dir + "/" + name) });
    children.push(child);
    return child;
}
function cli(...args) {
    const run = Bun.spawnSync([bin + "/ansage", "--socket", socket, "--json", ...args], { timeout: 10000 });
    if (!run.success) throw Error(run.stderr.toString());
    return JSON.parse(run.stdout.toString());
}
async function waitFor(condition) {
    const start = performance.now();
    while (!condition()) {
        if (children.some(p => p.exitCode !== null) || performance.now() - start > 120000)
            throw Error("Replay stopped or timed out");
        await Bun.sleep(5);
    }
}
function resources(pid) {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const field = key => Number(status.match(new RegExp(key + ":\\s+(\\d+)"))[1]);
    return [field("VmRSS"), field("VmHWM"), field("Threads"), readdirSync(`/proc/${pid}/fd`).length];
}
function stop() {
    for (const child of children) if (child.exitCode === null) child.kill("SIGKILL");
}
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => { stop(); process.exit(1); });

let success = false;
try {
    launch("replay", [bin + "/examples/replay", "synthetic", "--ipv4", String(ipv4), "--ipv6", String(ipv6)]);
    let port;
    await waitFor(() => port = readFileSync(dir + "/replay", "utf8").match(/listening on 127\.0\.0\.1:(\d+)/)?.[1]);
    await Bun.write(dir + "/config", `asn = 64500
router_id = "192.0.2.2"
control_socket = "${socket}"
[[neighbor]]
address = "127.0.0.1"
port = ${port}
asn = 64501
import = "all"
export = "none"
${routeEvents === undefined ? "" : `[history]\nroute_events = ${routeEvents}\n`}`);
    console.error(cpus()[0].model, { ipv4, ipv6, cycles, routeEvents });
    console.log("cycle,load_ms,clear_ms,loaded_kib,peak_kib,threads,fds,idle_kib,idle_threads,idle_fds");
    let start = performance.now();
    const daemon = launch("daemon", [bin + "/ansage", "-c", dir + "/config"]);
    await waitFor(() => existsSync(socket));
    for (let cycle = 1; cycle <= cycles; cycle++) {
        if (cycle > 1) {
            start = performance.now();
            cli("peer", "1", "enable");
        }
        await waitFor(() => {
            const { rib } = cli("show", "summary");
            return rib.prefixes_ipv4 === ipv4 && rib.prefixes_ipv6 === ipv6;
        });
        const load = performance.now() - start;
        const loaded = resources(daemon.pid);
        start = performance.now();
        cli("peer", "1", "disable");
        await waitFor(() => {
            const { rib } = cli("show", "summary");
            return rib.prefixes_ipv4 === 0 && rib.prefixes_ipv6 === 0 && rib.attr_sets === 0;
        });
        const clear = performance.now() - start;
        const [idle, peak, threads, fds] = resources(daemon.pid);
        loaded[1] = peak;
        console.log([cycle, load.toFixed(2), clear.toFixed(2), ...loaded, idle, threads, fds].join(","));
    }
    success = true;
} finally {
    stop();
    await Promise.all(children.map(p => p.exited));
    if (success) rmSync(dir, { recursive: true });
    else console.error("Logs retained in", dir);
}
