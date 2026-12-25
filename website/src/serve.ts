// Serves the static export in out/ (`bun run build` first) the way the host should:
// /docs/x answers with out/docs/x.html, and `Accept: text/markdown` on a docs URL answers with
// its Markdown, out/docs/x.md (Vary: Accept). For development use `bun run dev` instead.
//
// usage: bun src/serve.ts   (PORT, default 3100)
import { join, normalize } from "node:path";
import { siteUrl } from "./lib/site";

const out = join(import.meta.dir, "../out");
const port = Number(Bun.env.PORT ?? 3100);

/** True when the client asks for Markdown before HTML (`Accept: text/markdown`). */
function prefersMarkdown(accept: string | null) {
	if (!accept) return false;
	const q = (type: string) => {
		const part = accept
			.split(",")
			.map((s) => s.trim())
			.find((s) => s.startsWith(type));
		if (!part) return 0;
		const m = /;\s*q=([\d.]+)/.exec(part);
		return m ? Number(m[1]) : 1;
	};
	const md = q("text/markdown");
	return md > 0 && md >= q("text/html");
}

async function file(path: string, headers: Record<string, string> = {}) {
	const f = Bun.file(path);
	if (!(await f.exists())) return undefined;
	const type: Record<string, string> = path.endsWith(".md")
		? {
				Link: `<${siteUrl}${path.slice(out.length, -3)}>; rel="canonical"`,
				"Content-Type": "text/markdown; charset=utf-8",
			}
		: {};
	return new Response(f, { headers: { ...type, ...headers } });
}

Bun.serve({
	port,
	async fetch(req) {
		const { pathname } = new URL(req.url);
		const path =
			normalize(decodeURIComponent(pathname)).replace(/\/+$/, "") || "/";
		if (path.includes("..")) return new Response("bad path", { status: 400 });
		const target = join(out, path);

		if (path === "/docs" || path.startsWith("/docs/")) {
			if (!path.endsWith(".md") && prefersMarkdown(req.headers.get("accept"))) {
				const md = await file(`${target}.md`, { Vary: "Accept" });
				if (md) return md;
			}
			const page = await file(`${target}.html`, { Vary: "Accept" });
			if (page) return page;
		}
		return (
			(await file(join(target, "index.html"))) ??
			(await file(target)) ??
			(await file(`${target}.html`)) ??
			new Response(Bun.file(join(out, "404.html")), { status: 404 })
		);
	},
});

console.log(`ansage website (out/) on http://localhost:${port}`);
