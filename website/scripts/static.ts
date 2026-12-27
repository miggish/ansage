// Writes the files of the site that are not pages into public/, which Next copies into the
// export as they are: every docs page as Markdown (/docs/x.md), llms.txt and llms-full.txt, and the
// favicon. Runs before `next dev` and `next build` (package.json), after
// scripts/extract-config.mjs (the config reference's Markdown needs its schema).
//
// usage: bun scripts/static.ts
import { spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Logo } from "../src/components/logo";
import { mdxComponents } from "../src/components/mdx";
import { loadDocs, type Page } from "../src/content";
import { siteUrl } from "../src/lib/site";
import { markdownComponents, pageMarkdown } from "../src/markdown";

const root = join(import.meta.dir, "..");
const out = join(root, "public");

function write(path: string, content: string) {
	const file = join(out, path);
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, content);
}

// The HTML and the Markdown side must know the same components.
const htmlComponents = Object.keys(mdxComponents).filter((k) =>
	/^[A-Z]/.test(k),
);
const missing = htmlComponents
	.filter((k) => !markdownComponents.includes(k))
	.concat(markdownComponents.filter((k) => !htmlComponents.includes(k)));
if (missing.length) {
	throw new Error(
		`components without both forms (HTML and Markdown): ${missing}`,
	);
}

rmSync(out, { recursive: true, force: true });

// docs as Markdown, at /docs/x.md (the HTML page is /docs/x)
const docs = loadDocs();
const markdown: string[] = [];
for (const page of docs.pages) {
	const md = pageMarkdown(page);
	write(`${page.url}.md`, md);
	markdown.push(md);
}

// for agents: an index of the .md pages, and all pages in one file
const entry = (p: Page) =>
	`- [${p.title}](${p.url}.md)${p.description ? `: ${p.description}` : ""}`;
write(
	"llms.txt",
	`# ansage

> BGP router for Linux, written in Rust, growing into a replacement for BIRD and FRR. Safe by default: a new config sends only your own prefixes and accepts nothing. Today it announces your own prefixes (anycast, a VPS's IPv6 range), passes routes on to customers with roles and filters, and installs learned routes into the Linux kernel.

Every page is available as Markdown: append \`.md\` to its URL, or send \`Accept: text/markdown\`.
All pages in one file: /llms-full.txt

${entry(docs.intro)}

${docs.sections.map((s) => `## ${s.title}\n\n${s.pages.map(entry).join("\n")}`).join("\n\n")}
`,
);
write("llms-full.txt", `${markdown.join("\n\n")}`);

// for search engines: the HTML pages, at the URLs the site links to (no trailing slash)
// Source archives and shallow clones may lack the commit that changed a page.
function lastModified(page?: Page) {
	const sources = page
		? [`../docs/${page.file}`]
		: [
				"src/views/home.tsx",
				"src/components/home",
				"src/lib/site.ts",
				"src/lib/seo.tsx",
			];
	if (page?.body.includes("<ConfigReference"))
		sources.push("../crates/ansage/src/config.rs");
	const result = spawnSync(
		"git",
		["log", "-1", "--format=%cI", "--", ...sources],
		{ cwd: root, encoding: "utf8" },
	);
	return result.stdout?.trim();
}

const locations = [];
const history = spawnSync("git", ["rev-parse", "--is-shallow-repository"], {
	cwd: root,
	encoding: "utf8",
});
for (const page of [undefined, ...docs.pages]) {
	const url = siteUrl + (page?.url ?? "/");
	const date = history.stdout?.trim() === "false" && lastModified(page);
	locations.push(
		`\t<url><loc>${url}</loc>${date ? `<lastmod>${date}</lastmod>` : ""}</url>`,
	);
}
write(
	"sitemap.xml",
	`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${locations.join("\n")}
</urlset>
`,
);
write(
	"robots.txt",
	`User-agent: *
Allow: /

Sitemap: ${siteUrl}/sitemap.xml
`,
);

write("favicon.svg", `${renderToStaticMarkup(createElement(Logo))}\n`);

console.log(`wrote ${docs.pages.length} Markdown pages to public/`);

// Mycel path rules have static values. Expand one canonical per Markdown file.
const config = Bun.JSONC.parse(
	await Bun.file(join(root, "mycel.jsonc")).text(),
) as {
	assets: { directory: string };
	header_rules: { path: string; set: Record<string, string> }[];
};
config.assets.directory = "../out";
for (const page of docs.pages) {
	config.header_rules.unshift({
		path: `${page.url}.md`,
		set: {
			"content-type": "text/markdown; charset=utf-8",
			link: `<${siteUrl}${page.url}>; rel="canonical"`,
		},
	});
}
mkdirSync(join(root, ".deploy"), { recursive: true });
writeFileSync(
	join(root, ".deploy/mycel.json"),
	JSON.stringify(config, null, 2),
);
