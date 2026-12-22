import { join } from "node:path";
import type { NextConfig } from "next";

// A static export (out/): plain files, no server. Every page is rendered at build time; the
// Markdown pages, llms.txt and the search index are written next to them (see package.json).
const config: NextConfig = {
	output: "export",
	// /docs/guides/drain -> out/docs/guides/drain.html; the host serves it without ".html"
	trailingSlash: false,
	images: { unoptimized: true },
	transpilePackages: ["@miggish/design"],
	turbopack: {
		// the docs and config.rs live outside website/
		root: join(import.meta.dirname, ".."),
		// Tailwind as a Turbopack loader (no PostCSS): styles.css and what it imports
		rules: {
			"*.css": { loaders: ["@tailwindcss/turbopack"], as: "*.css" },
		},
	},
};

export default config;
