import type { Metadata } from "next";
import type { Page } from "@/content";
import { release, repoUrl, siteUrl } from "./site";

export const cardSize = { width: 1200, height: 630 };

/** The file name of a page's social card: /docs/guides/drain has /og/guides-drain.png. */
export function cardSlug(page?: Page) {
	if (!page) return "home.png";
	const path = page.url.split("/").slice(2).join("-");
	return `${path || "docs"}.png`;
}

export function preview(page?: Page) {
	return {
		url: siteUrl + (page?.url ?? "/"),
		headline: page
			? page.seoTitle || page.title
			: "Open-source BGP router for Linux, written in Rust",
		description: page
			? page.description
			: "Announce IPv4 and IPv6 prefixes, run anycast services and withdraw unhealthy routes with ansage, an open-source BGP router for Linux written in Rust.",
		image: `/og/${cardSlug(page)}`,
	};
}

export function metadataFor(page?: Page): Metadata {
	const { url, headline, description, image } = preview(page);
	const title = page ? `${headline} · ansage` : `ansage — ${headline}`;
	const images = [{ url: siteUrl + image, ...cardSize, alt: title }];
	return {
		title,
		description,
		alternates: {
			canonical: url,
			...(page && { types: { "text/markdown": `${url}.md` } }),
		},
		openGraph: {
			title,
			description,
			url,
			siteName: "ansage",
			type: page ? "article" : "website",
			images,
		},
		twitter: { card: "summary_large_image", title, description, images },
	};
}

export function StructuredData({ page }: { page?: Page }) {
	const { headline, description, url, image } = preview(page);
	const software = {
		"@type": "SoftwareSourceCode",
		name: "ansage",
		url,
		description,
		codeRepository: repoUrl,
		programmingLanguage: "Rust",
		version: release.version,
		license: "https://spdx.org/licenses/MIT.html",
	};
	const crumbs = [
		["ansage", `${siteUrl}/`],
		["Documentation", `${siteUrl}/docs`],
	];
	if (page && page.url !== "/docs") crumbs.push([page.title, url]);
	const data = {
		"@context": "https://schema.org",
		...(page
			? {
					"@graph": [
						{
							"@type": "TechArticle",
							headline,
							description,
							url,
							image: siteUrl + image,
						},
						{
							"@type": "BreadcrumbList",
							itemListElement: crumbs.map(([name, item], i) => ({
								"@type": "ListItem",
								position: i + 1,
								name,
								item,
							})),
						},
					],
				}
			: software),
	};
	return (
		<script
			type="application/ld+json"
			// biome-ignore lint/security/noDangerouslySetInnerHtml: Escape HTML delimiters in serialized JSON.
			dangerouslySetInnerHTML={{
				__html: JSON.stringify(data).replaceAll("<", "\\u003c"),
			}}
		/>
	);
}
