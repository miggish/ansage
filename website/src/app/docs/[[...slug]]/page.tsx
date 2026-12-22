// Every docs page, from the MDX in the repo's docs/ (src/content.ts): /docs is the introduction,
// /docs/guides/drain is docs/03-guides/05-drain.mdx. All rendered at build time; a URL without a
// page is a 404.
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { loadDocs } from "@/content";
import { schema } from "@/lib/config-markdown.mjs";
import { compilePage } from "@/mdx";
import { DocsPage, markdownUrl } from "@/views/docs";

type Props = { params: Promise<{ slug?: string[] }> };

export const dynamicParams = false;

export function generateStaticParams() {
	return loadDocs().pages.map((page) => ({
		slug: page.url.split("/").slice(2),
	}));
}

function findPage(slug: string[] = []) {
	const docs = loadDocs();
	const url = ["/docs", ...slug].join("/");
	return { docs, page: docs.pages.find((p) => p.url === url) };
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
	const { page } = findPage((await params).slug);
	if (!page) return {};
	return {
		title: page.url === "/docs" ? "ansage docs" : `${page.title} · ansage`,
		description: page.description,
		// lets agents that land on the HTML page find its Markdown form
		alternates: { types: { "text/markdown": markdownUrl(page) } },
	};
}

export default async function Page({ params }: Props) {
	const { docs, page } = findPage((await params).slug);
	if (!page) notFound();
	const { Content, toc } = await compilePage(page.body);
	if (page.body.includes("<ConfigReference")) {
		// its headings come from the schema, not from the MDX
		for (const s of schema.sections)
			toc.push({ depth: 2, id: s.id, text: s.title });
	}
	return <DocsPage docs={docs} page={page} Content={Content} toc={toc} />;
}
