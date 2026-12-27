import { notFound } from "next/navigation";
import { card } from "@/components/card";
import { loadDocs } from "@/content";
import { cardSlug } from "@/lib/seo";

export const dynamic = "force-static";
export const dynamicParams = false;

/** The home page (undefined) and every docs page. */
const pages = () => [undefined, ...loadDocs().pages];

export function generateStaticParams() {
	return pages().map((page) => ({ slug: cardSlug(page) }));
}

export async function GET(
	_request: Request,
	context: RouteContext<"/og/[slug]">,
) {
	const { slug } = await context.params;
	const index = pages().findIndex((page) => cardSlug(page) === slug);
	if (index < 0) notFound();
	return card(pages()[index]);
}
