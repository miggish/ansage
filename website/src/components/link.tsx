import NextLink from "next/link";
import type { ComponentProps } from "react";

/**
 * A page of this site (/docs/guides/drain, /): Next's Link, so the click swaps the content
 * without loading a new document. Anything else stays a plain <a>: other sites, #anchors, and
 * files such as /docs/x.md or /llms.txt (no page to swap to).
 */
export function isPage(href: string) {
	if (!href.startsWith("/") || href.startsWith("//")) return false;
	const path = href.split(/[?#]/)[0];
	return !/\.[a-z0-9]+$/i.test(path);
}

export function A({ href = "", ...props }: ComponentProps<"a">) {
	return isPage(href) ? (
		<NextLink href={href} {...props} />
	) : (
		<a href={href} {...props} />
	);
}
