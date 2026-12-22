"use client";
// The docs navigation: the sidebar (desktop) and the same list as a dropdown (phones). It lives
// in app/docs/layout.tsx, so it stays while pages change (and keeps its scroll position); the
// current page comes from the URL.
import { Label } from "@miggish/design";
import { ChevronDown } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/cn";

export interface NavPage {
	url: string;
	title: string;
}

/** What the navigation shows: the introduction, then the sections (from src/content.ts). */
export interface Nav {
	intro: NavPage;
	sections: { title: string; pages: NavPage[] }[];
}

function List({ nav, current }: { nav: Nav; current: string }) {
	const item = (page: NavPage) => (
		<Link
			key={page.url}
			href={page.url}
			aria-current={page.url === current ? "page" : undefined}
			className={cn(
				"flex min-h-8 items-center px-3 py-1 text-sm no-underline transition-colors",
				page.url === current
					? "bg-surface-2 text-fg"
					: "text-fg-muted hover:bg-surface-2/60 hover:text-fg",
			)}
		>
			{page.title}
		</Link>
	);
	return (
		<nav aria-label="Docs" className="space-y-6">
			<div>{item(nav.intro)}</div>
			{nav.sections.map((section) => (
				<div key={section.title}>
					<Label as="p" className="mb-1.5 px-3">
						{section.title}
					</Label>
					{section.pages.map(item)}
				</div>
			))}
		</nav>
	);
}

/** Desktop: a column on the window's left edge that stays put and scrolls on its own. */
export function Sidebar({ nav }: { nav: Nav }) {
	return <List nav={nav} current={usePathname()} />;
}

/** Phones: the same list in a native dropdown; site-script closes it when a link is followed. */
export function MobileNav({ nav }: { nav: Nav }) {
	const current = usePathname();
	const pages = [nav.intro, ...nav.sections.flatMap((s) => s.pages)];
	const page = pages.find((p) => p.url === current);
	const section = nav.sections.find((s) => s.pages.includes(page as NavPage));
	return (
		<details className="smooth group mb-8 border md:hidden">
			<summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-sm">
				<span>
					<span className="text-fg-muted">{section?.title ?? "Docs"} /</span>{" "}
					{page?.title}
				</span>
				<ChevronDown className="size-4 transition-transform group-open:rotate-180" />
			</summary>
			<div className="border-t p-3">
				<List nav={nav} current={current} />
			</div>
		</details>
	);
}
