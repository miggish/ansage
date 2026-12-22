"use client";
// The header of every page. A client component: it lives in the root layout, so it stays while
// pages change, and marks the current section from the URL.
import { Label, cn as merge, popoverClass } from "@miggish/design";
import { Menu, Moon, Search, Sun } from "lucide-react";
import { usePathname } from "next/navigation";
import { A } from "@/components/link";
import { Logo } from "@/components/logo";
import { cn } from "@/lib/cn";
import { appName, repoUrl } from "@/lib/site";
import { ctaClass } from "@/lib/ui";

const links = [
	{ text: "Docs", href: "/docs" },
	{ text: "Guides", href: "/docs/guides/anycast", section: "/docs/guides" },
	{
		text: "Reference",
		href: "/docs/reference/config",
		section: "/docs/reference",
	},
];

/** The link of the current page: Guides and Reference by section, Docs for the rest of /docs. */
function activeLink(url: string) {
	const section = links.find((l) => l.section && url.startsWith(l.section));
	if (section) return section.text;
	return url.startsWith("/docs") ? "Docs" : undefined;
}

function GitHubIcon({ className }: { className?: string }) {
	return (
		<svg
			viewBox="0 0 24 24"
			fill="currentColor"
			aria-hidden="true"
			className={className}
		>
			<path d="M12 .3a12 12 0 0 0-3.8 23.38c.6.12.83-.26.83-.57L9 21.07c-3.34.72-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.08-.74.09-.73.09-.73 1.2.09 1.83 1.24 1.83 1.24 1.07 1.83 2.81 1.3 3.5 1 .1-.78.42-1.31.76-1.61-2.67-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.14-.3-.54-1.52.1-3.18 0 0 1-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.28-1.55 3.29-1.23 3.29-1.23.64 1.66.24 2.88.12 3.18a4.65 4.65 0 0 1 1.23 3.22c0 4.61-2.8 5.63-5.48 5.92.42.36.81 1.1.81 2.22l-.01 3.29c0 .32.21.7.82.58A12 12 0 0 0 12 .3" />
		</svg>
	);
}

/** Switches light/dark; the icon shows the theme you get by clicking. Needs site.js. */
function ThemeToggle({ className }: { className?: string }) {
	return (
		<button
			type="button"
			data-theme-toggle
			aria-label="Switch between light and dark"
			className={cn(
				"p-2 text-fg-muted transition-colors hover:text-fg",
				className,
			)}
		>
			<Sun className="hidden size-5 dark:block" />
			<Moon className="size-5 dark:hidden" />
		</button>
	);
}

/** The header of every page: logo, links, search, install, GitHub, theme. */
export function SiteHeader() {
	const url = usePathname();
	const active = activeLink(url);
	// docs: the logo in a column as wide as the sidebar, its line continuing the sidebar's (like
	// the miggi docs); elsewhere the links sit in the middle (like miggi.sh)
	const docs = url.startsWith("/docs");
	const menuLink = "px-3 py-2 transition-colors hover:bg-surface-2";
	return (
		<header className="sticky top-0 z-40 border-line border-b bg-bg/80 backdrop-blur-md">
			<div
				className={cn(
					"flex h-(--ds-header-height) w-full items-center",
					docs ? "gap-0" : "gap-6 px-(--ds-gutter)",
				)}
			>
				<div
					className={cn(
						"flex h-full items-center",
						docs
							? "shrink-0 pl-(--ds-gutter) md:w-72 md:border-line md:border-r md:px-4"
							: "flex-1",
					)}
				>
					<A
						href="/"
						className="inline-flex items-center gap-2.5 text-fg no-underline"
					>
						<Logo className="size-6" />
						<span className="font-semibold text-lg tracking-tight">
							{appName}
						</span>
					</A>
				</div>

				<nav
					className={cn(
						"flex items-center gap-7 self-stretch text-sm max-md:hidden",
						docs && "flex-1 md:px-10",
					)}
				>
					{links.map((l) => (
						<A
							key={l.text}
							href={l.href}
							aria-current={l.text === active ? "page" : undefined}
							className={cn(
								"no-underline transition-colors",
								l.text === active ? "text-fg" : "text-fg-muted hover:text-fg",
							)}
						>
							{l.text}
						</A>
					))}
				</nav>

				<div
					className={cn(
						"flex items-center justify-end gap-1",
						docs ? "ms-auto shrink-0 pr-(--ds-gutter)" : "flex-1",
					)}
				>
					<button
						type="button"
						data-search-open
						className="hidden w-52 items-center gap-2 border bg-surface py-1.5 ps-3 pe-1.5 text-sm text-fg-subtle transition-colors hover:border-fg-subtle hover:text-fg-muted md:flex"
					>
						<Search className="size-4" />
						Search
						<kbd className="ms-auto border bg-bg px-1.5 font-mono text-xs">
							/
						</kbd>
					</button>
					<A
						href={repoUrl}
						aria-label="ansage on GitHub"
						className="hidden p-2 text-fg-muted transition-colors hover:text-fg md:block"
					>
						<GitHubIcon className="size-5" />
					</A>
					<ThemeToggle className="hidden md:block" />
					<A
						href="/docs/getting-started/install"
						className={merge(ctaClass(), "ms-2 max-md:hidden")}
					>
						Install
					</A>

					<button
						type="button"
						data-search-open
						aria-label="Search"
						className="p-2 text-fg-muted md:hidden"
					>
						<Search className="size-5" />
					</button>
					{/* a native dropdown: opens without JavaScript */}
					<details className="group relative md:hidden">
						<summary
							aria-label="Menu"
							className="cursor-pointer list-none p-2 text-fg-muted group-open:text-fg"
						>
							<Menu className="size-5" />
						</summary>
						<nav
							className={merge(
								popoverClass,
								"absolute end-0 top-full mt-2 flex w-56 flex-col p-2 text-sm",
							)}
						>
							{links.map((l) => (
								<A
									key={l.text}
									href={l.href}
									className={cn(
										menuLink,
										l.text === active ? "font-medium text-fg" : "text-fg-muted",
									)}
								>
									{l.text}
								</A>
							))}
							<A
								href="/docs/getting-started/install"
								className={cn(menuLink, "text-fg-muted")}
							>
								Install
							</A>
							<A href={repoUrl} className={cn(menuLink, "text-fg-muted")}>
								GitHub
							</A>
							<div className="mt-1 flex items-center justify-between border-t ps-3 pt-1">
								<Label>Theme</Label>
								<ThemeToggle />
							</div>
						</nav>
					</details>
				</div>
			</div>
		</header>
	);
}
