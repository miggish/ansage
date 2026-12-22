import { PixelLogo } from "@miggish/design";
import { ArrowUpRight } from "lucide-react";
import { A } from "@/components/link";
import { miggi, release, repoUrl } from "@/lib/site";

type Column = { title: string; links: { label: string; href: string }[] };

const columns: Column[] = [
	{
		title: "Docs",
		links: [
			{ label: "Introduction", href: "/docs" },
			{ label: "Install", href: "/docs/getting-started/install" },
			{ label: "Guides", href: "/docs/guides/anycast" },
			{ label: "Configuration", href: "/docs/reference/config" },
		],
	},
	{
		title: "Project",
		links: [
			{ label: "GitHub", href: repoUrl },
			{ label: "Releases", href: `${repoUrl}/releases` },
			{ label: "llms.txt", href: "/llms.txt" },
		],
	},
	{
		title: "miggi.",
		links: [
			{ label: "miggi.sh", href: miggi.url },
			{ label: "ansage at miggi", href: miggi.ansage },
			{ label: "Network", href: miggi.network },
			{ label: "Status", href: miggi.status },
		],
	},
	{
		title: "Legal",
		links: [
			{ label: "Imprint", href: miggi.imprint },
			{ label: "Privacy", href: miggi.privacy },
		],
	},
];

/** Arrow after links that leave the site; the text is for screen readers. */
function ExternalIcon() {
	return (
		<>
			<ArrowUpRight className="size-3 shrink-0 text-fg-subtle transition-[color,translate] group-hover:translate-x-px group-hover:-translate-y-px group-hover:text-fg" />
			<span className="sr-only">(leaves this site)</span>
		</>
	);
}

/**
 * The footer of every page, like miggi.sh's: miggi (who runs and publishes ansage), link
 * columns, then the copyright line. The year is the build's.
 */
export function SiteFooter() {
	return (
		<footer className="border-line border-t">
			<div className="mx-auto grid w-full max-w-(--ds-content-width) gap-12 px-(--ds-gutter) py-16 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,2fr)]">
				<div className="flex flex-col items-start gap-4">
					<A href={miggi.url} aria-label="miggi" className="no-underline">
						<PixelLogo variant="wordmark" className="h-5" />
					</A>
					<p className="m-0 max-w-xs text-fg-muted text-sm leading-relaxed">
						miggi, an independent network in Europe, runs ansage on its own
						network (AS218222) and publishes it as open source.
					</p>
					<span className="font-mono text-fg-subtle text-xs">
						latest release {release.version}
					</span>
				</div>
				<nav
					aria-label="Footer"
					className="grid grid-cols-2 gap-8 sm:grid-cols-4"
				>
					{columns.map((c) => (
						<div key={c.title} className="flex flex-col gap-3">
							<span className="font-medium text-sm">{c.title}</span>
							<ul className="m-0 flex list-none flex-col gap-2 p-0 text-sm">
								{c.links.map((l) => (
									<li key={l.label}>
										<A
											href={l.href}
											className="group inline-flex items-center gap-1 text-fg-muted no-underline transition-colors hover:text-fg"
										>
											{l.label}
											{!l.href.startsWith("/") && <ExternalIcon />}
										</A>
									</li>
								))}
							</ul>
						</div>
					))}
				</nav>
			</div>
			<div className="border-line border-t">
				<div className="mx-auto flex w-full max-w-(--ds-content-width) flex-wrap justify-between gap-2 px-(--ds-gutter) py-6 text-fg-subtle text-xs">
					<span>
						© {new Date().getFullYear()}{" "}
						<A href={miggi.url} className="hover:text-fg">
							miggi
						</A>
					</span>
					<A href={`${repoUrl}/blob/main/LICENSE`} className="hover:text-fg">
						ansage: MIT license, ansage contributors
					</A>
				</div>
			</div>
		</footer>
	);
}
