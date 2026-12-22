import { Label, Page, Tag } from "@miggish/design";
import { ArrowRight } from "lucide-react";
import { Inter, JetBrains_Mono } from "next/font/google";
import type { ReactNode } from "react";
import { SiteFooter } from "@/components/footer";
import { SiteHeader } from "@/components/header";
import { SiteScript } from "@/components/site-script";
import { release } from "@/lib/site";

// Applies a theme chosen with the toggle before the first paint (no flash). Without a stored
// choice the CSS follows the system on its own.
const themeScript = `try{var t=localStorage.getItem("theme");if(t==="dark"||t==="light")document.documentElement.dataset.theme=t}catch(e){}`;

// next/font self-hosts both and sets --font-sans / --font-mono, which the design system reads
// (like miggi.sh).
const inter = Inter({ variable: "--font-sans", subsets: ["latin"] });
const mono = JetBrains_Mono({ variable: "--font-mono", subsets: ["latin"] });

/** The document of every page (src/app/layout.tsx); title and description come from metadata. */
export function Document({ children }: { children: ReactNode }) {
	return (
		// the theme script sets data-theme before React hydrates
		<html
			lang="en"
			className={`${inter.variable} ${mono.variable}`}
			suppressHydrationWarning
		>
			{/* biome-ignore lint/style/noHeadElement: next/head is Pages Router only; the App Router root layout writes <head> itself */}
			<head>
				{/* biome-ignore lint/security/noDangerouslySetInnerHtml: a fixed inline script */}
				<script dangerouslySetInnerHTML={{ __html: themeScript }} />
			</head>
			<body>
				<Page>
					<Banner />
					<SiteHeader />
					{children}
					<SiteFooter />
				</Page>
				<SearchDialog />
				<SiteScript />
			</body>
		</html>
	);
}

function Banner() {
	return (
		<div className="flex h-10 items-center justify-center px-4 text-sm">
			<a
				href={release.url}
				className="group inline-flex items-center gap-2 text-fg-muted transition-colors hover:text-fg"
			>
				<Tag tone="ok">New</Tag>
				<span className="hidden sm:inline">
					ansage {release.version} is out: {release.highlights}
				</span>
				<span className="sm:hidden">ansage {release.version} is out</span>
				<ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" />
			</a>
		</div>
	);
}

/** Pagefind's search UI, loaded by site.js the first time the dialog opens. */
function SearchDialog() {
	return (
		<dialog
			id="search"
			aria-label="Search the docs"
			className="m-auto mt-24 w-full max-w-2xl border bg-surface p-4 text-fg shadow-2xl"
		>
			<div id="search-ui" />
			<Label as="p" className="mt-3 text-right">
				Esc to close
			</Label>
		</dialog>
	);
}
