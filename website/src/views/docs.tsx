import { buttonClass, Label, cn as merge } from "@miggish/design";
import {
	ChevronLeft,
	ChevronRight,
	Copy,
	FileText,
	Pencil,
	TextAlignStart,
} from "lucide-react";
import type { MDXContent } from "mdx/types";
import Link from "next/link";
import { mdxComponents } from "@/components/mdx";
import type { Docs, Page } from "@/content";
import { cn } from "@/lib/cn";
import { gitConfig, repoUrl } from "@/lib/site";
import type { TocItem } from "@/mdx";

export const markdownUrl = (page: Page) => `${page.url}.md`;

function Toc({ toc }: { toc: TocItem[] }) {
	if (toc.length === 0) return null;
	return (
		<nav aria-label="On this page" className="text-sm">
			<Label as="p" className="mb-3 flex items-center gap-2">
				<TextAlignStart className="size-3.5" /> On this page
			</Label>
			<ul className="space-y-2 border-l">
				{toc.map((t) => (
					<li key={t.id}>
						<a
							href={`#${t.id}`}
							className={cn(
								"-ml-px block border-l border-transparent text-fg-muted transition-colors hover:border-fg hover:text-fg",
								t.depth === 2 ? "ps-3" : "ps-6",
							)}
						>
							{t.text}
						</a>
					</li>
				))}
			</ul>
		</nav>
	);
}

function PageActions({ page }: { page: Page }) {
	const button = merge(buttonClass("secondary"), "px-2.5 py-1.5");
	return (
		<div className="flex flex-wrap items-center gap-2">
			<button
				type="button"
				data-copy-url={markdownUrl(page)}
				className={button}
			>
				<Copy className="size-3.5" /> Copy Markdown
			</button>
			<a href={markdownUrl(page)} className={button}>
				<FileText className="size-3.5" /> View as Markdown
			</a>
			<a
				href={`${repoUrl}/blob/${gitConfig.branch}/docs/${page.file}`}
				className={button}
			>
				<Pencil className="size-3.5" /> Edit on GitHub
			</a>
		</div>
	);
}

function PrevNext({ docs, page }: { docs: Docs; page: Page }) {
	const i = docs.pages.findIndex((p) => p.url === page.url);
	const prev = docs.pages[i - 1];
	const next = docs.pages[i + 1];
	const card =
		// the look of the design system's Box, on a link
		"box-corners border border-line bg-surface/60 group flex flex-col gap-1 p-4 text-sm transition-colors hover:bg-surface-2";
	return (
		<nav className="mt-16 grid gap-3 sm:grid-cols-2">
			{prev ? (
				<Link href={prev.url} className={card}>
					<Label className="flex items-center gap-1">
						<ChevronLeft className="size-3.5" /> Previous
					</Label>
					<span className="font-medium">{prev.title}</span>
				</Link>
			) : (
				<span />
			)}
			{next && (
				<Link href={next.url} className={cn(card, "text-right")}>
					<Label className="flex items-center justify-end gap-1">
						Next <ChevronRight className="size-3.5" />
					</Label>
					<span className="font-medium">{next.title}</span>
				</Link>
			)}
		</nav>
	);
}

/** Docs / section / this page, above the title (like the miggi docs). */
function Breadcrumb({ page }: { page: Page }) {
	if (page.url === "/docs") return null;
	return (
		<nav
			aria-label="Breadcrumb"
			className="mb-4 flex flex-wrap gap-1.5 text-[13px] text-fg-subtle max-md:hidden"
		>
			<Link href="/docs" className="text-fg-muted no-underline hover:text-fg">
				Docs
			</Link>
			{page.section && (
				<>
					<span aria-hidden="true">/</span>
					<span>{page.section}</span>
				</>
			)}
			<span aria-hidden="true">/</span>
			<span aria-current="page" className="text-fg">
				{page.title}
			</span>
		</nav>
	);
}

/**
 * One docs page: the article and, from xl, the table of contents at the right edge. The sidebar
 * around it is app/docs/layout.tsx. Going to another page swaps only this part;
 * header and sidebar stay.
 */
export function DocsPage({
	docs,
	page,
	Content,
	toc,
}: {
	docs: Docs;
	page: Page;
	Content: MDXContent;
	toc: TocItem[];
}) {
	return (
		<div className="grid gap-12 px-(--ds-gutter) pt-8 pb-16 md:px-10 md:pt-10 md:pb-20 xl:grid-cols-[minmax(0,1fr)_13rem]">
			<main className="mx-auto w-full min-w-0 max-w-[52rem]">
				<article data-pagefind-body>
					<Breadcrumb page={page} />
					<h1 className="text-3xl font-semibold tracking-tight md:text-4xl">
						{page.title}
					</h1>
					{page.description && (
						<p className="mt-3 text-lg text-fg-muted">{page.description}</p>
					)}
					<div data-pagefind-ignore className="dashed-border-b mt-5 pb-6">
						<PageActions page={page} />
					</div>
					<div className="prose mt-8 max-w-none">
						<Content components={mdxComponents} />
					</div>
				</article>
				<PrevNext docs={docs} page={page} />
			</main>

			<aside className="hidden xl:block">
				<div className="sticky top-[calc(var(--ds-header-height)+2.5rem)] max-h-[calc(100dvh-var(--ds-header-height)-5rem)] overflow-y-auto [scrollbar-width:thin]">
					<Toc toc={toc} />
				</div>
			</aside>
		</div>
	);
}
