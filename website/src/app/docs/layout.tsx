// The docs around every docs page: the sidebar on the window's left edge and, on phones, the
// same list as a dropdown above the page. Both stay mounted while pages change.
import type { ReactNode } from "react";
import { MobileNav, type Nav, Sidebar } from "@/components/docs-nav";
import { loadDocs } from "@/content";

export default function DocsLayout({ children }: { children: ReactNode }) {
	const docs = loadDocs();
	const page = ({ url, title }: { url: string; title: string }) => ({
		url,
		title,
	});
	// only what the navigation shows goes to the client, not the pages' MDX
	const nav: Nav = {
		intro: page(docs.intro),
		sections: docs.sections.map((s) => ({
			title: s.title,
			pages: s.pages.map(page),
		})),
	};
	return (
		<div className="grid flex-1 grid-cols-1 md:grid-cols-[18rem_minmax(0,1fr)]">
			<aside className="docs-rail hidden self-start border-line border-r px-4 py-6 md:block">
				<Sidebar nav={nav} />
			</aside>
			<div className="min-w-0">
				<div className="px-(--ds-gutter) pt-8 md:hidden">
					<MobileNav nav={nav} />
				</div>
				{children}
			</div>
		</div>
	);
}
