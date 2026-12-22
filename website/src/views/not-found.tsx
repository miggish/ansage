import { Frame, Tag } from "@miggish/design";
import { A } from "@/components/link";

export function NotFoundPage() {
	return (
		<Frame>
			<main className="flex flex-1 flex-col items-start justify-center gap-4 px-4 py-24 md:px-10">
				<Tag tone="muted">404</Tag>
				<h1 className="text-4xl font-semibold tracking-tight">
					No route to this page.
				</h1>
				<p className="text-fg-muted">
					It may have moved. The{" "}
					<A
						href="/docs"
						className="text-fg underline decoration-fg-subtle underline-offset-4 hover:decoration-fg"
					>
						docs
					</A>{" "}
					list every page.
				</p>
			</main>
		</Frame>
	);
}
