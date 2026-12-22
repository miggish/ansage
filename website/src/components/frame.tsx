import { Callout, cn as merge, Rule } from "@miggish/design";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/cn";
import { heroGlow } from "@/lib/ui";

/**
 * A band of the page with a dashed rule under it (the design system's Rule: across the frame
 * column, with small squares where it meets the guide lines).
 */
export function Section({
	children,
	className,
	inner,
	rule = true,
	bleed = false,
	glow = false,
	...props
}: ComponentProps<"section"> & {
	inner?: string;
	/** the dashed rule under the band */
	rule?: boolean;
	/** content runs from guide line to guide line, without the side padding */
	bleed?: boolean;
	/** the green light of a hero, top right */
	glow?: boolean;
	children: ReactNode;
}) {
	return (
		<section className={cn(glow && "relative", className)} {...props}>
			{glow && <div aria-hidden="true" className={heroGlow} />}
			<div
				className={cn(
					glow && "relative",
					// min-w-0: grid children may shrink below their content (long code lines)
					"*:min-w-0",
					!bleed && "px-(--ds-gutter)",
					inner,
				)}
			>
				{children}
			</div>
			{rule && <Rule className="mx-0" />}
		</section>
	);
}

/** Mono, upper-case label above a heading, in the accent colour (like miggi.sh). */
export function Eyebrow({ children, className }: ComponentProps<"p">) {
	return (
		<p
			className={merge(
				"font-medium font-mono text-ok text-xs uppercase tracking-[0.16em]",
				className,
			)}
		>
			{children}
		</p>
	);
}

/** A dashed box with corner brackets in the ok tone, for short facts (the design system's Callout). */
export function Bracketed({
	children,
	className,
}: {
	children: ReactNode;
	className?: string;
}) {
	return (
		<Callout tone="ok" className={className}>
			{children}
		</Callout>
	);
}
