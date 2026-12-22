// miggi.sh's accents on top of the design system (same as www's components/landing/ui.tsx).
import { buttonClass, cn } from "@miggish/design";

/** Text on the green accent: dark in both themes, so it stays readable. */
export const onAccent = "text-[oklch(0.2_0.04_155)]";

/** The design system's square button; the primary one is green, like on miggi.sh. */
export function ctaClass(primary = true) {
	return primary
		? cn(buttonClass(), "border-ok bg-ok hover:bg-ok/90", onAccent)
		: buttonClass("secondary");
}

/** The soft green light in the top right of a hero (miggi.sh's PageHero). */
export const heroGlow =
	"pointer-events-none absolute inset-0 bg-[radial-gradient(50%_90%_at_85%_0%,color-mix(in_oklch,var(--color-ok)_10%,transparent),transparent)]";
