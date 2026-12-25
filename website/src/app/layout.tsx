import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Document } from "@/components/layout";
import "@/styles.css";

export const metadata: Metadata = {
	icons: { icon: { url: "/favicon.svg", type: "image/svg+xml" } },
	// every page may be indexed, with full snippets and large previews; the 404 page overrides it
	robots: {
		index: true,
		follow: true,
		"max-snippet": -1,
		"max-image-preview": "large",
		"max-video-preview": -1,
	},
};

export default function RootLayout({ children }: { children: ReactNode }) {
	return <Document>{children}</Document>;
}
