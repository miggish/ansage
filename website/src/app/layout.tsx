import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Document } from "@/components/layout";
import "@/styles.css";

export const metadata: Metadata = {
	icons: { icon: { url: "/favicon.svg", type: "image/svg+xml" } },
};

export default function RootLayout({ children }: { children: ReactNode }) {
	return <Document>{children}</Document>;
}
