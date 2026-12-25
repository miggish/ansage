// out/404.html in the export
import type { Metadata } from "next";
import { NotFoundPage } from "@/views/not-found";

export const metadata: Metadata = {
	title: "Not found · ansage",
	description: "This page does not exist.",
	// Next adds a noindex tag too, but without this the root layout's "index" would sit next to it
	robots: { index: false },
};

export default NotFoundPage;
