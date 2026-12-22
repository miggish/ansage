// out/404.html in the export
import type { Metadata } from "next";
import { NotFoundPage } from "@/views/not-found";

export const metadata: Metadata = {
	title: "Not found · ansage",
	description: "This page does not exist.",
};

export default NotFoundPage;
