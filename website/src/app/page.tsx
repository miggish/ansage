import type { Metadata } from "next";
import { HomePage } from "@/views/home";

export const metadata: Metadata = {
	title: "ansage: BGP router for Linux",
	description:
		"ansage is a BGP router for Linux, written in Rust and growing into a replacement for BIRD and FRR. Today it announces anycast services and your IPv4 and IPv6 ranges, passes routes on to customers, drains before maintenance and upgrades without dropping routes.",
};

export default HomePage;
