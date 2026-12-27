import { ImageResponse } from "next/og";
import { Logo } from "@/components/logo";
import type { Page } from "@/content";
import { cardSize, preview } from "@/lib/seo";

export function card(page?: Page) {
	const { headline } = preview(page);
	const green = "#46ce83";
	return new ImageResponse(
		<div
			style={{
				display: "flex",
				flexDirection: "column",
				justifyContent: "space-between",
				width: "100%",
				height: "100%",
				background: "#191714",
				color: "#fff9e9",
				padding: "64px 76px",
				fontSize: 36,
			}}
		>
			<div
				style={{
					display: "flex",
					alignItems: "center",
					gap: 18,
					fontSize: 48,
					letterSpacing: -2,
				}}
			>
				<Logo width={76} height={76} />
				ansage
				<span
					style={{
						marginLeft: "auto",
						fontSize: 25,
						letterSpacing: 4,
						color: green,
					}}
				>
					{(
						page?.section ?? (page ? "Documentation" : "Linux / Rust")
					).toUpperCase()}
				</span>
			</div>
			<div
				style={{
					fontSize: headline.length > 50 ? 76 : 84,
					letterSpacing: -3,
					lineHeight: 1.08,
				}}
			>
				{headline}
			</div>
			<div
				style={{ display: "flex", alignItems: "center", gap: 32, color: green }}
			>
				ansage.sh
				<div
					style={{
						display: "flex",
						flexGrow: 1,
						height: 2,
						background: "#48544a",
					}}
				/>
				<svg width="142" height="44" viewBox="0 0 142 44" aria-hidden="true">
					<path
						d="M8 34H45L70 10H134"
						stroke={green}
						strokeWidth="3"
						fill="none"
					/>
					{[
						[8, 34],
						[45, 34],
						[70, 10],
						[134, 10],
					].map(([x, y]) => (
						<circle key={x} cx={x} cy={y} r="7" fill={green} />
					))}
				</svg>
			</div>
		</div>,
		cardSize,
	);
}
