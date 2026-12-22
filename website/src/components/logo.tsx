import type { SVGProps } from "react";

/** Hello Peer uses the green from Miggi's favicon. */
export function Logo(props: SVGProps<SVGSVGElement>) {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			viewBox="0 0 128 128"
			aria-hidden="true"
			{...props}
		>
			<rect width="128" height="128" rx="32" fill="#46CE83" />
			<g
				fill="#191714"
				stroke="#191714"
				strokeWidth="5.5"
				strokeLinecap="round"
				strokeLinejoin="round"
			>
				<g transform="rotate(-7 64 64)">
					<path d="M31 49L25 24M97 49L103 24" strokeWidth="8" />
					<rect x="15" y="46" width="98" height="57" rx="16" fill="#191714" />
					<rect x="15" y="40" width="98" height="50" rx="16" fill="#fff9e9" />
					<path d="M32 97h2m9 0h2m9 0h2" stroke="#46CE83" strokeWidth="4" />
					<path d="M64 28V16M49 31l-6-8m36 8 6-8" strokeWidth="6" />
					<path d="M28 61q7-13 14 0m44 0q7-13 14 0" fill="none" />
					<path d="M50 61H78C77 85 51 85 50 61Z" />
					<path
						fill="#ff6946"
						stroke="none"
						d="M54 70Q64 64 74 70Q64 83 54 70"
					/>
					<path stroke="#ff6946" d="M29 73h6m58 0h6" />
				</g>
			</g>
		</svg>
	);
}
