"use client";
// The site's only script of its own. Everything else (tabs, menus, the config reference) is HTML
// and CSS, rendered at build time.
// - theme toggle: sets data-theme="light|dark" on <html> and
//   stores it; without a choice the CSS follows the system
// - copy buttons: code blocks, the install command, a page's Markdown
// - search: Pagefind's UI, loaded the first time the dialog opens
// The handlers listen on the document, so the buttons need nothing but their data-* attribute.
import { useEffect } from "react";

function isDark() {
	const { theme } = document.documentElement.dataset;
	if (theme === "dark") return true;
	if (theme === "light") return false;
	return matchMedia("(prefers-color-scheme: dark)").matches;
}

function toggleTheme() {
	const next = isDark() ? "light" : "dark";
	document.documentElement.dataset.theme = next;
	try {
		localStorage.setItem("theme", next);
	} catch {
		// private mode: the choice lasts for this page only
	}
}

/** A block that shows `$ command` lines with their output copies just the commands. */
function commands(code: string): string {
	const lines = code.split("\n");
	const prompts = lines.filter((line) => line.startsWith("$ "));
	if (prompts.length === 0) return code;
	return prompts.map((line) => line.slice(2)).join("\n");
}

async function copy(button: HTMLElement, text: string) {
	await navigator.clipboard.writeText(text);
	button.dataset.copied = "";
	const label = button.getAttribute("aria-label");
	button.setAttribute("aria-label", "Copied");
	setTimeout(() => {
		delete button.dataset.copied;
		if (label) button.setAttribute("aria-label", label);
	}, 1500);
}

let searchLoaded: Promise<void> | undefined;

/** Pagefind's UI from /pagefind/, written by `pagefind` after `next build` (not in dev). */
function loadSearch() {
	searchLoaded ??= new Promise<void>((resolve, reject) => {
		const css = document.createElement("link");
		css.rel = "stylesheet";
		css.href = "/pagefind/pagefind-ui.css";
		document.head.append(css);
		const script = document.createElement("script");
		script.src = "/pagefind/pagefind-ui.js";
		script.onload = () => {
			// biome-ignore lint/suspicious/noExplicitAny: Pagefind's UI has no types
			const { PagefindUI } = window as any;
			new PagefindUI({
				element: "#search-ui",
				showSubResults: true,
				showImages: false,
				resetStyles: false,
			});
			resolve();
		};
		script.onerror = () =>
			reject(new Error("search is not built (bun run build)"));
		document.head.append(script);
	});
	return searchLoaded;
}

async function openSearch() {
	const dialog = document.getElementById("search") as HTMLDialogElement | null;
	if (!dialog || dialog.open) return;
	dialog.showModal();
	await loadSearch();
	dialog.querySelector<HTMLInputElement>("input")?.focus();
}

function onClick(event: MouseEvent) {
	const target = event.target as HTMLElement;
	const button = target.closest<HTMLElement>(
		"[data-theme-toggle],[data-copy-code],[data-copy-text],[data-copy-url],[data-search-open]",
	);
	if (target instanceof HTMLDialogElement) target.close(); // a click on the backdrop
	// pages change without a reload now, so a menu (native <details>) closes on a followed link
	target.closest("a")?.closest("details")?.removeAttribute("open");
	if (!button) return;
	if ("themeToggle" in button.dataset) toggleTheme();
	if ("searchOpen" in button.dataset) openSearch();
	if ("copyText" in button.dataset) copy(button, button.dataset.copyText ?? "");
	if ("copyCode" in button.dataset) {
		const code = button.parentElement?.querySelector("pre")?.textContent ?? "";
		copy(button, commands(code));
	}
	if (button.dataset.copyUrl) {
		fetch(button.dataset.copyUrl)
			.then((res) => res.text())
			.then((text) => copy(button, text));
	}
}

function onKeydown(event: KeyboardEvent) {
	const typing = (event.target as HTMLElement).closest(
		"input, textarea, [contenteditable]",
	);
	const shortcut =
		(event.key === "k" && (event.metaKey || event.ctrlKey)) ||
		(event.key === "/" && !typing);
	if (shortcut) {
		event.preventDefault();
		openSearch();
	}
}

export function SiteScript() {
	useEffect(() => {
		document.addEventListener("click", onClick);
		document.addEventListener("keydown", onKeydown);
		return () => {
			document.removeEventListener("click", onClick);
			document.removeEventListener("keydown", onKeydown);
		};
	}, []);
	return null;
}
