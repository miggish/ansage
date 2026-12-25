export const appName = "ansage";

export const siteUrl = "https://ansage.sh";

export const gitConfig = {
	user: "miggish",
	repo: "ansage",
	branch: "main",
};

export const repoUrl = `https://github.com/${gitConfig.user}/${gitConfig.repo}`;

// the latest release, shown in the banner and on the home page
export const release = {
	version: "v0.9.1",
	url: `${repoUrl}/releases/tag/v0.9.1`,
	// what is new, for the banner
	highlights: "reload previews and diagnostic reports",
};

// miggi runs ansage (AS218222) and publishes it; the footer links there
export const miggi = {
	url: "https://miggi.sh",
	ansage: "https://miggi.sh/ansage",
	network: "https://miggi.sh/network",
	status: "https://status.miggi.sh",
	imprint: "https://miggi.sh/imprint",
	privacy: "https://miggi.sh/privacy",
};
