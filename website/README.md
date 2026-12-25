# ansage website

The pages are MDX in the repo's `docs/`; this folder builds them into a static site in `out/`
with Next.js (App Router, `output: "export"`): every page is rendered at build time, the host
only serves files. Also Tailwind (as a Turbopack loader), Shiki and Pagefind; the miggi design
system (`@miggish/design`) with miggi.sh's accents, fonts from `next/font` like on miggi.sh.

```sh
bun install
bun run dev              # http://localhost:3100 (next dev)
bun run build            # -> out/
bun run start            # serves out/ like the host should (PORT, default 3100)
bun run deploy           # build, then upload out/ to Mycel Pages (miggi deploy .deploy)
bun run check:md         # against a running site: llms.txt, .md pages, no leftover JSX
bun run lint             # Biome (bun run format applies fixes)
```

| file                             | what                                                                           |
| -------------------------------- | ------------------------------------------------------------------------------ |
| `src/app/`                       | the routes: home, `docs/[[...slug]]` (one per MDX file), 404, the root layout  |
| `src/content.ts`                 | reads `docs/`: `NN-` prefixes set the order and are left out of URLs and names |
| `src/mdx.ts`                     | MDX -> component: GFM, Shiki (light + dark), heading ids, table of contents    |
| `src/markdown.ts`                | the Markdown form of every page for agents; a component without one fails      |
| `src/components/`                | the MDX components, the page shell (header, banner, search), the home parts    |
| `src/components/site-script.tsx` | the only client code: theme toggle, copy buttons, search                       |
| `src/views/`                     | the pages' content: home, docs page, 404                                       |
| `src/styles.css`                 | Tailwind + the miggi design system, ansage tokens, the CSS-only tabs, diagram  |
| `scripts/extract-config.mjs`     | config reference schema from `crates/ansage/src/config.rs`                     |
| `scripts/static.ts`              | writes `public/`: the `.md` pages, `llms.txt`, `llms-full.txt`, favicon        |
| `src/serve.ts`                   | serves `out/`; `Accept: text/markdown` on docs URLs                            |

`bun run dev` and `bun run build` run both scripts first; `public/` and
`src/lib/generated/` are generated, not committed. `next dev` reads `docs/` on every request,
so reload the page after editing an MDX file; a `.md` page or llms.txt only changes on the next
`bun run dev`. Search needs the Pagefind index, so it works after `bun run build` only.

## Hosting

The site is meant for Mycel Pages, on `ansage.sh` and `www.ansage.sh`: `mycel.jsonc` holds
the site's settings (it was written by `miggi pages init`), and `bun run deploy` builds and
uploads `out/` with `miggi deploy .deploy` (the first deploy creates the site). The file manages the
site: a key left out is reset to its default on every deploy.

`out/` is plain files: `/docs/guides/drain` is `out/docs/guides/drain.html`, so the host has to
serve `<path>.html` for `<path>` (Mycel: `html_handling`, Vercel: `cleanUrls`, nginx:
`try_files $uri $uri.html $uri/ =404`) and `404.html` for anything else.

Mycel, Vercel and the local export server support `Accept: text/markdown` on docs URLs.
The build expands `mycel.jsonc` into `.deploy/mycel.json` with a canonical Link header for
each Markdown file. Preview it locally with `miggi deploy .deploy --dry-run` after building.

## Search and sharing

Keep `title` short for the sidebar. Set an optional `seoTitle` in MDX frontmatter for the
browser title, social preview and article metadata. `src/app/og/[slug]/route.tsx`
renders a 1200×630 card per page, on request in development and at build time for static hosting:
`/docs/guides/drain` has `/og/guides-drain.png`, the home page `/og/home.png`.
Sitemap dates come from the latest Git commit touching each page's sources, including
`config.rs` for the configuration reference. Shallow clones and archives omit dates.

## Notes

For agents: every page is also `/docs/<page>.md`, `/llms.txt` lists them, `/llms-full.txt` has
all of them.

A new MDX component needs both forms: the HTML one in `src/components/mdx.tsx` and the Markdown
one in `src/markdown.ts`; `scripts/static.ts` refuses a component that has only one.

The look comes from the miggi design system (`@miggish/design` on npm): its tokens (`bg`,
`fg`, `line`, `ok`, …) and `ds-*` classes. A new version of it: `bun update @miggish/design`.

The build writes `/sitemap.xml` and `/robots.txt` using `siteUrl` in `src/lib/site.ts`.
The robots meta tag is in `src/app/layout.tsx` (all pages: `index, follow`); the 404 page sets `noindex`.
