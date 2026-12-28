# cvebase — notes for Claude

The full spec is in BRIEF.md. The demo-stage instructions are in DEMO.md.

## Project status

- **Demo stage: done (2026-11-19).** The complete site runs on generated demo data.
  - Built: `bun run demo:generate`, every page and output from BRIEF §6, the demo Pages workflow, CI, tests, and TESTING.md.
  - Not built: the sync, the data sources, the matcher, and the daily workflow.
- **Next step: BRIEF.md phase 1.** Reuse the schemas, data helpers, pages and components as they are. Only the data producer changes: the real `bun run sync` replaces `demo:generate`.

## Layout

| Path | What it is |
| --- | --- |
| `config/watchlist.yaml`, `config/settings.yaml` | Config, validated by `src/lib/schemas/config.ts`. Every CPE pair is a placeholder with `verified: false`. Confirm each one with `cpe:discover` in phase 1. |
| `src/lib/schemas/data.ts` | zod schemas for every `data/` file (BRIEF §5). `schemaForDataPath()` maps a path to its schema. |
| `src/lib/data/derive.ts` | Builds index shards, `latest.json`, events shards and `stats.json` from CVE records + EPSS. The sync should call these. |
| `src/lib/data/write.ts` | Validates all files against the schemas, then writes them deterministically (`stable-json.ts`: sorted keys). |
| `src/lib/data/repo.ts` | Build-time loaders the pages use. They read `data/` and validate it. |
| `src/lib/feed/` | Pure filter, URL and search logic (MiniSearch), unit-tested. |
| `src/lib/base.ts` | `url()` / `joinBase()`: every internal link and fetch is base-path aware. |
| `src/pages/data/[...file].ts` | Publishes `data/*.json` as the static JSON API at `/data/…`. |
| `src/islands/` | Preact islands: `Feed`, `Changes`, `Chart` (uPlot). |
| `scripts/demo/` | The demo generator. Delete it, and the `DATA_MODE=demo` notices, once the real sync exists. |

## Home page (overview)

- `/` replicates the "cvebase" artifact (https://claude.ai/artifact/Pse7g7otAnQUrD77dtLYvk). `src/pages/index.astro` is the shell, `src/islands/Overview.tsx` the page, `src/lib/overview/logic.ts` the pure logic, `src/styles/overview.css` the artifact's CSS scoped to `.ov`.
- Its data is **real and reviewed**, unlike the rest of the demo site: `content/overview/{data,feed,sources}.json`, committed, validated by `src/lib/schemas/overview.ts`. So `/` has no demo banner and no `[DEMO]` title.
- `feed.json` (30-day list, top vendors) updates itself: `demo-pages.yml` runs `bun run overview:collect` every day at 06:30 WIB and on every deploy, from CVE.org and CISA KEV. The result is built in, not committed; the committed file is a sample for local work. Rules: `src/lib/overview/collect.ts`.
- The top of the page (headline, "Most urgent now") is ranked from `feed.json` by fixed rules: `mostUrgent()` in `src/lib/overview/logic.ts`. A reviewed exploit label (`x` in `data.json`) can raise a CVE there, because CISA rarely updates its own exploitation field.
- `data.json` (review summary, status by engine, patch plan, changes, priority list) is a reviewed snapshot. Nothing updates it automatically; to refresh it, copy the artifact's `data.json` over it by pull request. Never bump `checked` without a review. After 36 hours the status section warns that the review is old.
- The CVE feed from BRIEF §6 lives at `/feed/`. Old `/?product=…` links redirect there.

## Conventions

- `DATA_MODE=demo` (default) shows the demo banner and `[DEMO]` titles on every page except `/`, and links NVD/CVE.org to example.com. The real build must set `DATA_MODE=live`.
- Demo data never gets committed (`data/` is gitignored in this stage). In phase 1, remove `data/` from `.gitignore`: the daily workflow commits it.
- `.github/workflows/demo-pages.yml` is temporary. `daily.yml` (BRIEF §8) replaces it; keep its schedule and `overview:collect` step.
- Times are stored in UTC and displayed in `settings.timezone`.
- Severity colours come only from the `.sev-*` classes in `src/styles/global.css` (`--sev-*-bar` for bars and charts). The overview uses its own `.bd` badges in `overview.css`.
- Checks: `bun run typecheck && bun run lint && bun test`. Base-path check: `bun run build:pages && bun run preview:pages`.
- Astro 7 needs Node ≥ 22.23.4 for `astro build`. Bun is the package manager, script runner and test runner.
