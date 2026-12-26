/**
 * Refreshes content/overview/feed.json (the home page's 30-day list) from the official
 * CVE.org records and the CISA known-exploited list. Runs daily in GitHub Actions.
 *
 * It throws instead of writing a doubtful file, so a bad run never replaces a good page.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type CveJson, sortRecent, toRecentItem } from "../../src/lib/overview/collect";
import { OverviewFeed, type RecentItem } from "../../src/lib/schemas/overview";

const DAYS = 30;
const REPO = "https://github.com/CVEProject/cvelistV5.git";
const KEV =
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const OUT = join(process.cwd(), "content", "overview", "feed.json");

type Delta = { fetchTime: string; new?: { cveId: string }[]; updated?: { cveId: string }[] };

const dir = mkdtempSync(join(tmpdir(), "cvelist-"));

function git(args: string[], input?: string): Buffer {
  const r = spawnSync("git", ["-C", dir, ...args], {
    input,
    maxBuffer: 1024 * 1024 * 1024,
    timeout: 300_000,
  });
  if (r.status !== 0)
    throw new Error(
      `git ${args.join(" ").slice(0, 80)} failed: ${r.stderr?.toString().slice(-500) || r.error}`,
    );
  return r.stdout;
}

/** File contents by object ID, downloaded in one pack; the full CVE list is several gigabytes. */
function readObjects<T>(oids: string[]): T[] {
  const list = `${oids.join("\n")}\n`;
  git(
    // The options git itself uses to fill in a partial clone.
    [
      ...["-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--quiet", "--no-tags"],
      ...["--no-write-fetch-head", "--filter=blob:none", "--stdin"],
    ],
    list,
  );
  const out = git(["cat-file", "--batch"], list);
  const files: T[] = [];
  // Each entry is "<oid> <type> <size>\n<content>\n".
  for (let pos = 0; pos < out.length; ) {
    const eol = out.indexOf(10, pos);
    const size = Number(out.toString("utf8", pos, eol).split(" ")[2]);
    if (!Number.isInteger(size)) throw new Error("git returned an incomplete CVE record");
    files.push(JSON.parse(out.toString("utf8", eol + 1, eol + 1 + size)) as T);
    pos = eol + size + 2;
  }
  return files;
}

try {
  const res = await fetch(KEV, { signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`CISA list: HTTP ${res.status}`);
  const catalog = (await res.json()) as {
    catalogVersion: string;
    vulnerabilities: { cveID: string }[];
  };
  const kev = new Set(catalog.vulnerabilities.map((v) => v.cveID));
  if (kev.size < 1000) throw new Error(`CISA list looks incomplete: ${kev.size} entries`);

  git(["clone", "--quiet", "--depth=1", "--filter=blob:none", "--no-checkout", REPO, "."]);
  /** File name without .json → object ID. */
  const tree = new Map(
    git(["ls-tree", "-r", "HEAD", "cves/"])
      .toString()
      .split("\n")
      .filter((l) => l.endsWith(".json"))
      .map((l) => [l.slice(l.lastIndexOf("/") + 1, -5), l.slice(12, l.indexOf("\t"))] as const),
  );
  const [log = []] = readObjects<Delta[]>([tree.get("deltaLog") ?? ""]);
  const feedTime = log[0]?.fetchTime;
  if (!feedTime || Date.now() - Date.parse(feedTime) > 36 * 3_600_000)
    throw new Error(`CVE.org list is not current: ${feedTime}`);

  const from = Date.now() - DAYS * 86_400_000;
  const since = new Date(from).toISOString().slice(0, 10);
  const ids = new Set(
    log
      .filter((d) => Date.parse(d.fetchTime) >= from)
      .flatMap((d) => [...(d.new ?? []), ...(d.updated ?? [])].map((c) => c.cveId)),
  );
  const oids = [...ids].flatMap((id) => tree.get(id) ?? []);
  const failed = ids.size - oids.length;
  if (failed > ids.size * 0.01) throw new Error(`${failed} of ${ids.size} CVE records missing`);

  const items: RecentItem[] = [];
  for (const record of readObjects<CveJson>(oids)) {
    const item = toRecentItem(record, kev, since);
    if (item) items.push(item);
  }
  if (!items.length) throw new Error("No CVE matched any tracked engine");

  const meta = {
    feed_time: feedTime,
    scanned: ids.size,
    failed,
    kev_version: catalog.catalogVersion,
  };
  const feed = { ...meta, items: sortRecent(items) };
  OverviewFeed.parse(feed);
  const rows = feed.items.map((i) => JSON.stringify(i)).join(",\n");
  writeFileSync(OUT, `${JSON.stringify(meta).slice(0, -1)},"items":[\n${rows}\n]}\n`);
  console.log(`${items.length} CVEs from ${ids.size} records, CVE.org data of ${feedTime}`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
