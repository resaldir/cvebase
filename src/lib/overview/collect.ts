import type { RecentItem } from "../schemas/overview";

/**
 * Turns raw CVE.org records (CVE JSON 5) into the overview's 30-day list. Pure; the
 * download is in scripts/overview/collect.ts. The rules match the artifact's own collector.
 */

type Metric = Record<string, unknown> & {
  other?: { type?: string; content?: { options?: Record<string, string>[] } };
};
type Affected = {
  vendor?: string;
  product?: string;
  versions?: { version?: string; status?: string; lessThan?: string; lessThanOrEqual?: string }[];
};
type Container = {
  title?: string;
  descriptions?: { lang: string; value: string }[];
  affected?: Affected[];
  metrics?: Metric[];
};
export type CveJson = {
  cveMetadata: { cveId: string; state: string; datePublished?: string };
  containers: { cna: Container; adp?: Container[] };
};

/** Tracked engine for a vendor + product pair, or null when it is not tracked. */
export function engineOf(vendor: string, product: string, description = ""): string | null {
  const v = vendor.toLowerCase();
  const p = product.toLowerCase();
  if (v.includes("oracle")) {
    if (description.includes("component of Oracle Database Server")) return "Oracle Database";
    if (p.includes("mysql")) return "MySQL";
    if (/database server|^oracle database|^database/.test(p)) return "Oracle Database";
  }
  if (v.includes("microsoft") && p.includes("sql server") && !p.includes("studio"))
    return "SQL Server";
  if (v.includes("mongodb") && /mongodb( server)?$|^server$|enterprise server/.test(p))
    return "MongoDB";
  if (v.includes("couchbase")) return "Couchbase";
  if (
    ["redis", "redis labs", "redislabs", "redis inc."].includes(v) ||
    v.includes("valkey") ||
    ["redis", "valkey", "redis-server"].includes(p)
  )
    return "Redis";
  if (
    /enterprisedb|^edb$|pgadmin|postgresql/.test(v) ||
    ["postgresql", "pgadmin 4", "psqlodbc"].includes(p)
  )
    return "PostgreSQL";
  if (/amazon|aws/.test(v)) {
    if (p.includes("elasticache")) return "AWS ElastiCache";
    if (/aurora|babelfish|advanced .*wrapper/.test(p)) return "AWS Aurora";
    if (/\brds\b|relational database/.test(p)) return "AWS RDS";
  }
  return null;
}

type Score = { score: number; version: string; vector: string };

/** The CNA's score, else the first one CISA or NVD added. CVSS v3.1 wins within a container. */
function scoreOf(containers: Container[]): Score | null {
  for (const c of containers) {
    let best: Score | null = null;
    for (const m of c.metrics ?? []) {
      for (const key of ["cvssV3_1", "cvssV4_0", "cvssV3_0"]) {
        const s = m[key] as
          | { baseScore: number; version?: string; vectorString?: string }
          | undefined;
        if (!s || (best && (key !== "cvssV3_1" || best.version === "3.1"))) continue;
        best = {
          score: s.baseScore,
          version: s.version ?? key.slice(5).replace("_", "."),
          vector: s.vectorString ?? "",
        };
      }
    }
    if (best) return best;
  }
  return null;
}

function exploitationOf(containers: Container[]): "poc" | "active" | "" {
  let found = "";
  for (const c of containers)
    for (const m of c.metrics ?? [])
      if (m.other?.type === "ssvc")
        for (const o of m.other.content?.options ?? []) found = o.Exploitation ?? found;
  return found === "poc" || found === "active" ? found : "";
}

/** At most 160 characters, cut between words. */
const shorten = (text: string) =>
  text.length <= 160 ? text : `${text.slice(0, 160).replace(/\s+\S*$/, "")}…`;

/** One row of the 30-day list, or null when the CVE is withdrawn, untracked or older than `since`. */
export function toRecentItem(
  record: CveJson,
  kev: ReadonlySet<string>,
  since: string,
): RecentItem | null {
  const { cveId, state, datePublished = "" } = record.cveMetadata;
  const published = datePublished.slice(0, 10);
  if (state !== "PUBLISHED" || !published || published < since) return null;
  const { cna, adp = [] } = record.containers;
  const description = cna.descriptions?.find((d) => d.lang.startsWith("en"))?.value ?? "";
  const engine = (a: Affected) => engineOf(a.vendor ?? "", a.product ?? "", description);
  const tracked = (cna.affected ?? []).filter((a) => engine(a) !== null);
  const first = tracked[0];
  if (!first) return null;

  const versions = tracked
    .flatMap((a) => a.versions ?? [])
    .filter((v) => v.status === "affected")
    .slice(0, 14);
  const fixes = [...new Set(versions.flatMap((v) => (v.lessThan ? [v.lessThan] : [])))];
  const affected = versions
    .slice(0, 4)
    .map((v) => (v.version ?? "") + (v.lessThanOrEqual ? ` to ${v.lessThanOrEqual}` : ""));
  const score = scoreOf([cna, ...adp]);

  return {
    id: cveId,
    e: engine(first) ?? "",
    prod: first.product ?? "",
    t:
      cna.title ||
      shorten(
        description
          .replace(/\s+/g, " ")
          .replace(
            /^Vulnerability in the (.*?) component of Oracle Database Server.*/,
            "Vulnerability in the $1 component",
          ),
      ),
    v: score?.score ?? null,
    vv: score?.version ?? "",
    n: ["/AV:N/", "/PR:N/"].every((m) => score?.vector.includes(m)),
    x: kev.has(cveId) ? "kev" : exploitationOf(adp),
    f: fixes.length ? fixes.join(", ") : affected.length ? `Affects ${affected.join("; ")}` : "",
    p: published,
  };
}

/** Newest first, then highest score, then ID, so the output is stable. */
export const sortRecent = (items: RecentItem[]) =>
  items.sort(
    (a, b) => b.p.localeCompare(a.p) || (b.v ?? 0) - (a.v ?? 0) || a.id.localeCompare(b.id),
  );
