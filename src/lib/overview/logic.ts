import type { OverviewData, RecentItem } from "../schemas/overview";

/** Pure logic of the overview page (no DOM, no node APIs). */

const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
const STALE_HOURS = 36;

export type Mode = "key" | "new";
export type Risk = "" | "x" | "9" | "7";
export type Tone = "x" | "h" | "";
export type ListRow = {
  engine: string;
  id: string;
  title: string;
  detail: string;
  score: number | null;
  v4: boolean;
  fix: string;
  date: string;
  exploit: string;
  /** Lower-case text the search box matches. */
  text: string;
};
export type VendorCount = { name: string; total: number; critical: number; high: number };

export const scoreWord = (v: number) =>
  v >= 9 ? "Critical" : v >= 7 ? "High" : v >= 4 ? "Medium" : "Low";
export const scoreTone = (v: number): Tone => (v >= 9 ? "x" : v >= 7 ? "h" : "");
export const exploitTone = (x: string): Tone => (/^(Exploited|Public exploit)/.test(x) ? "x" : "h");

/** 2026-12-05 → 5 Dec 2026 */
export function shortDate(iso: string): string {
  const m = /^(\d{4})-(\d\d)-(\d\d)/.exec(iso);
  return m ? `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]} ${m[1]}` : iso;
}

export const isStale = (checked: string, now: number) =>
  (now - Date.parse(checked)) / 3_600_000 > STALE_HOURS;

/** Vendor that publishes the fix, for the "Top vendors" count. */
export function vendorOf(r: Pick<RecentItem, "e" | "prod">): string {
  if (r.e === "MySQL" || r.e.startsWith("Oracle")) return "Oracle";
  if (r.e === "SQL Server") return "Microsoft";
  if (r.e === "PostgreSQL")
    return /^(postgresql|psqlodbc|pgadmin)/i.test(r.prod) ? "PostgreSQL and pgAdmin" : "EDB";
  if (r.e === "Redis") return /valkey/i.test(r.prod) ? "Valkey" : "Redis";
  if (r.e.startsWith("AWS")) return "AWS";
  return r.e;
}

export function vendorCounts(items: RecentItem[]): VendorCount[] {
  const map = new Map<string, VendorCount>();
  for (const x of items) {
    const name = vendorOf(x);
    const o = map.get(name) ?? { name, total: 0, critical: 0, high: 0 };
    o.total++;
    if (x.v !== null && x.v >= 9) o.critical++;
    else if (x.v !== null && x.v >= 7) o.high++;
    map.set(name, o);
  }
  return [...map.values()].sort((a, b) => b.total - a.total);
}

const EXPLOIT = {
  "": "",
  kev: "Exploited (CISA KEV)",
  active: "Exploited (CISA)",
  poc: "Public PoC",
} as const;

const searchText = (...parts: string[]) => parts.join(" ").toLowerCase();

export function priorityRows(rows: OverviewData["rows"]): ListRow[] {
  return rows.map((r) => ({
    engine: r.e,
    id: r.id,
    title: r.d,
    detail: r.k,
    score: r.v,
    v4: r.v4 === 1,
    fix: r.f,
    date: r.p,
    exploit: r.x ?? "",
    text: searchText(r.e, r.c, r.id, r.d, r.k),
  }));
}

export function recentRows(items: RecentItem[]): ListRow[] {
  return items.map((r) => {
    const detail = r.prod + (r.n ? ", no login needed" : "");
    return {
      engine: r.e,
      id: r.id,
      title: r.t,
      detail,
      score: r.v,
      v4: r.vv.startsWith("4"),
      fix: r.f,
      date: shortDate(r.p),
      exploit: EXPLOIT[r.x],
      text: searchText(r.e, r.prod, r.id, r.t, detail, vendorQuery(vendorOf(r))),
    };
  });
}

export type Urgent = { headline: string; summary: string; rows: ListRow[] };

/** "AIDB (PostgreSQL)" for a related tool, plain "SQL Server" for the engine itself. */
const productName = ({ e, prod }: RecentItem) =>
  !prod || prod.toLowerCase().includes(e.toLowerCase()) ? e : `${prod} (${e})`;

/** Exploited first, then public exploit code, then nothing known. */
const exploitRank = (label: string) => (label.startsWith("Exploited") ? 2 : label ? 1 : 0);

/**
 * The most urgent CVEs of the 30-day list, by fixed rules: known exploitation, then severity
 * (critical, high, ...), then no login needed, then score, then newest.
 *
 * CISA's exploitation field is often set once on release day and not updated, so a reviewed
 * exploit label fills the gap. It can only raise a CVE, never lower it.
 */
export function mostUrgent(
  items: RecentItem[],
  reviewed: OverviewData["rows"],
  limit = 5,
): Urgent | null {
  const labels = new Map(reviewed.map((r) => [r.id, r.x ?? ""]));
  const band = (v: number | null) => (v === null ? 0 : v >= 9 ? 3 : v >= 7 ? 2 : 1);
  const ranked = items
    .map((item) => {
      const own = EXPLOIT[item.x];
      const review = labels.get(item.id) ?? "";
      return { item, exploit: exploitRank(review) > exploitRank(own) ? review : own };
    })
    .sort(
      (a, b) =>
        exploitRank(b.exploit) - exploitRank(a.exploit) ||
        band(b.item.v) - band(a.item.v) ||
        Number(b.item.n) - Number(a.item.n) ||
        (b.item.v ?? 0) - (a.item.v ?? 0) ||
        b.item.p.localeCompare(a.item.p) ||
        a.item.id.localeCompare(b.item.id),
    )
    .slice(0, limit);
  const top = ranked[0];
  if (!top) return null;

  const { item, exploit } = top;
  const facts = [
    exploit.includes("reported")
      ? "attacks reported"
      : exploitRank(exploit) === 2
        ? "exploited"
        : exploit
          ? "public exploit code"
          : "",
    item.v === null ? "" : scoreWord(item.v).toLowerCase(),
    item.n ? "no login needed" : "",
  ].filter(Boolean);
  const score = item.v === null ? "It has no score yet" : `It scores ${item.v.toFixed(1)}`;
  return {
    headline: `${productName(item)} ${item.id}${facts.length ? `: ${facts.slice(0, 2).join(", ")}` : ""}`,
    summary: `${item.t.replace(/\.?\s*$/, ".")} ${score} and was published on ${shortDate(item.p)}.`,
    rows: ranked.map((r) => ({ ...(recentRows([r.item])[0] as ListRow), exploit: r.exploit })),
  };
}

/** Search text that selects one vendor in the 30-day list. */
export const vendorQuery = (name: string) => `vendor: ${name}`;

export function filterRows(
  rows: ListRow[],
  { q, engine, risk }: { q: string; engine: string; risk: Risk },
): ListRow[] {
  const text = q.trim().toLowerCase();
  return rows.filter(
    (r) =>
      // "AWS RDS / Aurora" rows belong to both AWS engines.
      (!engine ||
        r.engine.includes(engine) ||
        (engine === "AWS Aurora" && r.engine.includes("Aurora"))) &&
      (!risk || (risk === "x" ? r.exploit !== "" : r.score !== null && r.score >= Number(risk))) &&
      (!text || r.text.includes(text)),
  );
}

/** Split a patch-plan text into its first sentence and the rest. */
export function splitAction(text: string): { lead: string; more: string; ids: string[] } {
  const s = text.charAt(0).toUpperCase() + text.slice(1);
  const m = /^(.+?\.)\s+(?=[A-Z])([\s\S]*)$/.exec(s);
  return {
    lead: m?.[1] ?? s,
    more: m?.[2] ?? "No further detail.",
    ids: [...new Set(s.match(/CVE-\d{4}-\d{4,}/g) ?? [])],
  };
}

/**
 * Next nth weekday (0 = Sunday) of a month, today included. With quarterly, only
 * February, May, August and November count.
 */
export function nextRelease(nth: number, weekday: number, quarterly: boolean, now: Date): string {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  for (let i = 0; i < 7; i++) {
    const d = new Date(today.getFullYear(), today.getMonth() + i, 1);
    if (quarterly && d.getMonth() % 3 !== 1) continue;
    d.setDate(1 + ((weekday - d.getDay() + 7) % 7) + 7 * (nth - 1));
    if (d >= today) return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  }
  return "";
}
