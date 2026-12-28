import { describe, expect, test } from "bun:test";
import { loadFeed, loadOverview, loadSources } from "../src/lib/overview/load";
import {
  filterRows,
  isStale,
  mostUrgent,
  nextRelease,
  priorityRows,
  recentRows,
  shortDate,
  splitAction,
  vendorCounts,
  vendorOf,
  vendorQuery,
} from "../src/lib/overview/logic";
import { BoardItem, RecentItem } from "../src/lib/schemas/overview";

const none = { q: "", engine: "", risk: "" } as const;

describe("overview content", () => {
  test("committed files match the schemas", () => {
    expect(loadOverview().board.length).toBeGreaterThan(0);
    expect(loadFeed().items.length).toBeGreaterThan(0);
    expect(loadSources().length).toBeGreaterThan(0);
  });

  test("accepts what the daily task may write: quiet engines and CVEs without a score", () => {
    const quiet = { n: "Redis", k: "NoSQL", s: "m", l: "Quiet", big: "", u: "", t: "8.12.2" };
    expect(BoardItem.safeParse(quiet).success).toBe(true);
    const unscored = RecentItem.parse({
      id: "CVE-2026-11111",
      e: "Redis",
      prod: null,
      t: "Example",
      v: null,
      vv: null,
      n: false,
      x: "",
      f: "",
      p: "2026-12-26",
    });
    expect(recentRows([unscored])[0]).toMatchObject({ score: null, v4: false, detail: "" });
  });

  test("selecting a vendor lists exactly the CVEs it is counted for", () => {
    const items = loadFeed().items;
    for (const v of vendorCounts(items)) {
      const hits = filterRows(recentRows(items), { ...none, q: vendorQuery(v.name) });
      const names = new Set(items.filter((i) => vendorOf(i) === v.name).map((i) => i.id));
      expect(names.size).toBeGreaterThan(0);
      expect(hits.length).toBe(v.total);
    }
  });
});

describe("overview logic", () => {
  test("risk filters", () => {
    const rows = priorityRows(loadOverview().rows);
    expect(filterRows(rows, { ...none, risk: "9" }).every((r) => (r.score ?? 0) >= 9)).toBe(true);
    expect(filterRows(rows, { ...none, risk: "x" }).every((r) => r.exploit)).toBe(true);
  });

  test("shared AWS rows show under both engines", () => {
    // Built here, not read from content/: the daily sync may drop any row.
    const rows = priorityRows([
      { e: "AWS RDS / Aurora", c: "AWS", id: "CVE-2026-11111", d: "", k: "", v: 7, f: "", p: "" },
    ]);
    expect(filterRows(rows, { ...none, engine: "AWS Aurora" })).toEqual(rows);
    expect(filterRows(rows, { ...none, engine: "AWS RDS" })).toEqual(rows);
  });

  describe("mostUrgent", () => {
    const cve = (n: number, over: Partial<RecentItem> = {}): RecentItem => ({
      id: `CVE-2026-1000${n}`,
      e: "Redis",
      prod: "Redis",
      t: "Example flaw",
      v: 5,
      vv: "3.1",
      n: false,
      x: "",
      f: "",
      p: "2026-12-20",
      ...over,
    });
    const order = (items: RecentItem[]) =>
      mostUrgent(items, [])?.rows.map((r) => Number(r.id.slice(-1)));

    test("ranks exploitation, then severity, then no login, then score", () => {
      expect(
        order([
          cve(1, { v: 7.5, n: true }),
          cve(2, { v: 9.9 }),
          cve(3, { v: 9.1, n: true }),
          cve(4, { v: 6, x: "poc" }),
          cve(5, { v: null, x: "kev" }),
        ]),
      ).toEqual([5, 4, 3, 2, 1]);
      expect(order([cve(1, { v: null }), cve(2, { v: 2 })])).toEqual([2, 1]);
    });

    test("a reviewed exploit label raises a CVE but never lowers it", () => {
      const review = (id: string, x?: string) => ({
        ...{ e: "Redis", c: "NoSQL", id, d: "", k: "", v: 5, f: "", p: "" },
        ...(x ? { x } : {}),
      });
      const raised = mostUrgent(
        [cve(1, { v: 9.9 }), cve(2)],
        [review("CVE-2026-10002", "Exploited (reported)")],
      );
      expect(raised?.rows[0]).toMatchObject({
        id: "CVE-2026-10002",
        exploit: "Exploited (reported)",
      });
      expect(raised?.headline).toBe("Redis CVE-2026-10002: attacks reported, medium");
      const kept = mostUrgent([cve(1, { x: "kev" })], [review("CVE-2026-10001", "Public PoC")]);
      expect(kept?.rows[0]?.exploit).toBe("Exploited (CISA KEV)");
    });

    test("headline names related tools and states only known facts", () => {
      const top = (over: Partial<RecentItem>) => mostUrgent([cve(1, over)], [])?.headline;
      expect(top({ e: "PostgreSQL", prod: "AIDB", v: 9.2, n: true })).toBe(
        "AIDB (PostgreSQL) CVE-2026-10001: critical, no login needed",
      );
      expect(top({ v: null })).toBe("Redis CVE-2026-10001");
      expect(mostUrgent([], [])).toBeNull();
    });

    test("does not reorder the list it is given", () => {
      const items = [cve(1), cve(2, { v: 9 })];
      mostUrgent(items, []);
      expect(items.map((i) => i.id)).toEqual(["CVE-2026-10001", "CVE-2026-10002"]);
    });
  });

  test("splitAction keeps the first sentence and collects unique CVE IDs", () => {
    expect(splitAction("apply 8.4.1 now. CVE-2026-11111 is open. CVE-2026-11111 again.")).toEqual({
      lead: "Apply 8.4.1 now.",
      more: "CVE-2026-11111 is open. CVE-2026-11111 again.",
      ids: ["CVE-2026-11111"],
    });
    expect(splitAction("one sentence only").more).toBe("No further detail.");
  });

  test("nextRelease", () => {
    const at = new Date(2026, 11, 26);
    expect(nextRelease(2, 2, false, at)).toBe("12 Jan 2027");
    expect(nextRelease(3, 2, false, at)).toBe("19 Jan 2027");
    expect(nextRelease(2, 4, true, at)).toBe("11 Feb 2027");
    expect(nextRelease(2, 2, false, new Date(2027, 0, 12, 18))).toBe("12 Jan 2027");
  });

  test("shortDate and isStale", () => {
    expect(shortDate("2026-12-05")).toBe("5 Dec 2026");
    const t = Date.parse("2026-12-26T12:00:00Z");
    expect(isStale("2026-12-26T19:00:00+07:00", t + 35 * 3_600_000)).toBe(false);
    expect(isStale("2026-12-26T19:00:00+07:00", t + 37 * 3_600_000)).toBe(true);
  });
});
