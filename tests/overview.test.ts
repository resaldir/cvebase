import { describe, expect, test } from "bun:test";
import { loadOverview, loadRecent, loadSources } from "../src/lib/overview/load";
import {
  filterRows,
  isStale,
  nextRelease,
  priorityRows,
  recentRows,
  shortDate,
  splitAction,
  vendorCounts,
  vendorOf,
  vendorQuery,
} from "../src/lib/overview/logic";

const none = { q: "", engine: "", risk: "" } as const;

describe("overview content", () => {
  test("committed files match the schemas", () => {
    expect(loadOverview().board.length).toBeGreaterThan(0);
    expect(loadRecent().length).toBeGreaterThan(0);
    expect(loadSources().length).toBeGreaterThan(0);
  });

  test("every engine on the board has rows in the priority list", () => {
    const { board, rows } = loadOverview();
    for (const b of board) {
      expect(filterRows(priorityRows(rows), { ...none, engine: b.n }).length).toBeGreaterThan(0);
    }
  });

  test("selecting a vendor lists exactly the CVEs it is counted for", () => {
    const items = loadRecent();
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
    const rows = priorityRows(loadOverview().rows).filter((r) => r.engine === "AWS RDS / Aurora");
    expect(rows.length).toBeGreaterThan(0);
    expect(filterRows(rows, { ...none, engine: "AWS Aurora" })).toEqual(rows);
    expect(filterRows(rows, { ...none, engine: "AWS RDS" })).toEqual(rows);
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
