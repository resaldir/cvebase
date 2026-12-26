import { describe, expect, test } from "bun:test";
import { type CveJson, engineOf, sortRecent, toRecentItem } from "../src/lib/overview/collect";
import { RecentItem } from "../src/lib/schemas/overview";

const cvss = (baseScore: number, version: string, vectorString: string) => ({
  baseScore,
  version,
  vectorString,
});

const record = (over: Partial<CveJson["containers"]["cna"]> = {}): CveJson => ({
  cveMetadata: {
    cveId: "CVE-2026-11111",
    state: "PUBLISHED",
    datePublished: "2026-12-20T10:00:00Z",
  },
  containers: {
    cna: {
      title: "Example",
      descriptions: [{ lang: "en", value: "Text" }],
      affected: [
        {
          vendor: "MongoDB Inc",
          product: "MongoDB Server",
          versions: [
            { version: "8.0", status: "affected", lessThan: "8.0.40" },
            { version: "7.0", status: "affected", lessThan: "7.0.50" },
            { version: "6.0", status: "unaffected", lessThan: "6.1" },
          ],
        },
      ],
      metrics: [
        { cvssV4_0: cvss(9.5, "4.0", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N") },
        { cvssV3_1: cvss(8.1, "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N") },
      ],
      ...over,
    },
  },
});
const convert = (r: CveJson, kev: string[] = []) => toRecentItem(r, new Set(kev), "2026-12-01");

describe("engineOf", () => {
  test.each([
    ["Oracle Corporation", "Oracle Database Server", "Oracle Database"],
    ["Oracle Corporation", "MySQL Server", "MySQL"],
    ["Oracle Corporation", "Oracle WebLogic Server", null],
    ["Microsoft", "Microsoft SQL Server 2022 (GDR)", "SQL Server"],
    ["Microsoft", "SQL Server Management Studio", null],
    ["MongoDB Inc", "MongoDB Compass", null],
    ["valkey-io", "valkey", "Redis"],
    ["pgadmin.org", "pgAdmin 4", "PostgreSQL"],
    ["Amazon", "Amazon RDS", "AWS RDS"],
    ["AWS", "Babelfish for Aurora PostgreSQL", "AWS Aurora"],
    ["Acme", "Shop SQL plugin", null],
  ])("%s / %s → %p", (vendor, product, engine) => {
    expect(engineOf(vendor, product)).toBe(engine);
  });
});

describe("toRecentItem", () => {
  test("prefers CVSS v3.1 and lists the fixed versions", () => {
    const item = convert(record());
    expect(item).toMatchObject({
      e: "MongoDB",
      v: 8.1,
      vv: "3.1",
      n: true,
      x: "",
      f: "8.0.40, 7.0.50",
      p: "2026-12-20",
    });
    expect(RecentItem.safeParse(item).success).toBe(true);
  });

  test("falls back to the score and exploit status that CISA adds", () => {
    const r = record({ metrics: [] });
    r.containers.adp = [
      {
        metrics: [
          { other: { type: "ssvc", content: { options: [{ Exploitation: "poc" }] } } },
          { cvssV3_1: cvss(7.5, "3.1", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N") },
        ],
      },
    ];
    expect(convert(r)).toMatchObject({ v: 7.5, n: false, x: "poc" });
    expect(convert(r, ["CVE-2026-11111"])?.x).toBe("kev");
  });

  test("a CVE without a score is still valid", () => {
    const item = convert(record({ metrics: [] }));
    expect(item).toMatchObject({ v: null, vv: "", n: false });
    expect(RecentItem.safeParse(item).success).toBe(true);
  });

  test("skips withdrawn, old and untracked CVEs", () => {
    const rejected = record();
    rejected.cveMetadata.state = "REJECTED";
    expect(convert(rejected)).toBeNull();
    expect(toRecentItem(record(), new Set(), "2026-12-21")).toBeNull();
    expect(convert(record({ affected: [{ vendor: "Acme", product: "Shop" }] }))).toBeNull();
  });

  test("sorts by date, score, then ID", () => {
    const base = convert(record()) as RecentItem;
    const ids = sortRecent([
      { ...base, id: "CVE-2026-3333", v: null },
      { ...base, id: "CVE-2026-2222" },
      { ...base, id: "CVE-2026-1111" },
      { ...base, id: "CVE-2026-4444", p: "2026-12-21" },
    ]).map((i) => i.id);
    expect(ids).toEqual(["CVE-2026-4444", "CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"]);
  });
});
