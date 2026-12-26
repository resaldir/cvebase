import { z } from "zod";

/**
 * Schemas for content/overview/ — the reviewed data behind the home page, copied from the
 * "cvebase" artifact. Keys are kept as the artifact writes them so a new copy drops in.
 */

const isoDate = z.iso.date();
/** The collector writes null when CVE.org has no value; the page reads it as "". */
const textOrNull = z
  .string()
  .nullable()
  .transform((v) => v ?? "");
const httpsUrl = z.url({ protocol: /^https$/ });

/** One engine in "Status by engine". */
export const BoardItem = z.strictObject({
  /** Engine name; also the value of the engine filter. */
  n: z.string().min(1),
  /** Engine kind. */
  k: z.string(),
  /** Urgency: x = patch now, h = high, m or "" = quiet. */
  s: z.enum(["x", "h", "m", ""]),
  /** Label of the top issue. */
  l: z.string(),
  /** Top score, or other short text. */
  big: z.string(),
  /** Top CVE, with optional text around it. */
  u: z.string(),
  /** Target version. */
  t: z.string(),
});
export type BoardItem = z.infer<typeof BoardItem>;

/** One item of the patch plan. */
export const Action = z.strictObject({
  /** When: "Now", "This week", "Next window". */
  w: z.string(),
  l: z.enum(["h", ""]),
  t: z.string(),
  d: z.string().min(1),
});
export type Action = z.infer<typeof Action>;

export const Change = z.strictObject({
  d: isoDate,
  t: z.string(),
  u: z.union([httpsUrl, z.literal("")]),
});

/** One reviewed CVE (or vendor alert without a CVE number). */
export const PriorityRow = z.strictObject({
  e: z.string(),
  c: z.string(),
  id: z.string(),
  d: z.string(),
  k: z.string(),
  v: z.number().min(0).max(10).nullable(),
  /** 1 when the score is CVSS v4. */
  v4: z.literal(1).optional(),
  f: z.string(),
  /** Display date, sometimes only a month or a year. */
  p: z.string(),
  x: z.string().optional(),
});

export const OverviewData = z.strictObject({
  checked: z.iso.datetime({ offset: true }),
  headline: z.string().min(1),
  summary: z.string(),
  board: z.array(BoardItem),
  actions: z.array(Action),
  changes: z.array(Change),
  notes: z.string(),
  rows: z.array(PriorityRow),
});
export type OverviewData = z.infer<typeof OverviewData>;

/** One CVE published on CVE.org in the last 30 days (not reviewed). */
export const RecentItem = z.strictObject({
  id: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
  e: z.string(),
  prod: textOrNull,
  t: z.string(),
  v: z.number().min(0).max(10).nullable(),
  /** CVSS version; empty when there is no score. */
  vv: textOrNull,
  /** true when no login is needed. */
  n: z.boolean(),
  x: z.enum(["", "kev", "active", "poc"]),
  f: z.string(),
  p: isoDate,
});
export type RecentItem = z.infer<typeof RecentItem>;

export const OverviewFeed = z.object({
  /** When CVE.org last updated its list. */
  feed_time: z.iso.datetime(),
  items: z.array(RecentItem),
});

export const OverviewSources = z.array(z.strictObject({ title: z.string(), url: httpsUrl }));
