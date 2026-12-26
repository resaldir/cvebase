import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { z } from "zod";
import { OverviewData, OverviewFeed, OverviewSources } from "../schemas/overview";

/** Build-time loaders for content/overview/ (real, reviewed data; committed). */
const DIR = join(process.cwd(), "content", "overview");

function read<T>(file: string, schema: z.ZodType<T>): T {
  try {
    return schema.parse(JSON.parse(readFileSync(join(DIR, file), "utf8")));
  } catch (err) {
    throw new Error(
      `Invalid content/overview/${file}: ${err instanceof Error ? err.message : err}`,
    );
  }
}

export const loadOverview = () => read("data.json", OverviewData);
export const loadRecent = () => read("feed.json", OverviewFeed).items;
export const loadSources = () => read("sources.json", OverviewSources);
