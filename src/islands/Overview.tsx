import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  exploitTone,
  filterRows,
  isStale,
  type ListRow,
  type Mode,
  mostUrgent,
  nextRelease,
  priorityRows,
  type Risk,
  recentRows,
  scoreTone,
  scoreWord,
  shortDate,
  splitAction,
  type Tone,
  vendorCounts,
  vendorQuery,
} from "../lib/overview/logic";
import type { Action, BoardItem, OverviewData, RecentItem } from "../lib/schemas/overview";

type Props = {
  data: OverviewData;
  recent: RecentItem[];
  /** Formatted check time, made at build time so server and client text agree. */
  checkedLabel: string;
  /** The same for the 30-day list, which updates on its own. */
  recentLabel: string;
  /** When CVE.org last updated the 30-day list. */
  recentAt: string;
  /** Build time; replaced by the visitor's clock after mount. */
  builtAt: number;
};

const CHANGES = 5;
const cveOrg = (id: string) => `https://www.cve.org/CVERecord?id=${id}`;

function Badge({ tone, children }: { tone: Tone; children: ComponentChildren }) {
  return <span class={`bd ${tone}`}>{children}</span>;
}

/** Text with every CVE ID linked to CVE.org. */
function Linked({ text }: { text: string }) {
  return (
    <>
      {text.split(/(CVE-\d{4}-\d{4,})/).map((part, i) =>
        i % 2 ? (
          <a key={`${i}-${part}`} class="cv" href={cveOrg(part)}>
            {part}
          </a>
        ) : (
          part
        ),
      )}
    </>
  );
}

function BoardRow({ item, onSelect }: { item: BoardItem; onSelect: () => void }) {
  const score = /^\d+\.\d$/.test(item.big) ? Number(item.big) : null;
  const tone = item.s === "m" ? "" : item.s;
  const label = <Badge tone={tone}>{item.l}</Badge>;
  return (
    <div class="row st">
      <div>
        <button type="button" onClick={onSelect}>
          {item.n}
        </button>
        <span class="id">
          <Linked text={item.u} />
        </span>
      </div>
      <span class="tg">{item.t}</span>
      <span class="bds">
        {score === null ? (
          label
        ) : /^(Critical|High)/.test(item.l) ? (
          <Badge tone={tone}>{`${item.l} · ${item.big}`}</Badge>
        ) : (
          <>
            <Badge tone={scoreTone(score)}>{`${scoreWord(score)} · ${item.big}`}</Badge>
            {label}
          </>
        )}
      </span>
    </div>
  );
}

function ResultRow({ row }: { row: ListRow }) {
  return (
    <div class="cve">
      {/^CVE-\d+-\d+$/.test(row.id) ? <a href={cveOrg(row.id)}>{row.id}</a> : <code>{row.id}</code>}
      <div>
        <b>{row.title}</b>
        <span class="k">
          {row.engine}
          {row.detail && row.detail !== row.engine ? ` · ${row.detail}` : ""}
          {row.fix ? ` · ${row.fix.startsWith("Affects") ? "" : "Fix: "}${row.fix}` : ""}
        </span>
      </div>
      <div class="bds">
        {row.score === null ? (
          <Badge tone="">No score</Badge>
        ) : (
          <Badge tone={scoreTone(row.score)}>
            {`${scoreWord(row.score)} · ${row.score.toFixed(1)}${row.v4 ? " v4" : ""}`}
          </Badge>
        )}
        {row.exploit && <Badge tone={exploitTone(row.exploit)}>{row.exploit}</Badge>}
      </div>
      <time>{row.date}</time>
    </div>
  );
}

function PlanItem({ action }: { action: Action }) {
  const { lead, more, ids } = splitAction(action.d);
  const tone = action.w === "Now" ? "x" : action.l === "h" ? "" : "h";
  return (
    <details class="act">
      <summary>
        <span class={`bd ${tone}`} style="justify-self:start">
          {action.w}
        </span>
        <span class="t">
          <b>{action.t}</b>
          <span class="do">{lead}</span>
          <span class="ids">
            {ids.map((id) => (
              <Linked key={id} text={id} />
            ))}
          </span>
        </span>
      </summary>
      <p class="more">
        <Linked text={more} />
      </p>
    </details>
  );
}

export default function Overview({
  data,
  recent,
  checkedLabel,
  recentLabel,
  recentAt,
  builtAt,
}: Props) {
  const [now, setNow] = useState(builtAt);
  const [mode, setMode] = useState<Mode>("key");
  const [q, setQ] = useState("");
  const [engine, setEngine] = useState("");
  const [risk, setRisk] = useState<Risk>("");
  const [page, setPage] = useState(8);
  const [extra, setExtra] = useState(0);
  const [older, setOlder] = useState(false);
  const section = useRef<HTMLElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const engineSelect = useRef<HTMLSelectElement>(null);

  useEffect(() => {
    setNow(Date.now());
    if (window.innerWidth < 600) setPage(5);
  }, []);

  const lists = useMemo(
    () => ({ key: priorityRows(data.rows), new: recentRows(recent) }),
    [data.rows, recent],
  );
  const urgent = useMemo(() => mostUrgent(recent, data.rows), [recent, data.rows]);
  const vendors = useMemo(() => vendorCounts(recent), [recent]);
  const rows = useMemo(
    () => filterRows(lists[mode], { q, engine, risk }),
    [lists, mode, q, engine, risk],
  );
  const limit = page + extra;
  const stale = isStale(data.checked, now);
  const listStale = isStale(recentAt, now);
  const critical = recent.filter((r) => r.v !== null && r.v >= 9).length;
  const today = new Date(now);
  const maxVendor = vendors[0]?.total ?? 1;

  const pickMode = (m: Mode) => {
    setMode(m);
    setExtra(0);
  };
  const jump = (m: Mode, filters: { q: string; engine: string }) => {
    setQ(filters.q);
    setEngine(filters.engine);
    setRisk("");
    pickMode(m);
    section.current?.scrollIntoView();
    (m === "key" ? engineSelect : search).current?.focus({ preventScroll: true });
  };

  return (
    <>
      <header class="hero">
        <p class="lab">Most urgent new CVE, last 30 days</p>
        <h1>
          {(urgent?.headline ?? "No new CVEs in the last 30 days")
            .split(/(CVE-\d{4}-\d{4,}:?)/)
            .map((part, i) =>
              i % 2 ? (
                <span key={part} class="nb">
                  {part}
                </span>
              ) : (
                part
              ),
            )}
        </h1>
        {urgent && <p class="sum">{urgent.summary}</p>}
        {listStale && (
          <p class="warn" role="alert">
            {`The CVE list has not updated since ${recentLabel}, so newer issues may be missing.`}
          </p>
        )}
        <div class="meta">
          <span>
            Updated <b>{recentLabel}</b>
          </span>
          <span>
            <b>{recent.length}</b> new CVEs, <b>{critical}</b> critical
          </span>
        </div>
      </header>

      {urgent && (
        <section id="urgent">
          <h2>Most urgent now</h2>
          <p class="sub">
            Picked automatically every day from CVE.org and CISA: exploited first, then severity,
            then whether a login is needed. Exploit reports found in the last review count too. Only
            CVEs published in the last 30 days are ranked.
          </p>
          <div class="list">
            {urgent.rows.map((r) => (
              <ResultRow key={r.id} row={r} />
            ))}
          </div>
        </section>
      )}

      <section id="status">
        <h2>Status by engine</h2>
        <p class="sub">
          The highest-priority issue for each engine and the version that fixes it. Select an engine
          to list all its CVEs.
        </p>
        {stale && (
          <p class="warn" role="alert">
            {`The status, priority list and patch plan were last reviewed on ${checkedLabel}, so newer issues may be missing from them.`}
          </p>
        )}
        <div class="rev">
          <b>{data.headline}</b>
          <p>{data.summary}</p>
          <div class="meta">
            <span>
              Last reviewed <b>{checkedLabel}</b>
            </span>
            <span>
              <b>{`${data.board.filter((b) => b.s === "x").length} of ${data.board.length}`}</b>{" "}
              engines need urgent patching
            </span>
          </div>
        </div>
        <div class="hd" aria-hidden="true">
          <span>Engine and CVE</span>
          <span>Upgrade to</span>
          <span>Top issue</span>
        </div>
        <div class="list">
          {data.board.map((b) => (
            <BoardRow key={b.n} item={b} onSelect={() => jump("key", { q: "", engine: b.n })} />
          ))}
        </div>
      </section>

      <section id="cves" ref={section}>
        <h2>Search CVEs</h2>
        <p class="sub">
          {mode === "key"
            ? "The ones that matter most, reviewed against vendor advisories. Scores are CVSS v3.1 unless marked v4."
            : "Everything published on CVE.org in the last 30 days, including related tools such as pgAdmin. AWS fixes rarely appear here, so check Priority for those."}
        </p>
        <input
          id="q"
          ref={search}
          type="search"
          placeholder="Search by CVE, engine or component"
          aria-label="Search CVEs"
          value={q}
          onInput={(e) => {
            setQ(e.currentTarget.value);
            setExtra(0);
          }}
        />
        <div class="ctl">
          <button type="button" aria-pressed={mode === "key"} onClick={() => pickMode("key")}>
            Priority
          </button>
          <button type="button" aria-pressed={mode === "new"} onClick={() => pickMode("new")}>
            Last 30 days
          </button>
          <select
            ref={engineSelect}
            aria-label="Engine"
            value={engine}
            onChange={(e) => {
              setEngine(e.currentTarget.value);
              setExtra(0);
            }}
          >
            <option value="">All engines</option>
            {data.board.map((b) => (
              <option key={b.n} value={b.n}>
                {b.n}
              </option>
            ))}
          </select>
          <select
            aria-label="Risk"
            value={risk}
            onChange={(e) => {
              setRisk(e.currentTarget.value as Risk);
              setExtra(0);
            }}
          >
            <option value="">Any risk</option>
            <option value="x">Exploited or public exploit</option>
            <option value="9">Critical, 9.0+</option>
            <option value="7">High and critical, 7.0+</option>
          </select>
          <span id="count" role="status">
            {`${Math.min(limit, rows.length)} of ${rows.length}`}
          </span>
        </div>
        <div class="list">
          {rows.length ? (
            rows.slice(0, limit).map((r) => <ResultRow key={`${r.engine}-${r.id}`} row={r} />)
          ) : (
            <p class="empty">No CVEs match. Try another engine or clear the search.</p>
          )}
        </div>
        {rows.length > limit && (
          <button type="button" class="link" onClick={() => setExtra((n) => n + 20)}>
            Show more
          </button>
        )}
      </section>

      <section id="plan">
        <h2>Patch plan</h2>
        <p class="sub">
          {`Most urgent first, as reviewed on ${checkedLabel}. Open an item for the reason and workarounds.`}
        </p>
        <div class="list">
          {data.actions.map((a) => (
            <PlanItem key={a.t} action={a} />
          ))}
        </div>
      </section>

      <section id="news">
        <h2>What changed</h2>
        <p class="sub">New fixes, new exploits and corrections to this page.</p>
        <ul class="list chg">
          {data.changes.slice(0, older ? undefined : CHANGES).map((c) => (
            <li key={c.t}>
              <time dateTime={c.d}>{shortDate(c.d)}</time>
              <span>
                <Linked text={c.t} />
                {c.u && (
                  <>
                    {" "}
                    <a href={c.u}>Source</a>
                  </>
                )}
              </span>
            </li>
          ))}
        </ul>
        {!older && data.changes.length > CHANGES && (
          <button type="button" class="link" onClick={() => setOlder(true)}>
            Show older changes
          </button>
        )}
      </section>

      <section id="dates">
        <h2>Next release dates</h2>
        <p class="sub">MongoDB, Redis, Couchbase and AWS have no fixed schedule.</p>
        <div class="cal">
          <div>
            <b>{nextRelease(2, 2, false, today)}</b>
            <p>SQL Server, Patch Tuesday. Some months have no SQL Server fixes.</p>
          </div>
          <div>
            <b>{nextRelease(3, 2, false, today)}</b>
            <p>Oracle Database and MySQL, monthly. The quarterly ones are larger.</p>
          </div>
          <div>
            <b>{nextRelease(2, 4, true, today)}</b>
            <p>PostgreSQL, quarterly minor release.</p>
          </div>
        </div>
      </section>

      <section id="vendors">
        <h2>Top vendors</h2>
        <p class="sub">
          New CVEs in the last 30 days for the engines and tools tracked here. AWS publishes most
          fixes in its own bulletins, so it can be missing from this count.
        </p>
        <div class="list">
          {vendors.length ? (
            vendors.map((v) => (
              <button
                key={v.name}
                type="button"
                class="row v"
                onClick={() => jump("new", { q: vendorQuery(v.name), engine: "" })}
              >
                <b>{v.name}</b>
                <span class="bar">
                  <i style={`--w:${(v.total / maxVendor) * 85}%`} />
                  {v.total}
                </span>
                <span class="bds">
                  {v.critical > 0 && <Badge tone="x">{`${v.critical} critical`}</Badge>}
                  {v.high > 0 && <Badge tone="h">{`${v.high} high`}</Badge>}
                </span>
              </button>
            ))
          ) : (
            <p class="empty">No new CVEs in the last 30 days.</p>
          )}
        </div>
      </section>
    </>
  );
}
