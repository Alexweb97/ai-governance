// Journal : toutes les décisions de gouvernance, filtrables, par session, avec synthèse et exports.
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { keepPreviousData, useInfiniteQuery } from "@tanstack/react-query";
import clsx from "clsx";
import {
  Activity, ArrowLeft, Ban, ChevronDown, Download, EyeOff, Lock, MessageCircleQuestion, Printer, RefreshCw, ScrollText,
  Search, ShieldAlert, Terminal,
} from "lucide-react";
import { api, formatDate, type JournalEvent, type JournalFilters, type JournalKind } from "../lib/api";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Input, PageHeader, PageLoader } from "../components/ui";
import { useI18n } from "../i18n";
import type { Key } from "../i18n/en";

const PERIODS = { "1d": 1, "7d": 7, "30d": 30, "90d": 90, all: 0 } as const;
type Period = keyof typeof PERIODS | "custom";
const FILTER_KINDS: JournalKind[] = ["deny", "ask", "pseudo", "c3", "config"];

const kindStyle: Record<JournalKind, { tone: "danger" | "warning" | "brand" | "neutral" | "success"; icon: typeof Ban; box: string }> = {
  deny: { tone: "danger", icon: Ban, box: "bg-rose-50 text-rose-600" },
  ask: { tone: "warning", icon: MessageCircleQuestion, box: "bg-amber-50 text-amber-600" },
  pseudo: { tone: "brand", icon: EyeOff, box: "bg-brand-50 text-brand-600" },
  c3: { tone: "danger", icon: Lock, box: "bg-violet-50 text-violet-600" },
  config: { tone: "neutral", icon: RefreshCw, box: "bg-slate-100 text-slate-500" },
  session: { tone: "neutral", icon: Terminal, box: "bg-slate-100 text-slate-500" },
  allow: { tone: "success", icon: Activity, box: "bg-emerald-50 text-emerald-600" },
};

const DECISION_LABELS = new Set(["deny", "block", "ask", "warn"]);
const EVENT_LABELS = new Set(["pii_pseudonymized", "request_blocked", "config_reloaded", "config_rejected", "config_changed",
  "settings_changed", "c3_blocked"]);
const ROUTINE_LABELS = new Set(["PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "SessionEnd",
  "UserPromptSubmit", "ConfigChange"]);

const shortId = (id: string) => id.slice(0, 8);
const dayStart = (d: string) => (d ? new Date(`${d}T00:00:00`).toISOString() : undefined);
const dayEnd = (d: string) => { if (!d) return undefined; const x = new Date(`${d}T00:00:00`); x.setDate(x.getDate() + 1); return x.toISOString(); };

function Stat({ label, value, sub, tone }: { label: string; value: number; sub?: string; tone: string }) {
  return (
    <Card className="relative overflow-hidden">
      <div className={clsx("absolute inset-x-0 top-0 h-1", tone)} />
      <p className="text-sm font-medium text-slate-500">{label}</p>
      <p className="mt-2 text-2xl font-semibold tabular-nums tracking-tight text-slate-900">{value.toLocaleString()}</p>
      {sub && <p className="mt-1 text-xs text-slate-500">{sub}</p>}
    </Card>
  );
}

function Select({ value, onChange, label, options, any }:
  { value: string; onChange: (v: string) => void; label: string; options: Record<string, number>; any: string }) {
  return (
    <label className="flex items-center gap-2 text-sm text-slate-600">
      <span>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}
        className="h-9 rounded-lg border-0 bg-white px-2.5 text-sm text-slate-900 shadow-xs ring-1 ring-inset ring-slate-200 focus:ring-2 focus:ring-brand-500 focus:outline-none">
        <option value="">{any}</option>
        {Object.entries(options).map(([k, n]) => <option key={k} value={k}>{k} ({n})</option>)}
      </select>
    </label>
  );
}

function EventRow({ e, open, onToggle, onSession }:
  { e: JournalEvent; open: boolean; onToggle: () => void; onSession: (id: string) => void }) {
  const { t } = useI18n();
  const st = kindStyle[e.kind];
  const Icon = st.icon;
  const label = e.kind === "c3" && e.decision === "pass" ? t("event.pass")
    : DECISION_LABELS.has(e.decision) ? t(`event.${e.decision}` as Key)
    : EVENT_LABELS.has(e.event) ? t(`event.${e.event}` as Key)
    : ROUTINE_LABELS.has(e.event) ? t(`jr.ev.${e.event}` as Key) : e.event;
  const summary = Object.keys(e.counts).length ? Object.entries(e.counts).sort().map(([k, n]) => `${k} × ${n}`).join(", ")
    : [e.details, e.target].filter(Boolean).join(" — ");
  const fields: [Key, string][] = [
    ["jr.f.rule", e.rule], ["jr.f.details", e.details], ["jr.f.target", e.target], ["jr.f.cwd", e.cwd],
    ["jr.f.model", [e.model, e.provider].filter(Boolean).join(" · ")], ["jr.f.outcome", e.outcome],
    ["jr.f.source", e.source], ["jr.f.session", e.session],
  ];
  return (
    <li className="break-inside-avoid">
      <button type="button" onClick={onToggle} aria-expanded={open}
        className="flex w-full items-start gap-4 px-6 py-3 text-left hover:bg-slate-50/60">
        <div className={clsx("mt-0.5 rounded-lg p-1.5", st.box)}><Icon className="size-3.5" /></div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-sm font-medium text-slate-900">{label}</p>
            {e.tool && <Badge>{e.tool}</Badge>}
            {e.rule && <span className="font-mono text-[11px] text-slate-400">{e.rule}</span>}
            {e.reduces && <Badge tone="warning">↓</Badge>}
          </div>
          {summary && <p className={clsx("mt-0.5 text-sm text-slate-500", !open && "truncate")}>{summary}</p>}
        </div>
        <div className="shrink-0 text-right">
          <time className="block text-xs tabular-nums text-slate-400">{formatDate(e.ts)}</time>
          {e.session && <span className="font-mono text-[11px] text-slate-300">{shortId(e.session)}</span>}
        </div>
      </button>
      {open && (
        <div className="mx-6 mb-3 rounded-lg bg-slate-50 px-4 py-3 text-sm">
          <dl className="grid gap-x-6 gap-y-1.5 sm:grid-cols-[8rem_1fr]">
            {fields.filter(([, v]) => v).map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-slate-500">{t(k)}</dt>
                <dd className="min-w-0 break-words font-mono text-[12px] text-slate-800">
                  {k === "jr.f.session"
                    ? <button className="text-brand-600 underline" onClick={() => onSession(v)}>{v}</button> : v}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </li>
  );
}

export default function Journal() {
  const { t } = useI18n();
  const [params, setParams] = useSearchParams();
  const session = params.get("session") ?? "";
  const [period, setPeriod] = useState<Period>("7d");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [kinds, setKinds] = useState<JournalKind[]>([]);
  const [rule, setRule] = useState("");
  const [tool, setTool] = useState("");
  const [q, setQ] = useState("");
  const [routine, setRoutine] = useState(false);
  const [openRow, setOpenRow] = useState<string | null>(null);

  const filters: JournalFilters = useMemo(() => {
    if (session) return { session, routine: true };
    let since: string | undefined, until: string | undefined;
    if (period === "custom") { since = dayStart(from); until = dayEnd(to); }
    else if (PERIODS[period]) since = new Date(Date.now() - PERIODS[period] * 86400_000).toISOString();
    return { since, until, kinds, rule, tool, q: q.trim(), routine };
  }, [session, period, from, to, kinds, rule, tool, q, routine]);

  const query = useInfiniteQuery({
    queryKey: ["journal", filters],
    queryFn: ({ pageParam }) => api.journal(filters, pageParam),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return loaded < last.total ? loaded : undefined;
    },
    placeholderData: keepPreviousData,
  });

  if (query.isLoading) return <PageLoader />;
  if (query.error || !query.data) return <ErrorState error={query.error} />;
  const first = query.data.pages[0];
  const items = query.data.pages.flatMap((p) => p.items);
  const s = first.summary;
  const f = first.facets;
  const sessionInfo = f.sessions.find((x) => x.id === session);
  const toggleKind = (k: JournalKind) => setKinds((ks) => (ks.includes(k) ? ks.filter((x) => x !== k) : [...ks, k]));
  const openSession = (id: string) => { setParams(id ? { session: id } : {}); setOpenRow(null); window.scrollTo({ top: 0 }); };
  const exportLink = (format: "csv" | "jsonl", label: Key) => (
    <a href={api.journalExportUrl(filters, format)}
      className="inline-flex h-9 items-center gap-2 rounded-lg bg-white px-3.5 text-sm font-medium text-slate-700 shadow-xs ring-1 ring-slate-200 hover:bg-slate-50">
      <Download className="size-3.5" /> {t(label)}
    </a>
  );

  return (
    <>
      <PageHeader title={t("jr.title")} description={t("jr.description")}
        actions={<div className="flex flex-wrap gap-2 print:hidden">
          {exportLink("csv", "jr.export.csv")}
          {exportLink("jsonl", "jr.export.jsonl")}
          <Button icon={<Printer className="size-3.5" />} onClick={() => window.print()}>{t("jr.print")}</Button>
        </div>} />

      {session ? (
        <Card className="mb-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="font-semibold text-slate-900">{t("jr.session.title", { id: shortId(session) })}</p>
              <p className="mt-1 text-sm text-slate-500">{t("jr.session.hint")}</p>
              {sessionInfo && <p className="mt-1 font-mono text-[12px] text-slate-500">{sessionInfo.cwd} · {formatDate(sessionInfo.first)} → {formatDate(sessionInfo.last)}</p>}
            </div>
            <Button icon={<ArrowLeft className="size-3.5" />} onClick={() => openSession("")}>{t("jr.session.back")}</Button>
          </div>
        </Card>
      ) : (
        <Card className="mb-6 print:hidden">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex gap-1 rounded-lg bg-slate-100 p-1">
              {(Object.keys(PERIODS) as (keyof typeof PERIODS)[]).map((p) => (
                <button key={p} onClick={() => setPeriod(p)}
                  className={clsx("rounded-md px-2.5 py-1 text-xs font-medium", period === p ? "bg-white text-slate-900 shadow-xs" : "text-slate-500 hover:text-slate-700")}>
                  {t(`jr.period.${p}` as Key)}
                </button>
              ))}
            </div>
            <label className="flex items-center gap-2 text-sm text-slate-600">{t("jr.from")}
              <Input type="date" value={from} className="w-40" onChange={(e) => { setFrom(e.target.value); setPeriod("custom"); }} />
            </label>
            <label className="flex items-center gap-2 text-sm text-slate-600">{t("jr.to")}
              <Input type="date" value={to} className="w-40" onChange={(e) => { setTo(e.target.value); setPeriod("custom"); }} />
            </label>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap gap-1.5">
              {FILTER_KINDS.map((k) => (
                <button key={k} onClick={() => toggleKind(k)} aria-pressed={kinds.includes(k)}
                  className={clsx("rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset",
                    kinds.includes(k) ? "bg-slate-900 text-white ring-slate-900" : "bg-white text-slate-600 ring-slate-200 hover:bg-slate-50")}>
                  {t(`kind.${k}` as Key)} <span className="opacity-60">{f.kinds[k] ?? 0}</span>
                </button>
              ))}
            </div>
            <Select label={t("jr.rule")} value={rule} onChange={setRule} options={f.rules} any={t("jr.any")} />
            <Select label={t("jr.tool")} value={tool} onChange={setTool} options={f.tools} any={t("jr.any")} />
            <div className="relative min-w-60 flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-slate-400" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("jr.search")} className="pl-8" />
            </div>
          </div>
          <label className="mt-3 flex items-center gap-2 text-sm text-slate-600">
            <input type="checkbox" checked={routine} onChange={(e) => setRoutine(e.target.checked)} className="rounded border-slate-300" />
            {t("jr.routine")}
          </label>
        </Card>
      )}

      <div className="mb-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label={t("jr.sum.denied")} value={s.denied} tone="bg-rose-500" />
        <Stat label={t("jr.sum.confirmations")} value={s.confirmations} tone="bg-amber-400" />
        <Stat label={t("jr.sum.pseudo")} value={s.pseudonymized_requests} tone="bg-brand-500" />
        <Stat label={t("jr.sum.c3")} value={s.c3} tone="bg-violet-500" />
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader icon={<ShieldAlert className="size-4" />} title={t("jr.sum.topRules")}
            description={s.first && s.last ? t("jr.sum.range", { first: formatDate(s.first), last: formatDate(s.last) }) : undefined} />
          {s.top_rules.length === 0 ? <p className="text-sm text-slate-400">—</p> : (
            <ul className="space-y-1.5">
              {s.top_rules.map(([r, n]) => (
                <li key={r} className="flex items-center justify-between gap-3 text-sm">
                  <span className="font-mono text-[12px] text-slate-700">{r}</span>
                  <span className="tabular-nums text-slate-500">{n}</span>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-4 text-xs text-slate-500">
            {[t("jr.sum.sessions", { count: s.sessions }), t("jr.sum.settings", { count: s.settings_changes }),
              s.protection_reduced ? t("jr.sum.reduced", { count: s.protection_reduced }) : "",
              s.rejected_policies ? t("jr.sum.rejected", { count: s.rejected_policies }) : ""].filter(Boolean).join(" · ")}
          </p>
        </Card>
        <Card>
          <CardHeader icon={<EyeOff className="size-4" />} title={t("jr.sum.types")} />
          {Object.keys(s.pseudonymized_types).length === 0 ? <p className="text-sm text-slate-400">—</p> : (
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(s.pseudonymized_types).map(([k, n]) => (
                <span key={k} className="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[12px] text-slate-700">{k} × {n}</span>
              ))}
            </div>
          )}
        </Card>
      </div>

      {!session && f.sessions.length > 0 && (
        <details className="group mb-6 print:hidden">
          <summary className="flex cursor-pointer list-none items-center gap-2 text-sm font-medium text-slate-700">
            <ChevronDown className="size-4 transition-transform group-open:rotate-180" /> {t("jr.sessions")} ({f.sessions.length})
          </summary>
          <ul className="mt-3 grid gap-2 md:grid-cols-2">
            {f.sessions.slice(0, 20).map((x) => (
              <li key={x.id}>
                <button onClick={() => openSession(x.id)}
                  className="w-full rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-left hover:bg-slate-50">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] text-slate-800">{shortId(x.id)}</span>
                    <span className="text-xs text-slate-400">{formatDate(x.last)}</span>
                  </div>
                  <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500">{x.cwd || "—"}</p>
                  <div className="mt-1 flex gap-2">
                    <Badge>{t("jr.sessions.events", { count: x.events })}</Badge>
                    {x.denied > 0 && <Badge tone="danger">{t("jr.sessions.denied", { count: x.denied })}</Badge>}
                    {x.c3 && <Badge tone="brand">C3</Badge>}
                  </div>
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}

      <Card padded={false}>
        <div className="flex items-center justify-between gap-3 border-b border-slate-100 px-6 py-4">
          <div className="flex items-center gap-2">
            <ScrollText className="size-4 text-slate-400" />
            <h2 className="text-[15px] font-semibold">{t("jr.total", { count: first.total })}</h2>
            {query.isFetching && <RefreshCw className="size-3.5 animate-spin text-slate-300" />}
          </div>
        </div>
        {items.length === 0 ? (
          <div className="p-6"><EmptyState icon={<Activity className="size-5" />} title={t("jr.empty.title")} description={t("jr.empty.desc")} /></div>
        ) : (
          <ul className="divide-y divide-slate-100">
            {items.map((e, i) => {
              const id = `${e.ts}-${i}`;
              return <EventRow key={id} e={e} open={openRow === id} onToggle={() => setOpenRow(openRow === id ? null : id)} onSession={openSession} />;
            })}
          </ul>
        )}
        {query.hasNextPage && (
          <div className="border-t border-slate-100 px-6 py-3 text-center print:hidden">
            <Button onClick={() => query.fetchNextPage()} loading={query.isFetchingNextPage}>{t("jr.more")}</Button>
          </div>
        )}
      </Card>
      <p className="mt-4 text-xs text-slate-500">{t("jr.privacy")}</p>
    </>
  );
}
