// Politique effective : ce qui est appliqué, et si le proxy et les hooks appliquent la même chose.
import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import {
  AlertTriangle, CheckCircle2, Cog, Database, FileLock2, FileText, Globe, Lock, PackageCheck, ScanSearch, Server, Terminal,
} from "lucide-react";
import { api, type Decision, type Localized, type PolicyProblem, type PolicyReport, type ShellRule, type SqlRule } from "../lib/api";
import { Alert, Badge, Button, Card, CardHeader, ErrorState, PageHeader, PageLoader } from "../components/ui";
import { useI18n } from "../i18n";
import type { Key } from "../i18n/en";

const list = (v: string[] | string | null | undefined) => (v == null ? [] : Array.isArray(v) ? v : [v]);

function Chips({ items, mono = true, tone }: { items: string[]; mono?: boolean; tone?: "off" }) {
  if (!items.length) return <span className="text-sm text-slate-400">—</span>;
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((x) => (
        <span key={x} className={clsx("rounded-md px-1.5 py-0.5 text-[12px]", mono && "font-mono",
          tone === "off" ? "bg-slate-50 text-slate-400 line-through" : "bg-slate-100 text-slate-700")}>{x}</span>
      ))}
    </div>
  );
}

function Row({ label, changed, children }: { label: ReactNode; changed?: boolean; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-2 py-3 sm:grid-cols-[14rem_1fr]">
      <p className="text-sm font-medium text-slate-600">
        {label}
        {changed && <Badge tone="warning" className="ml-2 align-middle">{t("pol.changed")}</Badge>}
      </p>
      <div className="min-w-0 text-sm text-slate-700">{children}</div>
    </div>
  );
}

function Section({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader icon={icon} title={title} />
      <div className="-my-3 divide-y divide-slate-100">{children}</div>
    </Card>
  );
}

function DecisionBadge({ d }: { d: Decision | undefined }) {
  const { t } = useI18n();
  if (!d) return null;
  return <Badge tone={d === "deny" ? "danger" : "warning"}>{t(d === "deny" ? "pol.decision.deny" : "pol.decision.ask")}</Badge>;
}

function Problem({ p }: { p: PolicyProblem }) {
  const { r } = useI18n();
  return (
    <Alert tone={p.tone} title={r(`pol.problem.${p.id}.title` as Key)} icon={<AlertTriangle className="size-4" />}>
      <p>{r(`pol.problem.${p.id}.body` as Key)}</p>
      <p className="mt-2 break-words font-mono text-xs opacity-80">{p.detail}</p>
    </Alert>
  );
}

function Components({ data }: { data: PolicyReport }) {
  const { t } = useI18n();
  const proxy = !data.proxy.reachable ? ["bad", t("pol.state.unreachable")]
    : data.proxy.config_error ? ["bad", t("pol.state.rejected")] : ["ok", t("pol.state.ok")];
  const repo = data.repo.errors.length ? ["bad", t("pol.state.invalid")]
    : data.repo.unchecked ? ["warn", t("pol.state.unchecked")] : ["ok", t("pol.state.ok")];
  const hooks = !data.hooks ? ["warn", t("pol.state.notVisible")]
    : data.hooks.errors.length ? ["bad", t("pol.state.invalid")] : ["ok", t("pol.state.ok")];
  const items: [string, string[], typeof Server][] = [
    [t("pol.comp.proxy"), proxy, Server], [t("pol.comp.repo"), repo, FileText], [t("pol.comp.hooks"), hooks, Terminal]];
  return (
    <div className="grid gap-4 md:grid-cols-3">
      {items.map(([label, [tone, text], Icon]) => (
        <Card key={label} className="relative overflow-hidden">
          <div className={clsx("absolute inset-x-0 top-0 h-1",
            tone === "ok" ? "bg-emerald-500" : tone === "bad" ? "bg-rose-500" : "bg-amber-400")} />
          <div className="flex items-center justify-between">
            <p className="text-sm font-medium text-slate-500">{label}</p>
            <Icon className="size-4 text-slate-400" />
          </div>
          <p className="mt-3 text-lg font-semibold tracking-tight text-slate-900">{text}</p>
        </Card>
      ))}
    </div>
  );
}

function Deployment({ data }: { data: PolicyReport }) {
  const { t } = useI18n();
  const d = data.deployment;
  const tone = { same: "success", differs: "warning", missing: "danger" } as const;
  return (
    <Card>
      <CardHeader icon={<PackageCheck className="size-4" />} title={t("pol.deploy.title")} description={t("pol.deploy.desc")} />
      {!d.visible ? <p className="text-sm text-slate-500">{t("pol.deploy.notVisible")}</p> : (
        <>
          <ul className="grid gap-x-8 gap-y-1.5 sm:grid-cols-2">
            {d.files.map((f) => (
              <li key={f.path} className="flex items-center justify-between gap-3 text-sm">
                <span className="font-mono text-[12px] text-slate-700">{f.path}</span>
                <Badge tone={tone[f.state]} dot>{t(`pol.file.${f.state}` as Key)}</Badge>
              </li>
            ))}
          </ul>
          {d.sqlglot && (
            <p className="mt-4 text-sm text-slate-500">
              {t("pol.sqlglot", { installed: d.sqlglot.installed ?? "—", pinned: d.sqlglot.pinned })}
            </p>
          )}
        </>
      )}
    </Card>
  );
}

function SqlRuleText({ rule, reason }: { rule: SqlRule; reason: string }) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <DecisionBadge d={rule.decision} />
      {rule.regex ? <Badge>{t("pol.sql.regex")}</Badge> : (
        <span className="font-mono text-[12px] text-slate-800">
          {list(rule.statement).join(" / ")}
          {list(rule.object).length > 0 && ` ${list(rule.object).join(" | ")}`}
          {rule.without_where && <span className="text-slate-500"> — {t("pol.sql.whereless")}</span>}
        </span>
      )}
      <span className="text-slate-500">· {reason.replace("{statement}", list(rule.statement).join("/"))}</span>
    </div>
  );
}

function ShellRuleText({ rule, reason }: { rule: ShellRule; reason: string }) {
  const { t } = useI18n();
  const parts = [list(rule.command).join(" | "), list(rule.subcommand).join(" | "), (rule.flags ?? []).join(" "),
    (rule.args ?? []).join(" "),
    ...Object.entries(rule.options ?? {}).map(([k, v]) => `${k} ${list(v).join("|")}`)].filter(Boolean);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <DecisionBadge d={rule.decision} />
      {rule.regex ? <Badge>{t("pol.sql.regex")}</Badge> : (
        <span className="font-mono text-[12px] text-slate-800">
          {parts.join(" ")}
          {list(rule.pipe_to).length > 0 && <span className="text-slate-500"> | {list(rule.pipe_to).join(", ")}</span>}
          {rule.no_args && <span className="text-slate-500"> ({t("pol.shell.noArgs")})</span>}
        </span>
      )}
      <span className="text-slate-500">· {reason}</span>
    </div>
  );
}

export default function Policy() {
  const { t, r, lang } = useI18n();
  const { data, error, isLoading } = useQuery({ queryKey: ["policy"], queryFn: api.policy, refetchInterval: 15000 });
  const [raw, setRaw] = useState(false);
  if (isLoading) return <PageLoader />;
  if (error || !data) return <ErrorState error={error} />;
  const s = data.summary;
  const changed = new Set(s?.changed ?? []);
  const has = (prefix: string) => [...changed].some((c) => c === prefix || c.startsWith(prefix + "."));
  const loc = (x: Localized) => (lang === "fr" ? x.fr : x.en) || x.en;

  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data.raw, null, 2)], { type: "application/json" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "effective-policy.json" });
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <PageHeader title={t("pol.title")} description={t("pol.description")} />

      <div className="mb-6 space-y-3">
        {data.problems.length === 0
          ? <Alert tone="info" title={t("pol.ok.title")} icon={<CheckCircle2 className="size-4" />} />
          : data.problems.map((p) => <Problem key={p.id} p={p} />)}
      </div>

      <div className="mb-6"><Components data={data} /></div>
      <div className="mb-8"><Deployment data={data} /></div>

      {s && (
        <>
          <div className="mb-4">
            <h2 className="text-[15px] font-semibold text-slate-900">{t("pol.sum.title")}</h2>
            <p className="mt-1 text-sm text-slate-500">{t("pol.sum.desc")} {r("pol.readonly")}</p>
          </div>
          <div className="space-y-4">
            <Section icon={<ScanSearch className="size-4" />} title={t("pol.sec.detection")}>
              <Row label={t("pol.types")} changed={has("pii.patterns")}>
                <div className="flex flex-wrap gap-1.5">
                  {s.detection.types.map((x) => (
                    <span key={x.type} title={x.enabled ? undefined : t("pol.type.off")}
                      className={clsx("rounded-md px-1.5 py-0.5 font-mono text-[12px]",
                        !x.enabled ? "bg-slate-50 text-slate-400 line-through"
                          : x.type.startsWith("SECRET_") ? "bg-rose-50 text-rose-700" : "bg-slate-100 text-slate-700",
                        changed.has(`pii.patterns.${x.type}`) && "ring-1 ring-amber-300")}>{x.type}</span>
                  ))}
                </div>
              </Row>
              <Row label={t("pol.ner")} changed={has("pii.presidio")}>
                {s.detection.ner.enabled ? t("pol.ner.on", {
                  entities: s.detection.ner.entities.join(", "), threshold: s.detection.ner.threshold ?? "—",
                  scopes: s.detection.ner.scopes.join(", "),
                }) : t("pol.ner.off")}
              </Row>
              <Row label={t("pol.media")} changed={has("pii.request")}><Chips items={s.detection.blocked_media} /></Row>
              <Row label="" changed={has("pii.allowlist")}>
                <p className="text-slate-500">{t("pol.allowlist", { count: s.detection.allowlist })} · {t("pol.ttl", { hours: s.detection.mapping_ttl_hours })}</p>
              </Row>
            </Section>

            <Section icon={<FileText className="size-4" />} title={t("pol.sec.prompt")}>
              <Row label={t("pol.prompt.block")}><Chips items={s.prompt.block} /></Row>
              <Row label={t("pol.prompt.warn")}><Chips items={s.prompt.warn} /></Row>
            </Section>

            <Section icon={<FileLock2 className="size-4" />} title={t("pol.sec.files")}>
              <Row label={t("pol.paths")}><Chips items={s.guardrails.sensitive_paths} /></Row>
              <Row label={t("pol.pathExceptions")}><Chips items={s.guardrails.sensitive_path_exceptions} /></Row>
              <Row label={t("pol.mediaRead")}><Chips items={s.guardrails.read_media_extensions} /></Row>
              <Row label={t("pol.writeSecret")} changed={has("tool_guard.write_secret_decision")}>
                <DecisionBadge d={s.guardrails.decisions.write_secret_decision} />
              </Row>
            </Section>

            <Section icon={<Terminal className="size-4" />} title={t("pol.sec.commands")}>
              <Row label={t("pol.bashDeny") + " / " + t("pol.bashAsk")}>
                <div className="space-y-1.5">
                  {s.guardrails.shell_rules.map((x, i) => <ShellRuleText key={i} rule={x} reason={loc(x.reason)} />)}
                </div>
              </Row>
              <Row label={t("pol.network")} changed={has("tool_guard.bash_network_pii_decision")}>
                <DecisionBadge d={s.guardrails.decisions.bash_network_pii_decision} />
              </Row>
            </Section>

            <Section icon={<Database className="size-4" />} title={t("pol.sec.sql")}>
              <Row label={t("pol.bashDeny") + " / " + t("pol.bashAsk")}>
                <div className="space-y-1.5">
                  {s.guardrails.sql_rules.map((x, i) => <SqlRuleText key={i} rule={x} reason={loc(x.reason)} />)}
                </div>
              </Row>
              <Row label={t("pol.piiTables")} changed={has("tool_guard.pii_tables") || has("tool_guard.pii_tables_decision")}>
                <div className="flex flex-wrap items-center gap-2">
                  <DecisionBadge d={s.guardrails.decisions.pii_tables_decision} />
                  <Chips items={s.guardrails.pii_tables} />
                </div>
              </Row>
            </Section>

            <Section icon={<Globe className="size-4" />} title={t("pol.sec.web")}>
              <Row label={t("pol.webDomains")} changed={has("tool_guard.web_deny_domains")}>
                <Chips items={s.guardrails.web_deny_domains} />
              </Row>
            </Section>

            <Section icon={<Lock className="size-4" />} title={t("pol.sec.c3")}>
              <Row label={t("pol.c3.folders")}><Chips items={s.guardrails.c3_markers.folders ?? []} /></Row>
              <Row label={t("pol.c3.tags")}><Chips items={s.guardrails.c3_markers.file_tags ?? []} /></Row>
              <Row label=""><p className="text-slate-500">{r("pol.c3.declared")}</p></Row>
            </Section>

            <Section icon={<Cog className="size-4" />} title={t("pol.sec.engine")}>
              <Row label={t("pol.fail")}>
                <Badge tone={s.hooks.fail_mode === "closed" ? "success" : "danger"}>
                  {t(s.hooks.fail_mode === "closed" ? "pol.fail.closed" : "pol.fail.open")}
                </Badge>
              </Row>
              <Row label={t("pol.lang")}><span className="uppercase">{s.hooks.language}</span></Row>
              {s.version && <Row label={t("pol.version")}><span className="font-mono text-[12px]">{s.version}</span></Row>}
            </Section>
          </div>
        </>
      )}

      {data.raw && (
        <Card className="mt-4">
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setRaw((v) => !v)}>{t(raw ? "pol.raw.hide" : "pol.raw.show")}</Button>
            <Button onClick={download}>{t("pol.raw.download")}</Button>
          </div>
          {raw && (
            <pre className="mt-4 max-h-[32rem] overflow-auto rounded-lg bg-slate-950 p-4 text-[12px] leading-relaxed text-slate-200">
              {JSON.stringify(data.raw, null, 2)}
            </pre>
          )}
        </Card>
      )}
    </>
  );
}
