import { createFileRoute, Link } from "@tanstack/react-router";
import { useState } from "react";
import { ExternalLink, Printer, Sparkles } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { AbstentionBadge } from "@/components/soc/abstention";
import {
  EmptyState,
  ErrorState,
  KeyValue,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
  SourceBadge,
  StatusBadge,
} from "@/components/soc/primitives";
import {
  useIncident,
  useIncidentAlerts,
  useIncidentCorrelation,
  useIncidentExplanation,
  useIncidentFeedback,
  useIncidentMitre,
  useIncidents,
} from "@/lib/sentineliq/hooks";
import {
  formatDateTimeWithZone,
  formatDuration,
  formatMitreRuleScore,
  formatTime,
  severityMeta,
  valueOrUnavailable,
} from "@/lib/sentineliq/display";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/reports")({
  validateSearch: (search: Record<string, unknown>): { incidentId?: string } =>
    typeof search["incidentId"] === "string" && search["incidentId"].trim().length > 0
      ? { incidentId: search["incidentId"] }
      : {},
  head: () => ({
    meta: [
      { title: "Incident Reports — SentinelIQ" },
      {
        name: "description",
        content: "Clean printable incident report preview with alerts, priority assessment, SHAP explanation, MITRE mappings, AI summary and analyst notes.",
      },
      { property: "og:title", content: "Incident Reports — SentinelIQ" },
      {
        property: "og:description",
        content: "Printable incident report assembled strictly from SentinelIQ backend data.",
      },
    ],
  }),
  component: ReportsPage,
});

function ReportsPage() {
  const { incidentId: initialId } = Route.useSearch();
  const listQuery = useIncidents();
  const incidents = listQuery.data?.data ?? [];
  const [selected, setSelected] = useState<string>(initialId ?? "");

  const id = selected || initialId || incidents[0]?.id || "";
  // Fetch full incident detail so analyst notes from GET /api/incidents/{id} are included.
  const detailQuery = useIncident(id);
  const alertsQuery = useIncidentAlerts(id);
  const explanationQuery = useIncidentExplanation(id);
  const mitreQuery = useIncidentMitre(id);
  const correlationQuery = useIncidentCorrelation(id);
  const feedbackQuery = useIncidentFeedback(id);

  const incident = detailQuery.data?.data ?? incidents.find((i) => i.id === id) ?? null;
  const alerts = alertsQuery.data?.data ?? [];
  const explanation = explanationQuery.data?.data ?? null;
  const mitre = mitreQuery.data?.data ?? [];
  const correlation = correlationQuery.data?.data ?? null;
  const feedback = feedbackQuery.data?.data ?? [];

  const maxShap = explanation && explanation.shap_values.length > 0
    ? Math.max(...explanation.shap_values.map((s) => Math.abs(s.contribution)), 0.001)
    : 1;

  return (
    <div className="space-y-4">
      <div className="print-hide space-y-4">
        <PageHeader
          eyebrow="Reporting"
          title="Incident Reports"
          description="Structured single-page preview for handover, review, or PDF export via browser print."
          actions={
            <div className="flex items-center gap-2">
              <SourceBadge source={listQuery.data?.source} error={listQuery.data?.error} />
              <Button
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 text-xs"
                disabled={!incident}
                onClick={() => window.print()}
              >
                <Printer className="size-3.5" aria-hidden /> Print / Save PDF
              </Button>
            </div>
          }
        />

        <Panel bodyClassName="p-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Select value={id} onValueChange={setSelected}>
              <SelectTrigger className="h-9 w-full max-w-lg text-xs" aria-label="Select incident for report">
                <SelectValue placeholder="Select an incident…" />
              </SelectTrigger>
              <SelectContent>
                {incidents.map((i) => (
                  <SelectItem key={i.id} value={i.id}>
                    #{i.id} — {i.title} ({i.severity.toUpperCase()})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {incident && (
              <Link
                to="/incidents/$incidentId"
                params={{ incidentId: incident.id }}
                className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
              >
                Open investigation workspace <ExternalLink className="size-3" aria-hidden />
              </Link>
            )}
          </div>
        </Panel>
      </div>

      {listQuery.isLoading ? (
        <LoadingState label="Loading incident list…" />
      ) : listQuery.data?.error ? (
        <ErrorState
          title="Unable to load incidents for reporting"
          detail={listQuery.data.error}
          onRetry={() => void listQuery.refetch()}
        />
      ) : !incident ? (
        <EmptyState title="No incident selected" description="Select a correlated incident above to generate a printable report preview." />
      ) : (
        <article className="panel space-y-6 p-6">
          {/* Report header */}
          <header className="border-b border-border pb-4">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <p className="label-caps">SentinelIQ Incident Report · {listQuery.data?.source === "live" ? "Live Backend Data" : "Demo Dataset"}</p>
                <h2 className="mt-1 text-xl font-semibold text-foreground">
                  INC #{incident.id} — {incident.title}
                </h2>
                <p className="mt-1 text-xs text-muted-foreground">
                  {incident.alert_count} correlated Wazuh alert{incident.alert_count === 1 ? "" : "s"} on{" "}
                  <span className="font-mono text-foreground">{incident.host}</span> · Window{" "}
                  <span className="font-mono">{formatDuration(incident.first_seen, incident.last_seen)}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={incident.severity} />
                <StatusBadge status={incident.status} />
              </div>
            </div>

            <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <KeyValue label="First seen" value={formatDateTimeWithZone(incident.first_seen)} mono />
              <KeyValue label="Last seen" value={formatDateTimeWithZone(incident.last_seen)} mono />
              <KeyValue label="Affected host" value={valueOrUnavailable(incident.host)} mono />
              <KeyValue label="Source IP" value={valueOrUnavailable(incident.source_ip)} mono />
              <KeyValue label="Assigned analyst" value={incident.assigned_analyst ?? "Unassigned"} />
              <KeyValue label="Investigation status" value={<StatusBadge status={incident.status} />} />
              <KeyValue label="Priority score" value={`${incident.priority_score} / 100`} mono />
              <KeyValue label="Correlation group" value={valueOrUnavailable(correlation?.id ?? incident.correlation_group)} mono />
            </div>
          </header>

          {/* Incident summary (factual + AI separated) */}
          <section className="space-y-3">
            <h3 className="text-sm font-semibold text-foreground">1. Incident summary</h3>
            <p className="text-sm leading-relaxed text-muted-foreground">
              {incident.alert_count} Wazuh alerts from host <span className="font-mono text-foreground">{incident.host}</span>{" "}
              occurred between <span className="font-mono text-foreground">{formatDateTimeWithZone(incident.first_seen)}</span> and{" "}
              <span className="font-mono text-foreground">{formatDateTimeWithZone(incident.last_seen)}</span>{" "}
              ({formatDuration(incident.first_seen, incident.last_seen)} span). Source IP:{" "}
              <span className="font-mono text-foreground">{valueOrUnavailable(incident.source_ip)}</span>.
            </p>
            <div className="rounded-sm border border-border bg-surface/50 p-3">
              <div className="mb-1.5 flex flex-wrap items-center gap-2">
                <Sparkles className="size-3.5 text-primary" aria-hidden />
                <span className="rounded-sm border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-primary">
                  AI-GENERATED
                </span>
                {incident.summary && (
                  <span className="text-[11px] text-muted-foreground">
                    {incident.summary.provider} / {incident.summary.model}
                  </span>
                )}
              </div>
              <p className="whitespace-pre-line text-sm leading-relaxed text-foreground">
                {incident.summary?.text ?? "No AI-generated summary stored for this incident."}
              </p>
            </div>
          </section>

          {/* Priority assessment & uncertainty */}
          <section className="space-y-3 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-foreground">2. Priority assessment & uncertainty</h3>
            <div className="grid gap-4 sm:grid-cols-3">
              <KeyValue label="SentinelIQ priority score" value={`${incident.priority_score} / 100`} mono />
              <KeyValue
                label="Wazuh alert severity"
                value={<span className={severityMeta[incident.severity].text}>{severityMeta[incident.severity].label}</span>}
              />
              <KeyValue label="Conformal prediction" value={<AbstentionBadge incident={incident} compact />} />
            </div>
            <p className="text-[11px] text-muted-foreground">
              Wazuh alert severity reflects individual rule severity; SentinelIQ priority score is computed by XGBoost over correlated incident features.
            </p>
          </section>

          {/* Alert details */}
          <section className="space-y-2 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-foreground">3. Related alert details ({alerts.length})</h3>
            {alertsQuery.isLoading ? (
              <LoadingState label="Loading alerts…" className="min-h-16 py-2" />
            ) : alerts.length === 0 ? (
              <p className="text-xs text-muted-foreground">No alerts returned for this incident.</p>
            ) : (
              <div className="overflow-x-auto rounded-sm border border-border">
                <table className="w-full min-w-[680px] text-left text-xs">
                  <thead className="border-b border-border bg-surface">
                    <tr className="label-caps">
                      <th className="px-3 py-1.5 font-medium">Time (IST)</th>
                      <th className="px-2 py-1.5 font-medium">Alert ID</th>
                      <th className="px-2 py-1.5 font-medium">Rule</th>
                      <th className="px-2 py-1.5 font-medium">Severity</th>
                      <th className="px-2 py-1.5 font-medium">Description</th>
                      <th className="px-2 py-1.5 font-medium">Source IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.id} className="border-b border-border last:border-0">
                        <td className="whitespace-nowrap px-3 py-1.5 font-mono text-muted-foreground">{formatTime(a.timestamp)}</td>
                        <td className="px-2 py-1.5 font-mono text-foreground">#{a.id}</td>
                        <td className="px-2 py-1.5 font-mono text-foreground">{a.rule_id} (L{a.rule_level})</td>
                        <td className="px-2 py-1.5"><SeverityBadge severity={a.severity} /></td>
                        <td className="px-2 py-1.5 text-foreground">{valueOrUnavailable(a.rule_description)}</td>
                        <td className="px-2 py-1.5 font-mono text-muted-foreground">{valueOrUnavailable(a.source_ip)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* SHAP explanation */}
          <section className="space-y-2 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-foreground">4. SHAP explanation</h3>
            {explanationQuery.isLoading ? (
              <LoadingState label="Loading SHAP explanation…" className="min-h-16 py-2" />
            ) : !explanation || explanation.shap_values.length === 0 ? (
              <p className="text-xs text-muted-foreground">No SHAP explanation returned for this incident.</p>
            ) : (
              <div className="space-y-1.5">
                {explanation.shap_values.map((s) => (
                  <div key={s.feature} className="grid grid-cols-[160px_1fr_72px] items-center gap-3 text-xs">
                    <span className="truncate text-muted-foreground">{s.label}</span>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                      <div
                        className={cn("h-full rounded-full", s.contribution >= 0 ? "bg-critical" : "bg-low")}
                        style={{ width: `${Math.round((Math.abs(s.contribution) / maxShap) * 100)}%` }}
                      />
                    </div>
                    <span className={cn("text-right font-mono", s.contribution >= 0 ? "text-critical" : "text-low")}>
                      {s.contribution > 0 ? "+" : ""}
                      {s.contribution.toFixed(3)}
                    </span>
                  </div>
                ))}
                <p className="pt-1 text-[11px] text-muted-foreground">
                  SHAP explains feature contributions to the XGBoost numerical output — it is not proof that an attack occurred.
                </p>
              </div>
            )}
          </section>

          {/* MITRE ATT&CK */}
          <section className="space-y-2 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-foreground">5. MITRE ATT&CK information</h3>
            {mitreQuery.isLoading ? (
              <LoadingState label="Loading MITRE mappings…" className="min-h-16 py-2" />
            ) : mitre.length === 0 ? (
              <p className="text-xs text-muted-foreground">No MITRE ATT&CK mappings returned for this incident.</p>
            ) : (
              <div className="overflow-x-auto rounded-sm border border-border">
                <table className="w-full min-w-[640px] text-left text-xs">
                  <thead className="border-b border-border bg-surface">
                    <tr className="label-caps">
                      <th className="px-3 py-1.5 font-medium">Technique</th>
                      <th className="px-2 py-1.5 font-medium">Name</th>
                      <th className="px-2 py-1.5 font-medium">Tactic</th>
                      <th className="px-2 py-1.5 font-medium">Evidence (observed)</th>
                      <th className="px-2 py-1.5 font-medium">Method</th>
                      <th className="px-2 py-1.5 text-right font-medium">Rule weight</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mitre.map((t) => (
                      <tr key={t.technique_id} className="border-b border-border last:border-0">
                        <td className="px-3 py-1.5 font-mono text-primary">{t.technique_id}</td>
                        <td className="px-2 py-1.5 text-foreground">{t.name}</td>
                        <td className="px-2 py-1.5 text-muted-foreground">{valueOrUnavailable(t.tactic)}</td>
                        <td className="px-2 py-1.5 text-foreground">{valueOrUnavailable(t.evidence)}</td>
                        <td className="px-2 py-1.5 text-muted-foreground">Rule-based match</td>
                        <td className="px-2 py-1.5 text-right font-mono text-muted-foreground">
                          {formatMitreRuleScore(t.confidence) ?? "Not available"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Correlation reasoning */}
          <section className="space-y-1.5 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-foreground">6. Correlation rationale</h3>
            {correlation ? (
              <ul className="space-y-1 text-xs text-muted-foreground">
                {correlation.reasons.map((r) => (
                  <li key={r.label}>
                    <span className="font-medium text-foreground">{r.label}:</span> {r.detail}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-muted-foreground">No correlation rationale returned for this incident.</p>
            )}
          </section>

          {/* Analyst notes & feedback */}
          <section className="grid gap-4 border-t border-border pt-4 md:grid-cols-2">
            <div>
              <h3 className="mb-1.5 text-sm font-semibold text-foreground">7. Analyst notes ({incident.notes.length})</h3>
              {detailQuery.isLoading ? (
                <LoadingState label="Loading notes…" className="min-h-12 py-2" />
              ) : incident.notes.length === 0 ? (
                <p className="text-xs text-muted-foreground">No investigation notes recorded.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {incident.notes.map((n) => (
                    <li key={n.id} className="rounded-sm border border-border bg-surface/50 p-2">
                      <p className="font-mono text-[11px] text-muted-foreground">
                        {n.author} · {formatDateTimeWithZone(n.created_at)}
                      </p>
                      <p className="mt-0.5 text-foreground">{n.body}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="mb-1.5 text-sm font-semibold text-foreground">8. Analyst feedback ({feedback.length})</h3>
              {feedbackQuery.isLoading ? (
                <LoadingState label="Loading feedback…" className="min-h-12 py-2" />
              ) : feedback.length === 0 ? (
                <p className="text-xs text-muted-foreground">No feedback recorded.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {feedback.map((f, idx) => (
                    <li key={f.id ?? idx} className="rounded-sm border border-border bg-surface/50 p-2">
                      <p className="font-mono text-[11px] text-muted-foreground">
                        <span className={f.action === "confirmed" ? "font-semibold text-critical" : "font-semibold text-foreground"}>
                          {f.action === "confirmed" ? "True positive" : "False positive"}
                        </span>{" "}
                        · {f.analyst}
                        {f.created_at ? ` · ${formatDateTimeWithZone(f.created_at)}` : ""}
                      </p>
                      {f.comment && <p className="mt-0.5 text-foreground">{f.comment}</p>}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        </article>
      )}
    </div>
  );
}
