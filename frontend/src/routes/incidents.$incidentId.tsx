import { createFileRoute, Link, useParams } from "@tanstack/react-router";
import { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Brain,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileText,
  Info,
  Network,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserPlus,
} from "lucide-react";
import { Bar, BarChart, Cell, ReferenceLine, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { toast } from "sonner";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { AbstentionBadge } from "@/components/soc/abstention";
import { Entity } from "@/components/soc/entity";
import { FeedbackPanel } from "@/components/soc/feedback-panel";
import { JsonViewer } from "@/components/soc/json-viewer";
import {
  EmptyState,
  ErrorState,
  KeyValue,
  LoadingState,
  Panel,
  ScoreMeter,
  SeverityBadge,
  SourceBadge,
  StatusBadge,
} from "@/components/soc/primitives";
import {
  useIncident,
  useIncidentActions,
  useIncidentAlerts,
  useIncidentCorrelation,
  useIncidentExplanation,
  useIncidentMitre,
} from "@/lib/sentineliq/hooks";
import {
  INCIDENT_STATUSES,
  eventTypeLabel,
  formatDateTimeWithZone,
  formatDuration,
  formatMitreRuleScore,
  formatTime,
  formatTimeGap,
  severityMeta,
  statusMeta,
  valueOrUnavailable,
} from "@/lib/sentineliq/display";
import type { IncidentStatus } from "@/lib/sentineliq/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/incidents/$incidentId")({
  head: () => ({
    meta: [
      { title: "Incident Investigation — SentinelIQ" },
      {
        name: "description",
        content:
          "SOC investigation workspace: correlated alerts, priority assessment, SHAP contributions, conformal uncertainty, MITRE context, AI summary and analyst actions.",
      },
      { property: "og:title", content: "Incident Investigation — SentinelIQ" },
      {
        property: "og:description",
        content: "Correlated alerts, explainable priority assessment and MITRE context for a single SOC incident.",
      },
    ],
  }),
  component: InvestigationPage,
});

const CONFIRM_STATUSES: ReadonlySet<IncidentStatus> = new Set(["escalated", "false_positive", "closed"]);

function InvestigationPage() {
  const { incidentId } = useParams({ from: "/incidents/$incidentId" });
  const incidentQuery = useIncident(incidentId);
  const alertsQuery = useIncidentAlerts(incidentId);
  const explanationQuery = useIncidentExplanation(incidentId);
  const mitreQuery = useIncidentMitre(incidentId);
  const correlationQuery = useIncidentCorrelation(incidentId);
  const actions = useIncidentActions(incidentId);

  const [note, setNote] = useState("");
  const [assignee, setAssignee] = useState("");
  const [expandedAlerts, setExpandedAlerts] = useState<Set<string>>(new Set());
  const [pendingStatus, setPendingStatus] = useState<IncidentStatus | null>(null);

  const incident = incidentQuery.data?.data ?? null;
  const alerts = alertsQuery.data?.data ?? [];
  const explanation = explanationQuery.data?.data ?? null;
  const mitre = mitreQuery.data?.data ?? [];
  const correlation = correlationQuery.data?.data ?? null;

  const toggleAlert = (id: string) =>
    setExpandedAlerts((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  if (incidentQuery.isLoading) {
    return <LoadingState label={`Loading incident #${incidentId}…`} className="min-h-64" />;
  }

  if (incidentQuery.data?.error) {
    return (
      <div className="space-y-4">
        <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3.5" aria-hidden /> Back to incident queue
        </Link>
        <ErrorState
          title={`Unable to load incident #${incidentId}`}
          detail={incidentQuery.data.error}
          onRetry={() => void incidentQuery.refetch()}
        />
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="space-y-4">
        <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3.5" aria-hidden /> Back to incident queue
        </Link>
        <EmptyState
          title={`Incident #${incidentId} not found`}
          description="No matching incident was returned by the current data source. It may have been merged during deduplication or removed."
        />
      </div>
    );
  }

  const executeStatusChange = (status: IncidentStatus) => {
    actions.setStatus.mutate(status, {
      onSuccess: (res) => {
        if (res.error) {
          toast.error(`Failed to update status: ${res.error}`);
          return;
        }
        toast.success(`Status updated to ${statusMeta[status].label}`);
        setPendingStatus(null);
      },
      onError: (err) => toast.error(`Status change failed: ${err instanceof Error ? err.message : "error"}`),
    });
  };

  const requestStatusChange = (status: IncidentStatus) => {
    if (status === incident.status) return;
    if (CONFIRM_STATUSES.has(status)) {
      setPendingStatus(status);
      return;
    }
    executeStatusChange(status);
  };

  const generateSummary = () => {
    toast.info("Requesting AI-generated summary via Ollama…");
    actions.regenerateSummary.mutate(undefined, {
      onSuccess: (res) => {
        if (res.error) {
          toast.error(`Summary generation failed: ${res.error}`);
          return;
        }
        toast.success("AI summary updated");
      },
      onError: (err) => toast.error(`Summary generation failed: ${err instanceof Error ? err.message : "error"}`),
    });
  };

  const predictedClass = incident.ml_prediction ?? explanation?.prediction ?? null;
  const maxRuleLevel = alerts.length > 0 ? Math.max(...alerts.map((a) => a.rule_level)) : null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-3.5" aria-hidden /> Incident queue
        </Link>
        <Button asChild variant="outline" size="sm" className="h-7 gap-1.5 text-xs">
          <Link to="/reports" search={{ incidentId: incident.id }}>
            <FileText className="size-3.5" aria-hidden /> Open printable report
          </Link>
        </Button>
      </div>

      {/* A. Incident header */}
      <section className="panel p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-semibold text-primary">INC #{incident.id}</span>
              <SeverityBadge severity={incident.severity} />
              <StatusBadge status={incident.status} />
              <SourceBadge source={incidentQuery.data?.source} error={incidentQuery.data?.error} />
            </div>
            <h1 className="mt-2 text-xl font-semibold text-foreground">{incident.title}</h1>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <KeyValue label="Hostname" value={<Entity value={incident.host} kind="host" />} />
              <KeyValue label="Incident status" value={statusMeta[incident.status].label} />
              <KeyValue label="First seen (created window)" value={formatDateTimeWithZone(incident.first_seen)} mono />
              <KeyValue label="Assigned analyst" value={incident.assigned_analyst ?? "Unassigned"} />
            </div>
          </div>
          <div className="w-full space-y-2.5 sm:max-w-64">
            <ScoreMeter score={incident.priority_score} severity={incident.severity} />
            <div className="pt-0.5">
              <AbstentionBadge incident={incident} compact />
            </div>
          </div>
        </div>
      </section>

      {/* B. Incident summary (factual metadata, distinct from AI-generated text) */}
      <Panel
        title="Incident summary"
        subtitle="Factual overview derived strictly from correlated Wazuh alert metadata — no AI generation."
      >
        <p className="text-sm leading-relaxed text-foreground">
          SentinelIQ grouped <span className="font-mono font-semibold">{incident.alert_count}</span> Wazuh alert
          {incident.alert_count === 1 ? "" : "s"} on host <span className="font-mono font-semibold">{valueOrUnavailable(incident.host)}</span>{" "}
          spanning <span className="font-mono">{formatDuration(incident.first_seen, incident.last_seen)}</span>{" "}
          ({formatDateTimeWithZone(incident.first_seen)} → {formatDateTimeWithZone(incident.last_seen)}).
        </p>
        <div className="mt-3 grid gap-4 border-t border-border pt-3 sm:grid-cols-2 lg:grid-cols-4">
          <KeyValue label="Correlated alerts" value={`${incident.alert_count} alerts`} mono />
          <KeyValue
            label="Time range"
            value={`${formatTime(incident.first_seen)} → ${formatTime(incident.last_seen)} IST`}
            mono
          />
          <KeyValue label="Source IP" value={valueOrUnavailable(incident.source_ip)} mono />
          <KeyValue
            label="Max Wazuh rule level"
            value={maxRuleLevel != null ? `Level ${maxRuleLevel} (${severityMeta[incident.severity].label})` : "Not available"}
            mono
          />
        </div>
      </Panel>

      {/* C. Priority assessment & F. Uncertainty assessment */}
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title={
            <span className="flex items-center gap-2">
              <Brain className="size-4 text-primary" aria-hidden /> Priority assessment
            </span>
          }
          subtitle="Numerical triage score from XGBoost regressor vs. Wazuh alert severity."
          className="xl:col-span-2"
          actions={<SourceBadge source={explanationQuery.data?.source} />}
        >
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-sm border border-border bg-surface/60 p-3">
              <p className="label-caps">SentinelIQ priority score</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-foreground">
                {incident.priority_score}
                <span className="text-sm font-normal text-muted-foreground"> / 100</span>
              </p>
              <p className="mt-1 text-[11px] text-muted-foreground">XGBoost regression output</p>
            </div>
            <div className="rounded-sm border border-border bg-surface/60 p-3">
              <p className="label-caps">Priority class</p>
              <div className="mt-2">
                {predictedClass ? (
                  <SeverityBadge severity={predictedClass} />
                ) : (
                  <span className="text-xs text-muted-foreground">Not available</span>
                )}
              </div>
              <p className="mt-1.5 text-[11px] text-muted-foreground">
                {incident.ml_prediction ? "Classifier prediction" : explanation?.prediction ? "Derived from incident severity" : "Awaiting model output"}
              </p>
            </div>
            <div className="rounded-sm border border-border bg-surface/60 p-3">
              <p className="label-caps">Wazuh alert severity</p>
              <div className="mt-2">
                <SeverityBadge severity={incident.severity} />
              </div>
              <p className="mt-1.5 text-[11px] text-muted-foreground">
                {maxRuleLevel != null ? `Highest Wazuh rule level: ${maxRuleLevel}` : "From Wazuh rule metadata"}
              </p>
            </div>
          </div>

          <div className="mt-3 flex items-start gap-2 rounded-sm border border-border bg-surface/40 px-3 py-2 text-[11px] text-muted-foreground">
            <Info className="mt-0.5 size-3.5 shrink-0 text-primary" aria-hidden />
            <p>
              <strong className="font-medium text-foreground">Wazuh severity vs. SentinelIQ priority:</strong> Wazuh assigns
              static rule severity based on individual log rules. SentinelIQ computes a 0–100 incident priority score from
              correlated behavioral features (alert count, rule diversity, severity, distinct IPs, and time span) to help
              analysts order the queue.
            </p>
          </div>
        </Panel>

        {/* F. Uncertainty assessment */}
        <Panel
          title={
            <span className="flex items-center gap-2">
              {incident.ai_abstained ? (
                <AlertTriangle className="size-4 text-medium" aria-hidden />
              ) : (
                <ShieldCheck className="size-4 text-ok" aria-hidden />
              )}
              Uncertainty assessment
            </span>
          }
          subtitle="Conformal prediction abstention check"
        >
          {incident.ai_abstained === undefined || incident.ai_abstained === null ? (
            <EmptyState
              title="Conformal result unavailable"
              description="No abstention or prediction-set output was returned for this incident."
            />
          ) : incident.ai_abstained ? (
            <div className="space-y-3">
              <div className="rounded-sm border border-medium/40 bg-medium-soft p-3 text-xs">
                <p className="font-semibold text-medium">Abstained — Human review required</p>
                <p className="mt-1 text-muted-foreground">
                  The conformal classifier could not narrow this incident to a single severity label at its target
                  coverage level.
                </p>
              </div>
              <div className="rounded-sm border border-border bg-surface/60 p-3">
                <p className="label-caps">Prediction set</p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {(incident.prediction_set ?? "")
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean)
                    .map((label) => (
                      <span
                        key={label}
                        className="rounded-sm border border-border-strong bg-background px-2 py-0.5 font-mono text-xs text-foreground"
                      >
                        {label}
                      </span>
                    ))}
                  {!incident.prediction_set && <span className="text-xs text-muted-foreground">Not available</span>}
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="rounded-sm border border-ok/40 bg-ok-soft p-3 text-xs">
                <p className="font-semibold text-ok">Singleton prediction set</p>
                <p className="mt-1 text-muted-foreground">
                  The conformal classifier returned a single label without abstaining. Analyst verification is still recommended.
                </p>
              </div>
              <div className="rounded-sm border border-border bg-surface/60 p-3">
                <p className="label-caps">Prediction set</p>
                <p className="mt-1 font-mono text-sm font-semibold text-foreground">
                  {valueOrUnavailable(incident.prediction_set)}
                </p>
              </div>
            </div>
          )}
          <p className="mt-3 text-[11px] text-muted-foreground">
            Prediction sets represent candidate classes from conformal calibration — no uncalibrated confidence percentage is invented here.
          </p>
        </Panel>
      </div>

      {/* D. Correlated alerts + correlation reasoning */}
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title="Correlated alerts"
          subtitle={`${alerts.length} original Wazuh alert${alerts.length === 1 ? "" : "s"} linked to this incident — click an alert to inspect raw evidence`}
          className="xl:col-span-2"
          actions={
            alerts.length > 0 ? (
              <div className="flex items-center gap-1.5">
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 text-[11px]"
                  onClick={() => setExpandedAlerts(new Set(alerts.map((a) => a.id)))}
                >
                  Expand all
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 text-[11px]"
                  onClick={() => setExpandedAlerts(new Set())}
                >
                  Collapse all
                </Button>
              </div>
            ) : undefined
          }
          bodyClassName="p-0"
        >
          {alertsQuery.isLoading ? (
            <div className="p-4">
              <LoadingState label="Loading correlated alerts…" />
            </div>
          ) : alertsQuery.data?.error ? (
            <div className="p-4">
              <ErrorState
                title="Unable to load correlated alerts"
                detail={alertsQuery.data.error}
                onRetry={() => void alertsQuery.refetch()}
              />
            </div>
          ) : alerts.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No alerts returned for this incident" />
            </div>
          ) : (
            <ol className="divide-y divide-border">
              {alerts.map((a, i) => {
                const isOpen = expandedAlerts.has(a.id);
                const prev = i > 0 ? alerts[i - 1] : null;
                return (
                  <li key={a.id} className={cn("transition-colors", isOpen && "bg-surface/60")}>
                    <button
                      type="button"
                      onClick={() => toggleAlert(a.id)}
                      aria-expanded={isOpen}
                      className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-accent/35"
                    >
                      <div className="flex flex-col items-center pt-1">
                        <span className={cn("size-2 rounded-full", severityMeta[a.severity].bar)} aria-hidden />
                        {i < alerts.length - 1 && <span className="mt-1 h-5 w-px bg-border" aria-hidden />}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] font-medium text-foreground">
                            {formatTime(a.timestamp)} IST
                          </span>
                          {prev && (
                            <span className="rounded-sm border border-border bg-background px-1 py-0.2 font-mono text-[10px] text-muted-foreground">
                              {formatTimeGap(prev.timestamp, a.timestamp)}
                            </span>
                          )}
                          <SeverityBadge severity={a.severity} />
                          <span className="font-mono text-[11px] text-primary">rule {valueOrUnavailable(a.rule_id)}</span>
                          <span className="font-mono text-[11px] text-muted-foreground">level {a.rule_level}</span>
                        </div>
                        <p className="mt-1 text-[13px] text-foreground">{valueOrUnavailable(a.rule_description)}</p>
                        <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                          Alert #{a.id} · Host {valueOrUnavailable(a.host)} · Source {valueOrUnavailable(a.source_ip)}
                          {a.username ? ` · User ${a.username}` : ""}
                        </p>
                      </div>
                      <span className="mt-1 text-muted-foreground">
                        {isOpen ? <ChevronUp className="size-4" aria-hidden /> : <ChevronDown className="size-4" aria-hidden />}
                      </span>
                    </button>
                    {isOpen && (
                      <div className="space-y-2.5 border-t border-border/70 px-4 pb-3 pt-2.5">
                        <div className="grid gap-3 rounded-sm border border-border bg-card/70 p-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                          <div>
                            <p className="label-caps">Timestamp</p>
                            <p className="mt-0.5 font-mono text-foreground">{formatDateTimeWithZone(a.timestamp)}</p>
                          </div>
                          <div>
                            <p className="label-caps">Event type</p>
                            <p className="mt-0.5 text-foreground">{eventTypeLabel(a.event_type)}</p>
                          </div>
                          <div>
                            <p className="label-caps">Destination IP</p>
                            <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.destination_ip)}</p>
                          </div>
                          <div>
                            <p className="label-caps">Username / Actor</p>
                            <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.username)}</p>
                          </div>
                        </div>
                        <JsonViewer data={a.raw} label="Raw Wazuh alert JSON" />
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          )}
        </Panel>

        <Panel
          title={
            <span className="flex items-center gap-2">
              <Network className="size-4 text-primary" aria-hidden /> Correlation context
            </span>
          }
          subtitle={
            correlation
              ? `Group ${correlation.id} · ${correlation.window_minutes}-minute host window`
              : "Same-host 5-minute correlation rule"
          }
        >
          {correlationQuery.isLoading ? (
            <LoadingState label="Loading correlation…" />
          ) : !correlation ? (
            <EmptyState
              title="No correlation detail returned"
              description="The backend did not return grouping metadata for this incident."
            />
          ) : (
            <div className="space-y-3">
              <ul className="space-y-1.5">
                {correlation.reasons.map((r) => (
                  <li key={r.label} className="rounded-sm border border-border bg-surface px-2.5 py-2 text-xs">
                    <p className="font-medium text-foreground">{r.label}</p>
                    <p className="mt-0.5 text-[11px] text-muted-foreground">{r.detail}</p>
                  </li>
                ))}
              </ul>
              {correlation.chain.length > 0 && (
                <div className="border-t border-border pt-3">
                  <p className="label-caps mb-1.5">Early sequence preview</p>
                  <ol className="space-y-1.5">
                    {correlation.chain.map((step, i) => (
                      <li key={`${step.stage}-${i}`} className="flex items-start gap-2 text-xs">
                        <span className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                          {String(i + 1).padStart(2, "0")}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-foreground">{step.stage}</p>
                          <p className="font-mono text-[11px] text-muted-foreground">
                            {formatTime(step.at)} IST
                            {step.alert_ids.length ? ` · alert #${step.alert_ids.join(", #")}` : ""}
                          </p>
                        </div>
                      </li>
                    ))}
                  </ol>
                </div>
              )}
              <Link to="/correlations" className="inline-block text-xs text-primary hover:underline">
                Open full Correlations view →
              </Link>
            </div>
          )}
        </Panel>
      </div>

      {/* E. SHAP explanation */}
      <Panel
        title="SHAP explanation"
        subtitle="Feature contributions to the XGBoost numerical priority score. SHAP explains model output — it is not proof that an attack occurred."
        actions={<SourceBadge source={explanationQuery.data?.source} />}
      >
        {explanationQuery.isLoading ? (
          <LoadingState label="Loading SHAP values…" />
        ) : explanationQuery.data?.error ? (
          <ErrorState
            title="Unable to load SHAP explanation"
            detail={explanationQuery.data.error}
            onRetry={() => void explanationQuery.refetch()}
          />
        ) : !explanation || explanation.shap_values.length === 0 ? (
          <EmptyState
            title="No SHAP explanation returned"
            description="Run the backend explain endpoint or wait for the next sync cycle to compute feature contributions."
          />
        ) : (
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <div className="mb-2 flex flex-wrap items-center gap-4 text-[11px] text-muted-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <span className="size-2.5 rounded-sm bg-critical" aria-hidden /> Pushes priority higher (+)
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="size-2.5 rounded-sm bg-low" aria-hidden /> Pulls priority lower (−)
                </span>
              </div>
              <ResponsiveContainer width="100%" height={Math.max(200, explanation.shap_values.length * 36)}>
                <BarChart data={explanation.shap_values} layout="vertical" margin={{ left: 8, right: 24 }}>
                  <XAxis type="number" stroke="var(--muted-foreground)" fontSize={11} tickLine={false} axisLine={{ stroke: "var(--border)" }} />
                  <YAxis type="category" dataKey="label" width={150} stroke="var(--muted-foreground)" fontSize={11} tickLine={false} axisLine={false} />
                  <ReferenceLine x={0} stroke="var(--border-strong)" />
                  <RTooltip
                    contentStyle={{
                      background: "var(--popover)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: 6,
                      fontSize: 12,
                      color: "var(--popover-foreground)",
                    }}
                    formatter={(v: number) => [`${v > 0 ? "+" : ""}${v.toFixed(3)}`, "SHAP contribution"]}
                  />
                  <Bar dataKey="contribution" barSize={18} radius={[0, 3, 3, 0]}>
                    {explanation.shap_values.map((s) => (
                      <Cell key={s.feature} fill={s.contribution >= 0 ? "var(--critical)" : "var(--low)"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="space-y-2.5">
              <KeyValue label="Model" value={`${explanation.model}${explanation.model_version ? ` · ${explanation.model_version}` : ""}`} mono />
              {explanation.base_value != null && (
                <KeyValue label="Base value" value={explanation.base_value.toFixed(3)} mono />
              )}
              <div className="border-t border-border pt-2">
                <p className="label-caps mb-1.5">Contribution breakdown</p>
                <ul className="space-y-1.5">
                  {explanation.shap_values.map((s) => (
                    <li key={s.feature} className="flex items-center justify-between gap-2 text-xs">
                      <span className="truncate text-foreground">{s.label}</span>
                      <span className={cn("font-mono font-medium", s.contribution >= 0 ? "text-critical" : "text-low")}>
                        {s.contribution > 0 ? "+" : ""}
                        {s.contribution.toFixed(3)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
              <p className="rounded-sm border border-border bg-surface px-2.5 py-2 text-[11px] leading-snug text-muted-foreground">
                SHAP describes how each feature shifted the XGBoost numerical output relative to the training baseline. It
                does not confirm malicious intent or prove that an attack occurred.
              </p>
            </div>
          </div>
        )}
      </Panel>

      {/* G. MITRE ATT&CK context */}
      <Panel
        title={
          <span className="flex items-center gap-2">
            <ShieldAlert className="size-4 text-primary" aria-hidden /> MITRE ATT&CK context
          </span>
        }
        subtitle="Clear separation between observed Wazuh alert evidence and inferred rule-based technique mapping."
        actions={
          <Link to="/mitre" className="text-xs text-primary hover:underline">
            Explore MITRE view
          </Link>
        }
        bodyClassName="p-0"
      >
        {mitreQuery.isLoading ? (
          <div className="p-4">
            <LoadingState label="Loading MITRE mappings…" />
          </div>
        ) : mitreQuery.data?.error ? (
          <div className="p-4">
            <ErrorState
              title="Unable to load MITRE mappings"
              detail={mitreQuery.data.error}
              onRetry={() => void mitreQuery.refetch()}
            />
          </div>
        ) : mitre.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No MITRE ATT&CK mappings returned"
              description="None of the backend rule patterns matched the alert descriptions for this incident."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[13px]">
              <thead className="border-b border-border bg-surface">
                <tr className="label-caps">
                  <th className="px-4 py-2 font-medium">Technique ID</th>
                  <th className="px-3 py-2 font-medium">Technique name</th>
                  <th className="px-3 py-2 font-medium">Tactic</th>
                  <th className="px-3 py-2 font-medium">Observed alert evidence</th>
                  <th className="px-3 py-2 font-medium">Mapping method (inferred)</th>
                  <th className="px-3 py-2 text-right font-medium">Rule weight</th>
                </tr>
              </thead>
              <tbody>
                {mitre.map((t) => {
                  const ruleScore = formatMitreRuleScore(t.confidence);
                  return (
                    <tr key={t.technique_id} className="border-b border-border last:border-0">
                      <td className="px-4 py-2.5 font-mono text-xs font-medium text-primary">{t.technique_id}</td>
                      <td className="px-3 py-2.5 text-foreground">{t.name}</td>
                      <td className="px-3 py-2.5 text-xs text-muted-foreground">{valueOrUnavailable(t.tactic)}</td>
                      <td className="max-w-72 px-3 py-2.5 text-xs text-foreground">
                        {valueOrUnavailable(t.evidence)}
                      </td>
                      <td className="px-3 py-2.5">
                        <span className="inline-flex rounded-sm border border-border bg-surface px-1.5 py-0.5 text-[11px] text-muted-foreground">
                          Rule-based keyword match
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-xs text-muted-foreground">
                        {ruleScore ?? "Not available"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="border-t border-border bg-surface/50 px-4 py-2 text-[11px] text-muted-foreground">
          Rule weights are static backend heuristic scores (not calibrated probabilities). Quoted text under{" "}
          <span className="font-medium text-foreground">Observed alert evidence</span> comes directly from Wazuh alerts;
          technique IDs and tactics are inferred contextual mappings.
        </div>
      </Panel>

      {/* H. AI-generated investigation summary */}
      <Panel
        title={
          <span className="flex flex-wrap items-center gap-2">
            <Sparkles className="size-4 text-primary" aria-hidden />
            <span>Investigation summary</span>
            <span className="rounded-sm border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-primary">
              AI-GENERATED
            </span>
          </span>
        }
        subtitle={
          incident.summary
            ? `Provider: ${incident.summary.provider} · Model: ${incident.summary.model} · Context timestamp: ${formatDateTimeWithZone(incident.summary.generated_at)}`
            : "Separate from raw Wazuh evidence — generated on demand by local Ollama."
        }
        actions={
          <Button
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 px-2.5 text-xs"
            disabled={actions.regenerateSummary.isPending}
            onClick={generateSummary}
          >
            <Sparkles className="size-3 text-primary" aria-hidden />
            {actions.regenerateSummary.isPending
              ? "Generating…"
              : incident.summary
                ? "Regenerate"
                : "Generate summary"}
          </Button>
        }
      >
        {incident.summary ? (
          <div className="space-y-3">
            <p className="whitespace-pre-line rounded-sm border border-border bg-surface/50 p-3 text-sm leading-relaxed text-foreground">
              {incident.summary.text}
            </p>
            <p className="text-[11px] leading-snug text-muted-foreground">
              This narrative is AI-generated text rewritten from backend context ({incident.summary.model}). It is separate
              from original Wazuh alert evidence and did not determine detection, severity, or priority. Verify dates and
              details against the correlated alerts above (stored summary text may reference UTC timestamps).
            </p>
          </div>
        ) : (
          <EmptyState
            title="AI summary unavailable"
            description="No generated summary is stored for this incident yet. Click Generate summary to request one from Ollama."
            action={
              <Button
                size="sm"
                variant="outline"
                className="h-8 gap-1.5 text-xs"
                disabled={actions.regenerateSummary.isPending}
                onClick={generateSummary}
              >
                <Sparkles className="size-3.5 text-primary" aria-hidden />
                {actions.regenerateSummary.isPending ? "Generating summary…" : "Generate summary"}
              </Button>
            }
          />
        )}
      </Panel>

      {/* I. Analyst actions, feedback & investigation notes */}
      <Panel
        title="Analyst actions"
        subtitle="Human-in-the-loop workflow. No automated containment or attack-blocking actions are performed."
        bodyClassName="p-3"
      >
        <div className="flex flex-wrap items-center gap-2">
          <Select value={incident.status} onValueChange={(v) => requestStatusChange(v as IncidentStatus)}>
            <SelectTrigger className="h-8 w-44 text-xs" aria-label="Incident status">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {INCIDENT_STATUSES.map((s) => (
                <SelectItem key={s} value={s}>{statusMeta[s].label}</SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Button
            variant="outline"
            size="sm"
            className="h-8 gap-1.5 text-xs"
            disabled={incident.status === "triaged" || actions.setStatus.isPending}
            onClick={() => requestStatusChange("triaged")}
          >
            <CheckCircle2 className="size-3.5" aria-hidden /> Mark as reviewed
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            disabled={incident.status === "escalated" || actions.setStatus.isPending}
            onClick={() => requestStatusChange("escalated")}
          >
            Escalate
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            disabled={incident.status === "false_positive" || actions.setStatus.isPending}
            onClick={() => requestStatusChange("false_positive")}
          >
            Mark false positive
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            disabled={incident.status === "closed" || actions.setStatus.isPending}
            onClick={() => requestStatusChange("closed")}
          >
            Close incident
          </Button>

          <div className="ml-auto flex items-center gap-1.5">
            <input
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)}
              placeholder="analyst.id"
              aria-label="Assign analyst ID"
              className="h-8 w-36 rounded-sm border border-input bg-background px-2 text-xs outline-none focus:border-ring"
            />
            <Button
              variant="outline"
              size="sm"
              className="h-8 gap-1.5 text-xs"
              disabled={!assignee.trim() || actions.assign.isPending}
              onClick={() =>
                actions.assign.mutate(assignee.trim(), {
                  onSuccess: (res) => {
                    if (res.error) {
                      toast.error(`Assignment failed: ${res.error}`);
                      return;
                    }
                    toast.success(`Assigned to ${assignee.trim()}`);
                    setAssignee("");
                  },
                })
              }
            >
              <UserPlus className="size-3.5" aria-hidden /> Assign
            </Button>
          </div>
        </div>
      </Panel>

      <div className="grid gap-4 xl:grid-cols-2">
        <FeedbackPanel incidentId={incident.id} />

        <Panel title="Investigation notes" subtitle="Chronological analyst notes attached to this incident">
          <div className="space-y-2">
            {incident.notes.map((n) => (
              <div key={n.id} className="rounded-sm border border-border bg-surface px-3 py-2">
                <p className="font-mono text-[11px] text-muted-foreground">
                  {n.author} · {formatDateTimeWithZone(n.created_at)}
                </p>
                <p className="mt-1 text-[13px] text-foreground">{n.body}</p>
              </div>
            ))}
            {incident.notes.length === 0 && (
              <p className="text-xs text-muted-foreground">No investigation notes recorded yet.</p>
            )}
          </div>
          <div className="mt-3 space-y-2">
            <Textarea
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Add an investigation note…"
              className="min-h-20 text-sm"
            />
            <Button
              size="sm"
              className="h-8 text-xs"
              disabled={!note.trim() || actions.addNote.isPending}
              onClick={() =>
                actions.addNote.mutate(note.trim(), {
                  onSuccess: (res) => {
                    if (res.error) {
                      toast.error(`Note could not be saved: ${res.error}`);
                      return;
                    }
                    setNote("");
                    toast.success("Investigation note saved");
                  },
                })
              }
            >
              {actions.addNote.isPending ? "Saving…" : "Add note"}
            </Button>
          </div>
        </Panel>
      </div>

      {/* Confirmation dialog for consequential analyst status actions */}
      <AlertDialog open={pendingStatus !== null} onOpenChange={(o) => !o && setPendingStatus(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="text-base">
              Confirm status change to {pendingStatus ? statusMeta[pendingStatus].label : ""}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-xs">
              You are changing incident <span className="font-mono text-foreground">#{incident.id}</span> from{" "}
              <span className="font-medium text-foreground">{statusMeta[incident.status].label}</span> to{" "}
              <span className="font-medium text-foreground">{pendingStatus ? statusMeta[pendingStatus].label : ""}</span>.
              This records an analyst workflow decision and triggers no automated host containment.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={actions.setStatus.isPending}
              onClick={() => pendingStatus && executeStatusChange(pendingStatus)}
            >
              {actions.setStatus.isPending ? "Updating…" : "Confirm change"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
