import { createFileRoute } from "@tanstack/react-router";
import { Info } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip as RTooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SourceBadge,
} from "@/components/soc/primitives";
import { KpiCard } from "@/components/soc/kpi-card";
import { useAlerts, useAnalytics, useIncidents } from "@/lib/sentineliq/hooks";
import { severityMeta } from "@/lib/sentineliq/display";

export const Route = createFileRoute("/analytics")({
  head: () => ({
    meta: [
      { title: "Analytics — SentinelIQ" },
      {
        name: "description",
        content: "SOC operational metrics separated from model evaluation metrics. Unavailable figures are shown transparently without fabrication.",
      },
      { property: "og:title", content: "Analytics — SentinelIQ" },
      {
        property: "og:description",
        content: "Operational trends and honest model evaluation status from the SentinelIQ backend.",
      },
    ],
  }),
  component: AnalyticsPage,
});

const axis = {
  stroke: "var(--muted-foreground)",
  fontSize: 11,
  tickLine: false,
  axisLine: { stroke: "var(--border)" },
};

const tip = {
  contentStyle: {
    background: "var(--popover)",
    border: "1px solid var(--border-strong)",
    borderRadius: 6,
    fontSize: 12,
    color: "var(--popover-foreground)",
  },
};

function AnalyticsPage() {
  const analyticsQuery = useAnalytics();
  const incidentsQuery = useIncidents();
  const alertsQuery = useAlerts("all");

  const a = analyticsQuery.data?.data;
  const incidents = incidentsQuery.data?.data ?? [];
  const alerts = alertsQuery.data?.data ?? [];

  const totalAlerts = alertsQuery.data?.error ? null : alerts.length;
  const totalIncidents = incidentsQuery.data?.error ? null : incidents.length;
  const openIncidents = incidentsQuery.data?.error
    ? null
    : incidents.filter((i) => i.status !== "closed" && i.status !== "false_positive").length;
  const closedIncidents = incidentsQuery.data?.error
    ? null
    : incidents.filter((i) => i.status === "closed").length;

  // Abstention rate can be computed truthfully from real incident conformal flags when present.
  const conformalEvaluated = incidents.filter((i) => i.ai_abstained !== null && i.ai_abstained !== undefined);
  const abstainedCount = conformalEvaluated.filter((i) => i.ai_abstained === true).length;
  const liveAbstentionRate =
    conformalEvaluated.length > 0 ? abstainedCount / conformalEvaluated.length : null;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Reporting"
        title="Analytics"
        description="Operational SOC metrics and ML model evaluation metrics are separated below. Figures are displayed only when backed by real API data — nothing is fabricated or extrapolated."
        actions={<SourceBadge source={analyticsQuery.data?.source} error={analyticsQuery.data?.error} />}
      />

      {analyticsQuery.data?.error && (
        <ErrorState
          title="Unable to load analytics endpoint"
          detail={analyticsQuery.data.error}
          onRetry={() => void analyticsQuery.refetch()}
        />
      )}

      {/* Section 1: SOC Operational Metrics */}
      <section className="space-y-3" aria-labelledby="soc-ops-heading">
        <div>
          <p className="label-caps">Section 1</p>
          <h2 id="soc-ops-heading" className="text-base font-semibold text-foreground">
            SOC operational metrics
          </h2>
          <p className="text-xs text-muted-foreground">
            Measured directly from ingested Wazuh alerts, correlated incidents, and analyst workflow statuses.
          </p>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          <KpiCard
            label="Total alerts"
            value={alertsQuery.isLoading ? "…" : (totalAlerts ?? "—")}
            hint="All ingested alerts"
            accent="low"
          />
          <KpiCard
            label="Total incidents"
            value={incidentsQuery.isLoading ? "…" : (totalIncidents ?? "—")}
            hint="Correlated groups"
            accent="neutral"
          />
          <KpiCard
            label="Open incidents"
            value={incidentsQuery.isLoading ? "…" : (openIncidents ?? "—")}
            hint="Active analyst queue"
            accent="medium"
          />
          <KpiCard
            label="Closed incidents"
            value={incidentsQuery.isLoading ? "…" : (closedIncidents ?? "—")}
            hint="Resolved cases"
            accent="ok"
          />
          <KpiCard
            label="Correlation rate"
            value={a?.correlation_rate != null ? `${Math.round(a.correlation_rate * 100)}%` : "—"}
            hint={a?.correlation_rate == null ? "Not available" : "Alerts linked to incidents"}
            accent="ok"
          />
          <KpiCard
            label="Analyst FP rate"
            value={a?.false_positive_rate != null ? `${(a.false_positive_rate * 100).toFixed(1)}%` : "—"}
            hint={a?.false_positive_rate == null ? "Not available" : "Incidents marked false positive"}
            accent="medium"
          />
        </div>

        <div className="grid gap-4 xl:grid-cols-2">
          <Panel title="Alert activity over time" subtitle="Daily ingested Wazuh alert volume (last 7 days)">
            {analyticsQuery.isLoading ? (
              <LoadingState label="Loading alert volume…" />
            ) : !a || a.alerts_per_day.length === 0 ? (
              <EmptyState title="No alert history available" />
            ) : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={a.alerts_per_day}>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="day" {...axis} />
                  <YAxis {...axis} width={32} allowDecimals={false} />
                  <RTooltip {...tip} />
                  <Bar dataKey="alerts" name="Alerts" fill="var(--chart-1)" radius={[3, 3, 0, 0]} barSize={24} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </Panel>

          <Panel title="Incidents per day" subtitle="Correlated incidents created by day (last 7 days)">
            {analyticsQuery.isLoading ? (
              <LoadingState label="Loading incident volume…" />
            ) : !a || a.incidents_per_day.length === 0 ? (
              <EmptyState title="No incident history available" />
            ) : (
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={a.incidents_per_day}>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="day" {...axis} />
                  <YAxis {...axis} width={32} allowDecimals={false} />
                  <RTooltip {...tip} />
                  <Bar dataKey="incidents" name="Incidents" fill="var(--chart-3)" radius={[3, 3, 0, 0]} barSize={24} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </Panel>

          <Panel title="Incident severity distribution" subtitle="Across all correlated incidents">
            {analyticsQuery.isLoading ? (
              <LoadingState label="Loading severity mix…" />
            ) : !a || a.severity_distribution.length === 0 ? (
              <EmptyState title="No severity data available" />
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={a.severity_distribution} layout="vertical" margin={{ right: 16 }}>
                  <CartesianGrid stroke="var(--border)" horizontal={false} />
                  <XAxis type="number" {...axis} allowDecimals={false} />
                  <YAxis type="category" dataKey="severity" {...axis} width={70} />
                  <RTooltip {...tip} />
                  <Bar dataKey="count" name="Incidents" barSize={18} radius={[0, 3, 3, 0]}>
                    {a.severity_distribution.map((d) => (
                      <Cell key={d.severity} fill={severityMeta[d.severity].color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </Panel>

          <Panel title="Analyst triage time" subtitle="Minutes from incident creation to first analyst status change">
            {analyticsQuery.isLoading ? (
              <LoadingState label="Loading triage time…" />
            ) : !a?.triage_time_minutes || a.triage_time_minutes.length === 0 ? (
              <EmptyState
                title="Triage-time series not available"
                description="The backend does not yet return historical triage timestamps for closed incidents (triage_time_minutes is null)."
              />
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <LineChart data={a.triage_time_minutes}>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="day" {...axis} />
                  <YAxis {...axis} width={32} />
                  <RTooltip {...tip} />
                  <Line type="monotone" dataKey="minutes" name="Minutes" stroke="var(--chart-5)" strokeWidth={2} dot={{ r: 3 }} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </Panel>
        </div>
      </section>

      {/* Section 2: Model Evaluation Metrics */}
      <section className="space-y-3 border-t border-border pt-5" aria-labelledby="model-eval-heading">
        <div>
          <p className="label-caps">Section 2</p>
          <h2 id="model-eval-heading" className="text-base font-semibold text-foreground">
            Model evaluation metrics
          </h2>
          <p className="text-xs text-muted-foreground">
            Held-out classification quality and conformal abstention behavior. Missing metrics are never estimated or hardcoded.
          </p>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <KpiCard label="Precision" value="—" hint="Awaiting evaluation endpoint" accent="neutral" />
          <KpiCard label="Recall" value="—" hint="Awaiting evaluation endpoint" accent="neutral" />
          <KpiCard label="F1-score" value="—" hint="Awaiting evaluation endpoint" accent="neutral" />
          <KpiCard label="False-positive rate" value="—" hint="Model eval FPR unavailable" accent="neutral" />
          <KpiCard
            label="Abstention rate"
            value={
              incidentsQuery.isLoading
                ? "…"
                : liveAbstentionRate != null
                  ? `${(liveAbstentionRate * 100).toFixed(1)}%`
                  : "—"
            }
            hint={
              liveAbstentionRate != null
                ? `${abstainedCount} / ${conformalEvaluated.length} classified incidents`
                : "No conformal outputs returned"
            }
            accent={liveAbstentionRate != null ? "medium" : "neutral"}
          />
        </div>

        <Panel>
          <div className="flex items-start gap-2.5 text-xs">
            <Info className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
            <div className="space-y-1 text-muted-foreground">
              <p className="font-medium text-foreground">
                Live model evaluation metrics (precision, recall, F1-score, model FPR) are not currently served by the API
              </p>
              <p>
                Offline evaluation results exist outside the runtime API (generated by <span className="font-mono text-foreground">backend/evaluate.py</span>{" "}
                into <span className="font-mono text-foreground">backend/results.json</span>), but no backend endpoint exposes them yet. Only{" "}
                <strong className="text-foreground">Abstention rate</strong> is shown live above because it is counted directly from actual{" "}
                <span className="font-mono text-foreground">ai_abstained</span> flags returned by <span className="font-mono text-foreground">GET /api/incidents</span>.
              </p>
            </div>
          </div>
        </Panel>
      </section>
    </div>
  );
}
