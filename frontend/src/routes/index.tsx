import { AbstentionBadge } from "@/components/soc/abstention";
import { createFileRoute, Link } from "@tanstack/react-router";
import { Fragment, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip as RTooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AlertTriangle,
  Calendar,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  Layers,
  Search,
  ShieldAlert,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
} from "lucide-react";
import { KpiCard } from "@/components/soc/kpi-card";
import { PipelineFlow } from "@/components/soc/pipeline";
import { JsonViewer } from "@/components/soc/json-viewer";
import { Input } from "@/components/ui/input";
import {
  AwaitingBackend,
  CorrelationBadge,
  PageHeader,
  Panel,
  SeverityBadge,
  SourceBadge,
  StatusBadge,
} from "@/components/soc/primitives";
import { useAlerts, useDashboardMetrics, useIncidents } from "@/lib/sentineliq/hooks";
import {
  eventTypeLabel,
  formatDateTime,
  formatTime,
  SEVERITY_ORDER,
  severityMeta,
} from "@/lib/sentineliq/display";
import type { TimeRange } from "@/lib/sentineliq/types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "SOC Overview — SentinelIQ Triage Console" },
      {
        name: "description",
        content:
          "Live SOC overview: correlated incident queue, alert volume, severity distribution and MITRE technique spread from the SentinelIQ backend.",
      },
      { property: "og:title", content: "SOC Overview — SentinelIQ Triage Console" },
      {
        property: "og:description",
        content: "Correlated incident queue, alert volume and MITRE technique spread for SOC analysts.",
      },
    ],
  }),
  component: OverviewPage,
});

const axis = {
  stroke: "var(--muted-foreground)",
  fontSize: 11,
  tickLine: false,
  axisLine: { stroke: "var(--border)" },
};

const tooltipStyle = {
  contentStyle: {
    background: "var(--popover)",
    border: "1px solid var(--border-strong)",
    borderRadius: 6,
    fontSize: 12,
    color: "var(--popover-foreground)",
  },
  labelStyle: { color: "var(--muted-foreground)", fontSize: 11 },
};

const TIME_RANGES: {
  key: TimeRange;
  label: string;
  badge: string;
  periodLabel: string;
  chartSubtitle: string;
}[] = [
  {
    key: "24h",
    label: "Last 24 Hours",
    badge: "24h",
    periodLabel: "Past 24 hours",
    chartSubtitle: "Hourly volume (Last 24 hours)",
  },
  {
    key: "7d",
    label: "Last 7 Days",
    badge: "7d",
    periodLabel: "Past 7 days",
    chartSubtitle: "Daily volume (Last 7 days)",
  },
  {
    key: "30d",
    label: "Last 30 Days",
    badge: "30d",
    periodLabel: "Past 30 days",
    chartSubtitle: "Daily volume (Last 30 days)",
  },
];

function OverviewPage() {
  const [timeRange, setTimeRange] = useState<TimeRange>("24h");
  const [alertSearch, setAlertSearch] = useState("");
  const [selectedSeverity, setSelectedSeverity] = useState("all");
  const [expandedAlert, setExpandedAlert] = useState<string | null>(null);
  const [alertsPage, setAlertsPage] = useState(1);
  const alertsPerPage = 10;

  const metricsQuery = useDashboardMetrics(timeRange);
  const alertsQuery = useAlerts(timeRange);
  const incidentsQuery = useIncidents();

  const m = metricsQuery.data?.data;
  const alerts = alertsQuery.data?.data ?? [];
  const incidents = incidentsQuery.data?.data ?? [];

  const queue = [...incidents].sort((a, b) => b.priority_score - a.priority_score);

  const currentOption = TIME_RANGES.find((t) => t.key === timeRange) ?? TIME_RANGES[0];

  const filteredAlerts = useMemo(() => {
    return alerts
      .filter((a) => (selectedSeverity === "all" ? true : a.severity === selectedSeverity))
      .filter((a) =>
        alertSearch
          ? `${a.id} ${a.rule_id} ${a.rule_description} ${a.host} ${a.source_ip ?? ""} ${a.username ?? ""}`
              .toLowerCase()
              .includes(alertSearch.toLowerCase())
          : true,
      )
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  }, [alerts, selectedSeverity, alertSearch]);

  const totalAlertPages = Math.ceil(filteredAlerts.length / alertsPerPage) || 1;
  const paginatedAlerts = filteredAlerts.slice(
    (alertsPage - 1) * alertsPerPage,
    alertsPage * alertsPerPage,
  );

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Security Operations Center"
        title="SOC Overview"
        description="SentinelIQ correlates Wazuh alerts into incidents, scores them with XGBoost, explains the score with SHAP and adds MITRE ATT&CK context for the analyst."
        actions={<SourceBadge source={metricsQuery.data?.source} error={metricsQuery.data?.error} />}
      />

      {/* 3 Time Range Options Bar */}
      <div className="flex flex-col gap-3 rounded-lg border border-border bg-card/70 p-3.5 sm:flex-row sm:items-center sm:justify-between shadow-sm backdrop-blur-sm">
        <div className="flex items-center gap-3">
          <div className="flex size-9 items-center justify-center rounded-lg bg-primary/10 text-primary border border-primary/20">
            <Clock className="size-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                Alert Telemetry Window
              </span>
              <span className="inline-flex items-center rounded-full bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-500 border border-emerald-500/20">
                Live Backend Filter
              </span>
            </div>
            <p className="text-xs text-foreground/80 mt-0.5">
              Showing alerts and metrics for{" "}
              <span className="font-semibold text-foreground">{currentOption.label}</span>{" "}
              <span className="text-muted-foreground font-mono">({alerts.length} alerts loaded)</span>
            </p>
          </div>
        </div>

        {/* The 3 Interactive Toggle Options */}
        <div className="inline-flex rounded-lg border border-border bg-surface p-1 shadow-inner text-xs">
          {TIME_RANGES.map((option) => {
            const active = timeRange === option.key;
            return (
              <button
                key={option.key}
                type="button"
                onClick={() => {
                  setTimeRange(option.key);
                  setAlertsPage(1);
                }}
                className={`relative flex items-center gap-2 rounded-md px-3.5 py-1.5 font-medium transition-all ${
                  active
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground hover:bg-surface-elevated/70"
                }`}
              >
                <span>{option.label}</span>
                {active && (
                  <span className="rounded-full bg-primary-foreground/20 px-1.5 py-0.2 text-[10px] font-bold">
                    {alerts.length}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        <KpiCard
          label="Critical incidents"
          value={m?.critical_incidents ?? "—"}
          accent="critical"
          icon={<Siren className="size-4" />}
        />
        <KpiCard
          label="High priority"
          value={m?.high_incidents ?? "—"}
          accent="high"
          icon={<ShieldAlert className="size-4" />}
        />
        <KpiCard
          label="Open incidents"
          value={m?.open_incidents ?? "—"}
          accent="neutral"
          icon={<Layers className="size-4" />}
        />
        <KpiCard
          label={`Alerts (${currentOption.badge})`}
          value={m?.alerts_in_range ?? alerts.length}
          hint={currentOption.periodLabel}
          accent="low"
          icon={<AlertTriangle className="size-4" />}
        />
        <KpiCard
          label="Correlated incidents"
          value={m?.correlated_incidents ?? "—"}
          accent="ok"
          icon={<ShieldCheck className="size-4" />}
        />
        <KpiCard
          label="Avg triage time"
          value={m?.avg_triage_minutes != null ? `${m.avg_triage_minutes}m` : "—"}
          hint={m?.avg_triage_minutes == null ? "Awaiting backend data" : "Measured on closed incidents"}
          accent="medium"
          icon={<Clock className="size-4" />}
        />
      </div>

      <Panel title="Processing pipeline" subtitle="Where each stage runs and who owns it">
        <PipelineFlow />
      </Panel>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title="Alerts and incidents over time"
          subtitle={currentOption.chartSubtitle}
          className="xl:col-span-2"
          actions={
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-muted-foreground bg-surface px-2 py-0.5 rounded border border-border">
                {currentOption.label}
              </span>
              <SourceBadge source={metricsQuery.data?.source} />
            </div>
          }
        >
          {m ? (
            <ResponsiveContainer width="100%" height={220}>
              <AreaChart data={m.alerts_over_time}>
                <CartesianGrid stroke="var(--border)" vertical={false} />
                <XAxis dataKey="bucket" {...axis} />
                <YAxis {...axis} width={28} />
                <RTooltip {...tooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Alerts"
                  stroke="var(--chart-1)"
                  fill="var(--chart-1)"
                  fillOpacity={0.18}
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="incidents"
                  name="Incidents"
                  stroke="var(--chart-3)"
                  fill="var(--chart-3)"
                  fillOpacity={0.15}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>

        <Panel title="Incidents by severity" subtitle="Current open incident mix">
          {m ? (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={m.incidents_by_severity} layout="vertical" margin={{ left: 8 }}>
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="severity" {...axis} width={64} />
                <RTooltip {...tooltipStyle} />
                <Bar dataKey="count" name="Incidents" radius={[0, 3, 3, 0]} barSize={18}>
                  {m.incidents_by_severity.map((d) => (
                    <Cell key={d.severity} fill={severityMeta[d.severity].color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-4">
        <Panel title="Alert-to-incident correlation" subtitle={`Correlation ratio (${currentOption.periodLabel})`}>
          {m ? (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie
                  data={[
                    { name: "Correlated", value: m.correlation_ratio.correlated },
                    { name: "Uncorrelated", value: m.correlation_ratio.uncorrelated },
                  ]}
                  dataKey="value"
                  innerRadius={48}
                  outerRadius={72}
                  paddingAngle={2}
                  stroke="var(--card)"
                >
                  <Cell fill="var(--chart-1)" />
                  <Cell fill="var(--border-strong)" />
                </Pie>
                <RTooltip {...tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>

        <Panel title="Top affected hosts" subtitle={`Alert volume per Wazuh agent (${currentOption.periodLabel})`}>
          {m ? (
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={m.top_hosts} layout="vertical">
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="host" {...axis} width={110} />
                <RTooltip {...tooltipStyle} />
                <Bar dataKey="alerts" name="Alerts" fill="var(--chart-1)" radius={[0, 3, 3, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>

        <Panel title="Top source IPs" subtitle={`Most frequent alert sources (${currentOption.periodLabel})`}>
          {m ? (
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={m.top_source_ips} layout="vertical">
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="source_ip" {...axis} width={100} />
                <RTooltip {...tooltipStyle} />
                <Bar dataKey="alerts" name="Alerts" fill="var(--chart-3)" radius={[0, 3, 3, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>

        <Panel title="MITRE technique heatmap" subtitle="From backend-provided mappings only">
          {m ? (
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
              {m.mitre_distribution.map((tech) => {
                const max = Math.max(...m.mitre_distribution.map((t) => t.count));
                const pct = Math.round(15 + (tech.count / max) * 70);
                return (
                  <div
                    key={tech.technique_id}
                    title={`${tech.technique_id} ${tech.name}: ${tech.count} alerts`}
                    className="rounded-sm border border-border p-2"
                    style={{ backgroundColor: `color-mix(in oklab, var(--critical) ${pct}%, var(--card))` }}
                  >
                    <div className="flex items-baseline justify-between gap-1">
                      <span className="font-mono text-[11px] font-semibold text-foreground">{tech.technique_id}</span>
                      <span className="font-mono text-[11px] text-foreground">{tech.count}</span>
                    </div>
                    <p className="mt-0.5 truncate text-[10px] text-foreground/80">{tech.name}</p>
                  </div>
                );
              })}
            </div>
          ) : (
            <AwaitingBackend />
          )}
        </Panel>
      </div>

      {/* Dedicated Alerts Stream Panel with 3 Options & Real-Time Inspection */}
      <Panel
        title={`Alerts Stream — ${currentOption.label}`}
        subtitle={`Showing ${filteredAlerts.length} of ${alerts.length} Wazuh alerts ingested during the ${currentOption.periodLabel.toLowerCase()}`}
        bodyClassName="p-0"
        actions={
          <div className="flex items-center gap-2">
            {/* Quick 3-Option Pills inside the Panel Header */}
            <div className="inline-flex rounded-md border border-border bg-surface p-0.5 text-xs">
              {TIME_RANGES.map((opt) => (
                <button
                  key={opt.key}
                  type="button"
                  onClick={() => {
                    setTimeRange(opt.key);
                    setAlertsPage(1);
                  }}
                  className={`px-2.5 py-1 rounded text-xs font-medium transition-colors ${
                    timeRange === opt.key
                      ? "bg-primary text-primary-foreground font-semibold shadow-xs"
                      : "text-muted-foreground hover:text-foreground hover:bg-surface-elevated"
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            <Link to="/alerts" className="text-xs text-primary hover:underline flex items-center gap-1 font-medium">
              <span>Full Alerts Console</span>
              <ExternalLink className="size-3" />
            </Link>
          </div>
        }
      >
        {/* Filters Bar inside Alerts Panel */}
        <div className="flex flex-col gap-2 border-b border-border bg-surface/50 p-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative flex-1 max-w-sm">
            <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" aria-hidden />
            <Input
              value={alertSearch}
              onChange={(e) => {
                setAlertSearch(e.target.value);
                setAlertsPage(1);
              }}
              placeholder={`Filter ${currentOption.label.toLowerCase()} alerts...`}
              className="h-8 pl-8 text-xs bg-background"
            />
          </div>

          <div className="flex items-center gap-1.5 overflow-x-auto text-xs">
            <span className="text-[11px] text-muted-foreground mr-1 flex items-center gap-1">
              <SlidersHorizontal className="size-3" /> Severity:
            </span>
            <button
              type="button"
              onClick={() => {
                setSelectedSeverity("all");
                setAlertsPage(1);
              }}
              className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                selectedSeverity === "all"
                  ? "bg-primary/15 text-primary border border-primary/30"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              All ({alerts.length})
            </button>
            {SEVERITY_ORDER.map((sev) => {
              const count = alerts.filter((a) => a.severity === sev).length;
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => {
                    setSelectedSeverity(sev);
                    setAlertsPage(1);
                  }}
                  className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                    selectedSeverity === sev
                      ? `${severityMeta[sev].badge} font-semibold border`
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {severityMeta[sev].label} ({count})
                </button>
              );
            })}
          </div>
        </div>

        {/* Alerts Table */}
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1080px] text-left text-[13px]">
            <thead className="border-b border-border bg-surface">
              <tr className="label-caps">
                <th className="px-4 py-2 font-medium">Alert ID</th>
                <th className="px-3 py-2 font-medium">Timestamp</th>
                <th className="px-3 py-2 font-medium">Rule</th>
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Host / Agent</th>
                <th className="px-3 py-2 font-medium">Source IP</th>
                <th className="px-3 py-2 font-medium">Event Type</th>
                <th className="px-3 py-2 font-medium">Correlation</th>
                <th className="px-3 py-2 font-medium text-right">Details</th>
              </tr>
            </thead>
            <tbody>
              {filteredAlerts.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-muted-foreground text-xs">
                    <AlertTriangle className="size-5 mx-auto mb-2 text-muted-foreground/60" />
                    No alerts found for <span className="font-semibold">{currentOption.label}</span>
                    {alertSearch && ` matching "${alertSearch}"`}.
                    {timeRange === "24h" && (
                      <div className="mt-2">
                        <button
                          type="button"
                          onClick={() => setTimeRange("7d")}
                          className="text-primary hover:underline text-xs mr-3 font-medium"
                        >
                          → Try Last 7 Days
                        </button>
                        <button
                          type="button"
                          onClick={() => setTimeRange("30d")}
                          className="text-primary hover:underline text-xs font-medium"
                        >
                          → Try Last 30 Days
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ) : (
                paginatedAlerts.map((a) => {
                  const isExpanded = expandedAlert === a.id;
                  return (
                    <Fragment key={a.id}>
                      <tr
                        onClick={() => setExpandedAlert(isExpanded ? null : a.id)}
                        className={`cursor-pointer border-b border-border last:border-0 hover:bg-accent/40 transition-colors ${
                          isExpanded ? "bg-accent/25" : ""
                        }`}
                      >
                        <td className="px-4 py-2 font-mono text-xs text-primary font-semibold">#{a.id}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-muted-foreground">
                          {formatDateTime(a.timestamp)}
                        </td>
                        <td className="px-3 py-2">
                          <span className="font-mono text-xs text-foreground mr-1.5">{a.rule_id}</span>
                          <span className="text-xs text-muted-foreground line-clamp-1">{a.rule_description}</span>
                        </td>
                        <td className="px-3 py-2">
                          <SeverityBadge severity={a.severity} />
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">{a.host}</td>
                        <td className="px-3 py-2 font-mono text-xs text-muted-foreground">{a.source_ip ?? "—"}</td>
                        <td className="px-3 py-2 text-xs text-muted-foreground">{eventTypeLabel(a.event_type)}</td>
                        <td className="px-3 py-2">
                          <CorrelationBadge status={a.correlation_status} />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            aria-label={isExpanded ? "Collapse alert details" : "Expand alert details"}
                            className="text-muted-foreground hover:text-foreground p-1"
                          >
                            {isExpanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                          </button>
                        </td>
                      </tr>

                      {/* Expandable Alert Detail View */}
                      {isExpanded && (
                        <tr key={`${a.id}-details`} className="border-b border-border bg-surface/80">
                          <td colSpan={9} className="px-4 py-3">
                            <div className="grid gap-3 text-xs md:grid-cols-4 bg-card/60 p-3 rounded border border-border">
                              <div>
                                <span className="label-caps block text-[10px] text-muted-foreground mb-0.5">
                                  Rule Description
                                </span>
                                <p className="font-medium text-foreground">{a.rule_description || "—"}</p>
                              </div>
                              <div>
                                <span className="label-caps block text-[10px] text-muted-foreground mb-0.5">
                                  Username / Actor
                                </span>
                                <p className="font-mono text-foreground">{a.username ?? "—"}</p>
                              </div>
                              <div>
                                <span className="label-caps block text-[10px] text-muted-foreground mb-0.5">
                                  Destination IP
                                </span>
                                <p className="font-mono text-foreground">{a.destination_ip ?? "—"}</p>
                              </div>
                              <div>
                                <span className="label-caps block text-[10px] text-muted-foreground mb-0.5">
                                  Correlated Incident
                                </span>
                                {a.incident_id ? (
                                  <Link
                                    to="/incidents/$incidentId"
                                    params={{ incidentId: a.incident_id }}
                                    className="font-mono text-primary font-semibold hover:underline inline-flex items-center gap-1"
                                  >
                                    <span>{a.incident_id}</span>
                                    <ExternalLink className="size-3" />
                                  </Link>
                                ) : (
                                  <span className="text-muted-foreground">Uncorrelated alert</span>
                                )}
                              </div>
                            </div>
                            {a.raw && (
                              <div className="mt-2.5">
                                <JsonViewer data={a.raw} />
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Alerts Pagination & Summary Footer */}
        {filteredAlerts.length > 0 && (
          <div className="flex items-center justify-between border-t border-border bg-surface px-4 py-2 text-xs text-muted-foreground">
            <div>
              Showing{" "}
              <span className="font-medium text-foreground">
                {(alertsPage - 1) * alertsPerPage + 1}-
                {Math.min(alertsPage * alertsPerPage, filteredAlerts.length)}
              </span>{" "}
              of <span className="font-medium text-foreground">{filteredAlerts.length}</span> alerts in{" "}
              <span className="font-semibold text-foreground">{currentOption.label}</span>
            </div>
            {totalAlertPages > 1 && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={alertsPage <= 1}
                  onClick={() => setAlertsPage((p) => Math.max(1, p - 1))}
                  className="rounded border border-border px-2 py-0.5 text-xs font-medium disabled:opacity-40 hover:bg-accent/40"
                >
                  Previous
                </button>
                <span className="font-mono text-xs px-1">
                  {alertsPage} / {totalAlertPages}
                </span>
                <button
                  type="button"
                  disabled={alertsPage >= totalAlertPages}
                  onClick={() => setAlertsPage((p) => Math.min(totalAlertPages, p + 1))}
                  className="rounded border border-border px-2 py-0.5 text-xs font-medium disabled:opacity-40 hover:bg-accent/40"
                >
                  Next
                </button>
              </div>
            )}
          </div>
        )}
      </Panel>

      {/* Priority Incident Queue */}
      <Panel
        title="Priority incident queue"
        subtitle="Ordered by XGBoost priority score"
        bodyClassName="p-0"
        actions={
          <Link to="/incidents" className="text-xs text-primary hover:underline">
            Open full queue
          </Link>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1080px] text-left text-[13px]">
            <thead className="border-b border-border bg-surface">
              <tr className="label-caps">
                <th className="px-4 py-2 font-medium">Incident</th>
                <th className="px-3 py-2 font-medium">Time</th>
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Title</th>
                <th className="px-3 py-2 font-medium">Host</th>
                <th className="px-3 py-2 font-medium">Source IP</th>
                <th className="px-3 py-2 font-medium">Alerts</th>
                <th className="px-3 py-2 font-medium">MITRE</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Analyst</th>
              </tr>
            </thead>
            <tbody>
              {queue.map((inc) => (
                <tr key={inc.id} className="border-b border-border last:border-0 hover:bg-accent/40">
                  <td className="px-4 py-2">
                    <Link
                      to="/incidents/$incidentId"
                      params={{ incidentId: inc.id }}
                      className="font-mono text-xs text-primary hover:underline"
                    >
                      {inc.id}
                    </Link>
                  </td>
                  <td className="px-3 py-2 font-mono text-xs text-muted-foreground">{formatTime(inc.last_seen)}</td>
                  <td className="px-3 py-2">
                    <SeverityBadge severity={inc.severity} />
                    <div className="mt-1">
                      <AbstentionBadge incident={inc} compact />
                    </div>
                  </td>
                  <td className="max-w-72 truncate px-3 py-2 text-foreground">{inc.title}</td>
                  <td className="px-3 py-2 font-mono text-xs">{inc.host}</td>
                  <td className="px-3 py-2 font-mono text-xs">{inc.source_ip ?? "—"}</td>
                  <td className="px-3 py-2 font-mono text-xs">{inc.alert_count}</td>
                  <td className="px-3 py-2 font-mono text-xs text-primary">{inc.mitre_techniques[0] ?? "—"}</td>
                  <td className="px-3 py-2">
                    <StatusBadge status={inc.status} />
                  </td>
                  <td className="px-3 py-2 text-xs text-muted-foreground">{inc.assigned_analyst ?? "Unassigned"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
