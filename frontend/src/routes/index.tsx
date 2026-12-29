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
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  Layers,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Siren,
} from "lucide-react";
import { AbstentionBadge } from "@/components/soc/abstention";
import { KpiCard } from "@/components/soc/kpi-card";
import { PipelineFlow } from "@/components/soc/pipeline";
import { JsonViewer } from "@/components/soc/json-viewer";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  CorrelationBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
  SourceBadge,
  StateIndicator,
  StatusBadge,
} from "@/components/soc/primitives";
import { useAlerts, useDashboardMetrics, useHealth, useIncidents } from "@/lib/sentineliq/hooks";
import {
  eventTypeLabel,
  formatDateTimeWithZone,
  formatTime,
  SEVERITY_ORDER,
  severityMeta,
  valueOrUnavailable,
} from "@/lib/sentineliq/display";
import type { ComponentState, TimeRange } from "@/lib/sentineliq/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "SOC Overview — SentinelIQ Triage Console" },
      {
        name: "description",
        content:
          "SOC overview: service status, alert activity, severity distribution, recent alerts and correlated incident queue from the SentinelIQ backend.",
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

interface TimeRangeOption {
  key: TimeRange;
  label: string;
  badge: string;
  periodLabel: string;
  chartSubtitle: string;
}

const DEFAULT_RANGE: TimeRangeOption = {
  key: "24h",
  label: "Last 24h",
  badge: "24h",
  periodLabel: "Past 24 hours",
  chartSubtitle: "Hourly volume (past 24 hours)",
};

const TIME_RANGES: TimeRangeOption[] = [
  DEFAULT_RANGE,
  {
    key: "7d",
    label: "Last 7d",
    badge: "7d",
    periodLabel: "Past 7 days",
    chartSubtitle: "Daily volume (past 7 days)",
  },
  {
    key: "30d",
    label: "Last 30d",
    badge: "30d",
    periodLabel: "Past 30 days",
    chartSubtitle: "Daily volume (past 30 days)",
  },
];

function OverviewPage() {
  const [timeRange, setTimeRange] = useState<TimeRange>("24h");
  const [alertSearch, setAlertSearch] = useState("");
  const [selectedSeverity, setSelectedSeverity] = useState("all");
  const [expandedAlert, setExpandedAlert] = useState<string | null>(null);
  const [alertsPage, setAlertsPage] = useState(1);
  const alertsPerPage = 8;

  const healthQuery = useHealth();
  const metricsQuery = useDashboardMetrics(timeRange);
  const alertsQuery = useAlerts(timeRange);
  const incidentsQuery = useIncidents();

  const health = healthQuery.data?.data;
  const m = metricsQuery.data?.data;
  const alerts = alertsQuery.data?.data ?? [];
  const incidents = incidentsQuery.data?.data ?? [];

  const currentOption = TIME_RANGES.find((t) => t.key === timeRange) ?? DEFAULT_RANGE;

  const queue = useMemo(
    () =>
      [...incidents]
        .sort((a, b) => b.priority_score - a.priority_score || new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime())
        .slice(0, 10),
    [incidents],
  );

  const attentionCount = useMemo(
    () => incidents.filter((i) => i.severity === "critical" || i.severity === "high" || i.status === "escalated").length,
    [incidents],
  );

  const filteredAlerts = useMemo(() => {
    const query = alertSearch.trim().toLowerCase();
    return alerts
      .filter((a) => (selectedSeverity === "all" ? true : a.severity === selectedSeverity))
      .filter((a) =>
        query
          ? `${a.id} ${a.rule_id} ${a.rule_description} ${a.host} ${a.source_ip ?? ""} ${a.username ?? ""}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  }, [alerts, selectedSeverity, alertSearch]);

  const totalAlertPages = Math.max(1, Math.ceil(filteredAlerts.length / alertsPerPage));
  const currentPage = Math.min(alertsPage, totalAlertPages);
  const paginatedAlerts = filteredAlerts.slice(
    (currentPage - 1) * alertsPerPage,
    currentPage * alertsPerPage,
  );

  const serviceRows: { label: string; state: ComponentState; detail: string }[] = [
    {
      label: "Wazuh Manager",
      state: "unknown",
      detail: "Not polled separately by /api/health — only Wazuh Indexer reachability is checked.",
    },
    {
      label: "Wazuh Indexer",
      state: health?.components.find((c) => c.key === "wazuh")?.state ?? "unknown",
      detail: health?.components.find((c) => c.key === "wazuh")?.detail ?? "Status unavailable",
    },
    {
      label: "SentinelIQ API",
      state: healthQuery.data?.error ? "disconnected" : health?.components.find((c) => c.key === "fastapi")?.state ?? "unknown",
      detail: healthQuery.data?.error ?? health?.components.find((c) => c.key === "fastapi")?.detail ?? "Status unavailable",
    },
    {
      label: "PostgreSQL",
      state: health?.components.find((c) => c.key === "postgres")?.state ?? "unknown",
      detail: health?.components.find((c) => c.key === "postgres")?.detail ?? "Status unavailable",
    },
    {
      label: "Ollama",
      state: health?.components.find((c) => c.key === "ollama")?.state ?? "unknown",
      detail: health?.components.find((c) => c.key === "ollama")?.detail ?? "Status unavailable",
    },
  ];

  const hasCorrelationData = m ? m.correlation_ratio.correlated + m.correlation_ratio.uncorrelated > 0 : false;
  const maxMitre = m && m.mitre_distribution.length > 0 ? Math.max(...m.mitre_distribution.map((t) => t.count)) : 1;

  return (
    <div className="space-y-4">
      {/* 1. Page title and system status */}
      <PageHeader
        eyebrow="Operations"
        title="SOC Overview"
        description="Operational view of Wazuh alert intake, correlated incidents, XGBoost prioritization, SHAP explanations and MITRE ATT&CK context."
        actions={
          <>
            <div className="inline-flex rounded-sm border border-border bg-surface p-0.5 text-xs" role="group" aria-label="Telemetry time window">
              {TIME_RANGES.map((option) => {
                const active = timeRange === option.key;
                return (
                  <button
                    key={option.key}
                    type="button"
                    aria-pressed={active}
                    onClick={() => {
                      setTimeRange(option.key);
                      setAlertsPage(1);
                    }}
                    className={cn(
                      "rounded-[3px] px-2.5 py-1 font-mono text-[11px] font-medium transition-colors",
                      active ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {option.label}
                  </button>
                );
              })}
            </div>
            <SourceBadge source={metricsQuery.data?.source} error={metricsQuery.data?.error} />
          </>
        }
      />

      <div className="panel flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <span className="label-caps flex items-center gap-1.5">
            <Server className="size-3.5 text-muted-foreground" aria-hidden /> Service status
          </span>
          {serviceRows.map((svc) => (
            <span key={svc.label} title={svc.detail} className="flex items-center gap-2 text-xs">
              <span className="text-muted-foreground">{svc.label}</span>
              <StateIndicator state={svc.state} />
            </span>
          ))}
        </div>
        <Link to="/system-status" className="text-xs text-primary hover:underline">
          View health details
        </Link>
      </div>

      {metricsQuery.data?.error && (
        <ErrorState
          title="Dashboard metrics unavailable"
          detail={`Could not reach SentinelIQ API (${metricsQuery.data.error}). Other services may still be running.`}
          onRetry={() => void metricsQuery.refetch()}
        />
      )}

      {/* 2. Key SOC metrics */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <KpiCard
          label="Critical incidents"
          value={metricsQuery.isLoading ? "…" : (m?.critical_incidents ?? "—")}
          hint={m && m.critical_incidents > 0 ? "Immediate analyst review" : "Active critical queue"}
          accent={m && m.critical_incidents > 0 ? "critical" : "neutral"}
          icon={<Siren className="size-4" aria-hidden />}
        />
        <KpiCard
          label="High priority"
          value={metricsQuery.isLoading ? "…" : (m?.high_incidents ?? "—")}
          hint={attentionCount > 0 ? `${attentionCount} high/critical/escalated` : "Active high queue"}
          accent={m && m.high_incidents > 0 ? "high" : "neutral"}
          icon={<ShieldAlert className="size-4" aria-hidden />}
        />
        <KpiCard
          label="Open incidents"
          value={metricsQuery.isLoading ? "…" : (m?.open_incidents ?? "—")}
          hint="Unresolved queue items"
          accent="neutral"
          icon={<Layers className="size-4" aria-hidden />}
        />
        <KpiCard
          label={`Alerts (${currentOption.badge})`}
          value={metricsQuery.isLoading || alertsQuery.isLoading ? "…" : (m?.alerts_in_range ?? alerts.length)}
          hint={currentOption.periodLabel}
          accent="low"
          icon={<AlertTriangle className="size-4" aria-hidden />}
        />
        <KpiCard
          label="Correlated incidents"
          value={metricsQuery.isLoading ? "…" : (m?.correlated_incidents ?? "—")}
          hint="5-minute host window"
          accent="ok"
          icon={<ShieldCheck className="size-4" aria-hidden />}
        />
        <KpiCard
          label="Avg triage time"
          value={m?.avg_triage_minutes != null ? `${m.avg_triage_minutes}m` : "—"}
          hint={m?.avg_triage_minutes == null ? "Not provided by backend" : "Measured on closed incidents"}
          accent="medium"
          icon={<Clock className="size-4" aria-hidden />}
        />
      </div>

      {/* 3. Alert activity and incident distribution */}
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title="Alert and incident activity"
          subtitle={currentOption.chartSubtitle}
          className="xl:col-span-2"
          actions={<span className="font-mono text-[11px] text-muted-foreground">{currentOption.label}</span>}
        >
          {metricsQuery.isLoading ? (
            <LoadingState label="Loading activity timeline…" />
          ) : !m ? (
            <EmptyState title="Activity timeline unavailable" description="Connect the SentinelIQ API to display telemetry." />
          ) : m.alerts_over_time.length === 0 ? (
            <EmptyState
              title={`No alerts recorded in ${currentOption.periodLabel.toLowerCase()}`}
              description="Try switching to a wider window to inspect earlier ingested alerts."
              action={
                timeRange !== "30d" ? (
                  <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => setTimeRange(timeRange === "24h" ? "7d" : "30d")}>
                    View {timeRange === "24h" ? "Last 7d" : "Last 30d"}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <ResponsiveContainer width="100%" height={230}>
              <AreaChart data={m.alerts_over_time}>
                <CartesianGrid stroke="var(--border)" vertical={false} />
                <XAxis dataKey="bucket" {...axis} />
                <YAxis {...axis} width={32} allowDecimals={false} />
                <RTooltip {...tooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Alerts"
                  stroke="var(--chart-1)"
                  fill="var(--chart-1)"
                  fillOpacity={0.14}
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="incidents"
                  name="Incidents"
                  stroke="var(--chart-3)"
                  fill="var(--chart-3)"
                  fillOpacity={0.12}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel title="Incidents by severity" subtitle="Wazuh-derived max alert severity">
          {metricsQuery.isLoading ? (
            <LoadingState label="Loading severity mix…" />
          ) : !m ? (
            <EmptyState title="Severity distribution unavailable" />
          ) : (
            <ResponsiveContainer width="100%" height={230}>
              <BarChart data={m.incidents_by_severity} layout="vertical" margin={{ left: 4, right: 12 }}>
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
          )}
        </Panel>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Panel title="Correlation ratio" subtitle="Alerts linked vs unlinked">
          {metricsQuery.isLoading ? (
            <LoadingState />
          ) : !m || !hasCorrelationData ? (
            <EmptyState title="No correlation counts available" />
          ) : (
            <div className="flex flex-col items-center gap-2">
              <ResponsiveContainer width="100%" height={160}>
                <PieChart>
                  <Pie
                    data={[
                      { name: "Correlated", value: m.correlation_ratio.correlated },
                      { name: "Uncorrelated", value: m.correlation_ratio.uncorrelated },
                    ]}
                    dataKey="value"
                    innerRadius={44}
                    outerRadius={66}
                    paddingAngle={2}
                    stroke="var(--card)"
                  >
                    <Cell fill="var(--chart-1)" />
                    <Cell fill="var(--border-strong)" />
                  </Pie>
                  <RTooltip {...tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex gap-4 font-mono text-[11px] text-muted-foreground">
                <span>Correlated: <strong className="text-foreground">{m.correlation_ratio.correlated}</strong></span>
                <span>Uncorrelated: <strong className="text-foreground">{m.correlation_ratio.uncorrelated}</strong></span>
              </div>
            </div>
          )}
        </Panel>

        <Panel title="Top affected hosts" subtitle={currentOption.periodLabel}>
          {metricsQuery.isLoading ? (
            <LoadingState />
          ) : !m || m.top_hosts.length === 0 ? (
            <EmptyState title="No host data in window" />
          ) : (
            <ResponsiveContainer width="100%" height={190}>
              <BarChart data={m.top_hosts} layout="vertical" margin={{ right: 12 }}>
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="host" {...axis} width={96} />
                <RTooltip {...tooltipStyle} />
                <Bar dataKey="alerts" name="Alerts" fill="var(--chart-1)" radius={[0, 3, 3, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel title="Top source IPs" subtitle={currentOption.periodLabel}>
          {metricsQuery.isLoading ? (
            <LoadingState />
          ) : !m || m.top_source_ips.length === 0 ? (
            <EmptyState title="No source IPs recorded" description="Selected alerts do not contain source IP fields." />
          ) : (
            <ResponsiveContainer width="100%" height={190}>
              <BarChart data={m.top_source_ips} layout="vertical" margin={{ right: 12 }}>
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="source_ip" {...axis} width={104} />
                <RTooltip {...tooltipStyle} />
                <Bar dataKey="alerts" name="Alerts" fill="var(--chart-3)" radius={[0, 3, 3, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>

        <Panel
          title="MITRE techniques"
          subtitle="Backend-mapped techniques"
          actions={
            <Link to="/mitre" className="text-xs text-primary hover:underline">
              Explore
            </Link>
          }
        >
          {metricsQuery.isLoading ? (
            <LoadingState />
          ) : !m || m.mitre_distribution.length === 0 ? (
            <EmptyState title="No MITRE mappings returned" />
          ) : (
            <ul className="space-y-2.5">
              {m.mitre_distribution.slice(0, 5).map((tech) => (
                <li key={tech.technique_id}>
                  <div className="flex items-baseline justify-between gap-2 text-xs">
                    <span className="truncate">
                      <span className="font-mono font-medium text-primary">{tech.technique_id}</span>{" "}
                      <span className="text-muted-foreground">{tech.name}</span>
                    </span>
                    <span className="font-mono text-foreground">{tech.count}</span>
                  </div>
                  <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-secondary">
                    <div
                      className="h-full rounded-full bg-primary"
                      style={{ width: `${Math.round((tech.count / maxMitre) * 100)}%` }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {/* 4. Recent incidents and recent alerts */}
      <Panel
        title="Priority incident queue"
        subtitle="Top 10 incidents ordered by SentinelIQ priority score (0–100)"
        bodyClassName="p-0"
        actions={
          <Link to="/incidents" className="text-xs text-primary hover:underline">
            Open full queue
          </Link>
        }
      >
        {incidentsQuery.isLoading ? (
          <div className="p-4">
            <LoadingState label="Loading incidents…" />
          </div>
        ) : incidentsQuery.data?.error ? (
          <div className="p-4">
            <ErrorState
              title="Unable to load incidents"
              detail={incidentsQuery.data.error}
              onRetry={() => void incidentsQuery.refetch()}
            />
          </div>
        ) : queue.length === 0 ? (
          <div className="p-4">
            <EmptyState title="No incidents in queue" description="Correlated incidents will appear here once ingested alerts are grouped." />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1040px] text-left text-[13px]">
              <thead className="border-b border-border bg-surface">
                <tr className="label-caps">
                  <th className="px-4 py-2 font-medium">Incident</th>
                  <th className="px-3 py-2 font-medium">Last seen</th>
                  <th className="px-3 py-2 font-medium">Severity & uncertainty</th>
                  <th className="px-3 py-2 font-medium">Title</th>
                  <th className="px-3 py-2 font-medium">Host</th>
                  <th className="px-3 py-2 font-medium">Alerts</th>
                  <th className="px-3 py-2 font-medium">Priority</th>
                  <th className="px-3 py-2 font-medium">MITRE</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                </tr>
              </thead>
              <tbody>
                {queue.map((inc) => (
                  <tr key={inc.id} className="border-b border-border last:border-0 hover:bg-accent/40">
                    <td className="px-4 py-2">
                      <Link
                        to="/incidents/$incidentId"
                        params={{ incidentId: inc.id }}
                        className="font-mono text-xs font-medium text-primary hover:underline"
                      >
                        #{inc.id}
                      </Link>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-muted-foreground">{formatTime(inc.last_seen)}</td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={inc.severity} />
                      <div className="mt-1">
                        <AbstentionBadge incident={inc} compact />
                      </div>
                    </td>
                    <td className="max-w-72 truncate px-3 py-2 text-foreground">
                      <Link to="/incidents/$incidentId" params={{ incidentId: inc.id }} className="hover:text-primary">
                        {inc.title}
                      </Link>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">{inc.host}</td>
                    <td className="px-3 py-2 font-mono text-xs">{inc.alert_count}</td>
                    <td className="px-3 py-2 font-mono text-xs font-semibold text-foreground">{inc.priority_score}/100</td>
                    <td className="px-3 py-2 font-mono text-xs text-primary">{inc.mitre_techniques[0] ?? "Not available"}</td>
                    <td className="px-3 py-2">
                      <StatusBadge status={inc.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title={`Recent alerts (${currentOption.label})`}
        subtitle={`${filteredAlerts.length} matching of ${alerts.length} alerts in the selected window`}
        bodyClassName="p-0"
        actions={
          <Link to="/alerts" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
            Full Alerts console <ExternalLink className="size-3" aria-hidden />
          </Link>
        }
      >
        <div className="flex flex-col gap-2 border-b border-border bg-surface/50 p-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative max-w-sm flex-1">
            <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" aria-hidden />
            <Input
              value={alertSearch}
              onChange={(e) => {
                setAlertSearch(e.target.value);
                setAlertsPage(1);
              }}
              placeholder="Filter recent alerts by rule, host, IP…"
              className="h-8 bg-background pl-8 text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setSelectedSeverity("all");
                setAlertsPage(1);
              }}
              className={cn(
                "rounded-sm border px-2 py-0.5 text-[11px] font-medium transition-colors",
                selectedSeverity === "all"
                  ? "border-primary/40 bg-primary/12 text-primary"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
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
                  className={cn(
                    "rounded-sm border px-2 py-0.5 text-[11px] font-medium transition-colors",
                    selectedSeverity === sev
                      ? severityMeta[sev].badge
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {severityMeta[sev].label} ({count})
                </button>
              );
            })}
          </div>
        </div>

        {alertsQuery.isLoading ? (
          <div className="p-4">
            <LoadingState label="Loading alerts…" />
          </div>
        ) : alertsQuery.data?.error ? (
          <div className="p-4">
            <ErrorState
              title="Unable to load alerts"
              detail={alertsQuery.data.error}
              onRetry={() => void alertsQuery.refetch()}
            />
          </div>
        ) : filteredAlerts.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title={`No alerts found for ${currentOption.label}`}
              description={alertSearch ? `No results matched "${alertSearch}".` : "Try a wider time window to view earlier ingested Wazuh alerts."}
              action={
                timeRange !== "30d" ? (
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => setTimeRange("7d")}>
                      Last 7d
                    </Button>
                    <Button variant="outline" size="sm" className="h-7 text-xs" onClick={() => setTimeRange("30d")}>
                      Last 30d
                    </Button>
                  </div>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] text-left text-[13px]">
                <thead className="border-b border-border bg-surface">
                  <tr className="label-caps">
                    <th className="px-4 py-2 font-medium">Timestamp</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Rule ID</th>
                    <th className="px-3 py-2 font-medium">Event / description</th>
                    <th className="px-3 py-2 font-medium">Host</th>
                    <th className="px-3 py-2 font-medium">Source IP</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 text-right font-medium">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedAlerts.map((a) => {
                    const isExpanded = expandedAlert === a.id;
                    return (
                      <Fragment key={a.id}>
                        <tr
                          onClick={() => setExpandedAlert(isExpanded ? null : a.id)}
                          className={cn(
                            "cursor-pointer border-b border-border last:border-0 hover:bg-accent/40",
                            isExpanded && "bg-accent/25",
                          )}
                        >
                          <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-muted-foreground">
                            {formatDateTimeWithZone(a.timestamp)}
                          </td>
                          <td className="px-3 py-2">
                            <SeverityBadge severity={a.severity} />
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-foreground">{a.rule_id}</td>
                          <td className="max-w-80 truncate px-3 py-2 text-xs text-foreground">
                            {valueOrUnavailable(a.rule_description)}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs">{valueOrUnavailable(a.host)}</td>
                          <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                            {valueOrUnavailable(a.source_ip)}
                          </td>
                          <td className="px-3 py-2">
                            <CorrelationBadge status={a.correlation_status} />
                          </td>
                          <td className="px-3 py-2 text-right">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              aria-label={isExpanded ? "Collapse alert details" : "Expand alert details"}
                              className="p-1 text-muted-foreground hover:text-foreground"
                            >
                              {isExpanded ? <ChevronUp className="size-3.5" aria-hidden /> : <ChevronDown className="size-3.5" aria-hidden />}
                            </button>
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="border-b border-border bg-surface/70">
                            <td colSpan={8} className="px-4 py-3">
                              <div className="grid gap-3 rounded-sm border border-border bg-card/70 p-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                                <div>
                                  <span className="label-caps block">Event type</span>
                                  <p className="mt-0.5 text-foreground">{eventTypeLabel(a.event_type)}</p>
                                </div>
                                <div>
                                  <span className="label-caps block">Username / actor</span>
                                  <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.username)}</p>
                                </div>
                                <div>
                                  <span className="label-caps block">Destination IP</span>
                                  <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.destination_ip)}</p>
                                </div>
                                <div>
                                  <span className="label-caps block">Related incident</span>
                                  {a.incident_id ? (
                                    <Link
                                      to="/incidents/$incidentId"
                                      params={{ incidentId: a.incident_id }}
                                      className="mt-0.5 inline-flex items-center gap-1 font-mono text-primary hover:underline"
                                    >
                                      #{a.incident_id} <ExternalLink className="size-3" aria-hidden />
                                    </Link>
                                  ) : (
                                    <p className="mt-0.5 text-muted-foreground">Uncorrelated</p>
                                  )}
                                </div>
                              </div>
                              <div className="mt-2.5">
                                <JsonViewer data={a.raw} />
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-border bg-surface px-4 py-2 text-xs text-muted-foreground">
              <span>
                Showing {(currentPage - 1) * alertsPerPage + 1}–{Math.min(currentPage * alertsPerPage, filteredAlerts.length)} of {filteredAlerts.length}
              </span>
              {totalAlertPages > 1 && (
                <div className="flex items-center gap-1.5">
                  <Button variant="outline" size="sm" className="h-7 text-xs" disabled={currentPage <= 1} onClick={() => setAlertsPage((p) => Math.max(1, p - 1))}>
                    Previous
                  </Button>
                  <span className="px-1 font-mono text-xs">{currentPage} / {totalAlertPages}</span>
                  <Button variant="outline" size="sm" className="h-7 text-xs" disabled={currentPage >= totalAlertPages} onClick={() => setAlertsPage((p) => Math.min(totalAlertPages, p + 1))}>
                    Next
                  </Button>
                </div>
              )}
            </div>
          </>
        )}
      </Panel>

      <Panel title="Processing pipeline" subtitle="Wazuh Alert Collection → Alert Correlation → Incident Prioritisation → Explainable AI → Analyst Investigation">
        <PipelineFlow />
      </Panel>
    </div>
  );
}
