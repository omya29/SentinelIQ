import { createFileRoute, Link } from "@tanstack/react-router";
import { Fragment, useMemo, useState } from "react";
import { ArrowUpDown, ChevronDown, ChevronUp, ExternalLink, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { JsonViewer } from "@/components/soc/json-viewer";
import {
  CorrelationBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
  SourceBadge,
} from "@/components/soc/primitives";
import { useAlerts } from "@/lib/sentineliq/hooks";
import {
  SEVERITY_ORDER,
  eventTypeLabel,
  formatDateTimeWithZone,
  severityMeta,
  valueOrUnavailable,
} from "@/lib/sentineliq/display";
import type { TimeRange } from "@/lib/sentineliq/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/alerts")({
  head: () => ({
    meta: [
      { title: "Wazuh Alerts — SentinelIQ" },
      {
        name: "description",
        content: "Normalized Wazuh alerts ingested by SentinelIQ with filtering, sorting, pagination and raw event inspection.",
      },
      { property: "og:title", content: "Wazuh Alerts — SentinelIQ" },
      {
        property: "og:description",
        content: "Raw Wazuh alerts received by the SentinelIQ backend, filterable by severity, host, time range and correlation status.",
      },
    ],
  }),
  component: AlertsPage,
});

type SortKey = "timestamp_desc" | "timestamp_asc" | "severity_desc" | "rule_level_desc" | "rule_id_asc" | "host_asc";

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function AlertsPage() {
  const [timeRange, setTimeRange] = useState<TimeRange | "all">("all");
  const { data, isLoading, refetch } = useAlerts(timeRange);
  const alerts = data?.data ?? [];

  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("all");
  const [corr, setCorr] = useState("all");
  const [host, setHost] = useState("all");
  const [sort, setSort] = useState<SortKey>("timestamp_desc");
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [open, setOpen] = useState<string | null>(null);

  const hosts = useMemo(() => [...new Set(alerts.map((a) => a.host).filter(Boolean))].sort(), [alerts]);

  const rows = useMemo(() => {
    const query = q.trim().toLowerCase();
    const filtered = alerts
      .filter((a) => severity === "all" || a.severity === severity)
      .filter((a) => corr === "all" || a.correlation_status === corr)
      .filter((a) => host === "all" || a.host === host)
      .filter((a) =>
        query
          ? `${a.id} ${a.rule_id} ${a.rule_description} ${a.host} ${a.agent} ${a.source_ip ?? ""} ${a.destination_ip ?? ""} ${a.username ?? ""} ${a.event_type}`
              .toLowerCase()
              .includes(query)
          : true,
      );

    return filtered.sort((a, b) => {
      switch (sort) {
        case "timestamp_asc":
          return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
        case "severity_desc":
          return (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || b.rule_level - a.rule_level;
        case "rule_level_desc":
          return b.rule_level - a.rule_level || new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
        case "rule_id_asc":
          return a.rule_id.localeCompare(b.rule_id, undefined, { numeric: true });
        case "host_asc":
          return a.host.localeCompare(b.host);
        default:
          return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
      }
    });
  }, [alerts, severity, corr, host, q, sort]);

  const pageCount = Math.max(1, Math.ceil(rows.length / perPage));
  const current = Math.min(page, pageCount);
  const paginated = rows.slice((current - 1) * perPage, current * perPage);

  const resetFilters = () => {
    setQ("");
    setSeverity("all");
    setCorr("all");
    setHost("all");
    setTimeRange("all");
    setSort("timestamp_desc");
    setPage(1);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Operations · Ingestion"
        title="Wazuh Alerts"
        description="Normalized alerts ingested from the Wazuh Indexer by SentinelIQ FastAPI. Expand any row to inspect original rule text, normalized fields, endpoints, incident linkage and raw JSON."
        actions={<SourceBadge source={data?.source} error={data?.error} />}
      />

      <Panel title="Filters & sorting" bodyClassName="p-3">
        <div className="grid gap-2 md:grid-cols-3 xl:grid-cols-6">
          <div className="relative md:col-span-2">
            <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" aria-hidden />
            <Input
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(1);
              }}
              placeholder="Search ID, rule, description, host, IP, user…"
              className="h-9 pl-8 text-xs"
            />
          </div>
          <Select value={timeRange} onValueChange={(v) => { setTimeRange(v as TimeRange | "all"); setPage(1); }}>
            <SelectTrigger className="h-9 text-xs"><SelectValue placeholder="Time range" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All time</SelectItem>
              <SelectItem value="24h">Last 24 hours</SelectItem>
              <SelectItem value="7d">Last 7 days</SelectItem>
              <SelectItem value="30d">Last 30 days</SelectItem>
            </SelectContent>
          </Select>
          <Select value={severity} onValueChange={(v) => { setSeverity(v); setPage(1); }}>
            <SelectTrigger className="h-9 text-xs"><SelectValue placeholder="Severity" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All severities</SelectItem>
              {SEVERITY_ORDER.map((s) => (
                <SelectItem key={s} value={s}>{severityMeta[s].label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={host} onValueChange={(v) => { setHost(v); setPage(1); }}>
            <SelectTrigger className="h-9 text-xs"><SelectValue placeholder="Host" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All hosts</SelectItem>
              {hosts.map((h) => (
                <SelectItem key={h} value={h}>{h}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={corr} onValueChange={(v) => { setCorr(v); setPage(1); }}>
            <SelectTrigger className="h-9 text-xs"><SelectValue placeholder="Alert status" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All alert statuses</SelectItem>
              <SelectItem value="part_of_incident">Part of incident</SelectItem>
              <SelectItem value="correlated">Correlated</SelectItem>
              <SelectItem value="uncorrelated">Uncorrelated</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Select value={sort} onValueChange={(v) => setSort(v as SortKey)}>
            <SelectTrigger className="h-8 w-52 text-xs">
              <ArrowUpDown className="size-3.5 text-muted-foreground" aria-hidden />
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="timestamp_desc">Sort: newest first</SelectItem>
              <SelectItem value="timestamp_asc">Sort: oldest first</SelectItem>
              <SelectItem value="severity_desc">Sort: highest severity</SelectItem>
              <SelectItem value="rule_level_desc">Sort: Wazuh rule level</SelectItem>
              <SelectItem value="rule_id_asc">Sort: rule ID</SelectItem>
              <SelectItem value="host_asc">Sort: host name</SelectItem>
            </SelectContent>
          </Select>
          <Select value={String(perPage)} onValueChange={(v) => { setPerPage(Number(v)); setPage(1); }}>
            <SelectTrigger className="h-8 w-32 text-xs"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="15">15 / page</SelectItem>
              <SelectItem value="20">20 / page</SelectItem>
              <SelectItem value="50">50 / page</SelectItem>
            </SelectContent>
          </Select>
          <Button variant="ghost" size="sm" className="h-8 text-xs" onClick={resetFilters}>
            Reset filters
          </Button>
          <span className="ml-auto font-mono text-xs text-muted-foreground">
            {rows.length} of {alerts.length} alerts
          </span>
        </div>
      </Panel>

      <Panel bodyClassName="p-0" title="Alert stream" subtitle="Click any row to expand structured Wazuh evidence">
        {isLoading ? (
          <div className="p-4">
            <LoadingState label="Loading Wazuh alerts…" />
          </div>
        ) : data?.error ? (
          <div className="p-4">
            <ErrorState title="Unable to load alerts" detail={data.error} onRetry={() => void refetch()} />
          </div>
        ) : rows.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No alerts match the current filters"
              description="Try adjusting your search query, severity, host, or time window."
              action={
                <Button variant="outline" size="sm" className="h-7 text-xs" onClick={resetFilters}>
                  Clear filters
                </Button>
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[1040px] text-left text-[13px]">
                <thead className="border-b border-border bg-surface">
                  <tr className="label-caps">
                    <th className="px-4 py-2 font-medium">Timestamp</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Rule ID</th>
                    <th className="px-3 py-2 font-medium">Event type</th>
                    <th className="px-3 py-2 font-medium">Source IP</th>
                    <th className="px-3 py-2 font-medium">Affected host</th>
                    <th className="px-3 py-2 font-medium">Alert status</th>
                    <th className="px-3 py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {paginated.map((a) => {
                    const isOpen = open === a.id;
                    return (
                      <Fragment key={a.id}>
                        <tr
                          onClick={() => setOpen(isOpen ? null : a.id)}
                          className={cn("cursor-pointer border-b border-border hover:bg-accent/40", isOpen && "bg-accent/25")}
                        >
                          <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-muted-foreground">
                            {formatDateTimeWithZone(a.timestamp)}
                          </td>
                          <td className="px-3 py-2">
                            <SeverityBadge severity={a.severity} />
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-foreground">
                            {valueOrUnavailable(a.rule_id)}
                            <span className="ml-1.5 text-[10px] text-muted-foreground">L{a.rule_level}</span>
                          </td>
                          <td className="px-3 py-2 text-xs text-muted-foreground">{eventTypeLabel(a.event_type)}</td>
                          <td className="px-3 py-2 font-mono text-xs text-muted-foreground">
                            {valueOrUnavailable(a.source_ip)}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs text-foreground">{valueOrUnavailable(a.host)}</td>
                          <td className="px-3 py-2">
                            <CorrelationBadge status={a.correlation_status} />
                          </td>
                          <td className="px-3 py-2 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              {a.incident_id && (
                                <Link
                                  to="/incidents/$incidentId"
                                  params={{ incidentId: a.incident_id }}
                                  onClick={(e) => e.stopPropagation()}
                                  className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 font-mono text-[11px] text-primary hover:bg-accent"
                                >
                                  #{a.incident_id}
                                  <ExternalLink className="size-3" aria-hidden />
                                </Link>
                              )}
                              <button
                                type="button"
                                aria-expanded={isOpen}
                                aria-label={isOpen ? "Collapse alert details" : "Expand alert details"}
                                className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                              >
                                {isOpen ? "Hide" : "Inspect"}
                                {isOpen ? <ChevronUp className="size-3" aria-hidden /> : <ChevronDown className="size-3" aria-hidden />}
                              </button>
                            </div>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="border-b border-border bg-surface/70">
                            <td colSpan={8} className="space-y-3 px-4 py-3">
                              <div className="grid gap-3 lg:grid-cols-2">
                                <div className="rounded-sm border border-border bg-card/70 p-3 text-xs">
                                  <p className="label-caps">Original Wazuh rule description</p>
                                  <p className="mt-1 text-sm text-foreground">{valueOrUnavailable(a.rule_description)}</p>
                                  <div className="mt-3 grid grid-cols-2 gap-3 border-t border-border pt-2.5">
                                    <div>
                                      <p className="label-caps">Rule ID</p>
                                      <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.rule_id)}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Wazuh rule level</p>
                                      <p className="mt-0.5 font-mono text-foreground">{a.rule_level}</p>
                                    </div>
                                  </div>
                                </div>

                                <div className="rounded-sm border border-border bg-card/70 p-3 text-xs">
                                  <p className="label-caps">Normalised event fields</p>
                                  <div className="mt-2 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                                    <div>
                                      <p className="label-caps">Alert ID</p>
                                      <p className="mt-0.5 font-mono text-foreground">#{a.id}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Event type</p>
                                      <p className="mt-0.5 text-foreground">{eventTypeLabel(a.event_type)}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Username</p>
                                      <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.username)}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Source IP</p>
                                      <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.source_ip)}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Destination IP</p>
                                      <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.destination_ip)}</p>
                                    </div>
                                    <div>
                                      <p className="label-caps">Agent / Host</p>
                                      <p className="mt-0.5 font-mono text-foreground">{valueOrUnavailable(a.agent)}</p>
                                    </div>
                                  </div>
                                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2.5">
                                    <span className="label-caps">Related incident</span>
                                    {a.incident_id ? (
                                      <Link
                                        to="/incidents/$incidentId"
                                        params={{ incidentId: a.incident_id }}
                                        className="inline-flex items-center gap-1 font-mono text-xs text-primary hover:underline"
                                      >
                                        Investigate incident #{a.incident_id} <ExternalLink className="size-3" aria-hidden />
                                      </Link>
                                    ) : (
                                      <span className="text-muted-foreground">Not correlated into an incident</span>
                                    )}
                                  </div>
                                </div>
                              </div>

                              <JsonViewer data={a.raw} label="Raw Wazuh event JSON" />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border bg-surface px-4 py-2 text-xs text-muted-foreground">
              <span>
                Showing {(current - 1) * perPage + 1}–{Math.min(current * perPage, rows.length)} of {rows.length} alerts · Page {current} of {pageCount}
              </span>
              <div className="flex items-center gap-1.5">
                <Button variant="outline" size="sm" className="h-7 text-xs" disabled={current <= 1} onClick={() => setPage(current - 1)}>
                  Previous
                </Button>
                <Button variant="outline" size="sm" className="h-7 text-xs" disabled={current >= pageCount} onClick={() => setPage(current + 1)}>
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}
