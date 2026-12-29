import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { ArrowDown, Clock, ExternalLink, Info, Layers, Network, Server } from "lucide-react";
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
  useCorrelationGroups,
  useIncidentAlerts,
  useIncidentCorrelation,
  useIncidents,
} from "@/lib/sentineliq/hooks";
import {
  eventTypeLabel,
  formatDateTimeWithZone,
  formatDuration,
  formatTime,
  formatTimeGap,
  severityMeta,
  valueOrUnavailable,
} from "@/lib/sentineliq/display";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/correlations")({
  head: () => ({
    meta: [
      { title: "Alert Correlation — SentinelIQ" },
      {
        name: "description",
        content: "Explore how SentinelIQ groups related Wazuh alerts from the same host within a 5-minute window into incidents.",
      },
      { property: "og:title", content: "Alert Correlation — SentinelIQ" },
      {
        property: "og:description",
        content: "Host-based correlation view with chronological alert timelines and time-gap details.",
      },
    ],
  }),
  component: CorrelationsPage,
});

function CorrelationsPage() {
  const groupsQuery = useCorrelationGroups();
  const incidentsQuery = useIncidents();

  const groups = groupsQuery.data?.data ?? [];
  const incidents = incidentsQuery.data?.data ?? [];

  const [selectedHost, setSelectedHost] = useState("all");
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");

  const hasBulkGroups = !groupsQuery.data?.error && groups.length > 0;

  const hosts = useMemo(() => {
    const set = new Set<string>(incidents.map((i) => i.host).filter(Boolean));
    for (const g of groups) {
      for (const h of g.hosts) set.add(h);
    }
    return [...set].sort();
  }, [incidents, groups]);

  const filteredIncidents = useMemo(
    () =>
      incidents
        .filter((i) => selectedHost === "all" || i.host === selectedHost)
        .sort((a, b) => new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime()),
    [incidents, selectedHost],
  );

  const incidentsByHost = useMemo(() => {
    const map = new Map<string, typeof filteredIncidents>();
    for (const inc of filteredIncidents) {
      const list = map.get(inc.host) ?? [];
      list.push(inc);
      map.set(inc.host, list);
    }
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [filteredIncidents]);

  const activeIncidentId =
    selectedIncidentId && filteredIncidents.some((i) => i.id === selectedIncidentId)
      ? selectedIncidentId
      : filteredIncidents[0]?.id ?? "";

  const activeIncident = filteredIncidents.find((i) => i.id === activeIncidentId) ?? null;
  const activeCorrQuery = useIncidentCorrelation(activeIncidentId);
  const activeAlertsQuery = useIncidentAlerts(activeIncidentId);

  const activeCorr = activeCorrQuery.data?.data ?? null;
  const activeAlerts = activeAlertsQuery.data?.data ?? [];

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Analysis"
        title="Alert Correlation"
        description="Visualizes how individual Wazuh alerts are grouped into correlated incidents using host-based temporal proximity."
        actions={<SourceBadge source={incidentsQuery.data?.source ?? groupsQuery.data?.source} error={incidentsQuery.data?.error} />}
      />

      {/* Explicit correlation rule explanation */}
      <div className="panel flex flex-wrap items-start justify-between gap-3 px-4 py-3 text-xs">
        <div className="flex items-start gap-2.5">
          <Info className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
          <div>
            <p className="font-semibold text-foreground">Current correlation rule</p>
            <p className="mt-0.5 text-muted-foreground">
              Related alerts from the <strong className="text-foreground">same host</strong> occurring within a configured
              time window of <strong className="text-foreground">5 minutes</strong> are grouped into a single incident.
              Relationships shown below reflect only actual linked alerts stored in PostgreSQL.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="label-caps">Filter host</span>
          <select
            aria-label="Filter correlations by host"
            value={selectedHost}
            onChange={(e) => {
              setSelectedHost(e.target.value);
              setSelectedIncidentId("");
            }}
            className="h-8 rounded-sm border border-input bg-background px-2 font-mono text-xs text-foreground outline-none focus:border-ring"
          >
            <option value="all">All hosts ({hosts.length})</option>
            {hosts.map((h) => (
              <option key={h} value={h}>{h}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Notice when bulk /api/correlations endpoint is unavailable on live backend */}
      {groupsQuery.data?.error && !incidentsQuery.data?.error && (
        <div className="flex items-center gap-2 rounded-md border border-border bg-surface/60 px-3.5 py-2 text-[11px] text-muted-foreground">
          <Network className="size-3.5 shrink-0 text-primary" aria-hidden />
          <span>
            Bulk endpoint <span className="font-mono text-foreground">GET /api/correlations</span> is not exposed by this
            backend ({groupsQuery.data.error}). Showing real host-grouped incidents and loading per-incident grouping
            detail from <span className="font-mono text-foreground">GET /api/incidents/&#123;id&#125;/correlation</span> and{" "}
            <span className="font-mono text-foreground">/alerts</span>.
          </span>
        </div>
      )}

      {incidentsQuery.isLoading ? (
        <LoadingState label="Loading correlated incidents…" />
      ) : incidentsQuery.data?.error ? (
        <ErrorState
          title="Unable to load correlated incidents"
          detail={incidentsQuery.data.error}
          onRetry={() => void incidentsQuery.refetch()}
        />
      ) : filteredIncidents.length === 0 ? (
        <EmptyState
          title="No correlated incidents available"
          description="Ingest and correlate Wazuh alerts to inspect host-based grouping relationships."
        />
      ) : (
        <div className="grid gap-4 xl:grid-cols-12">
          {/* Left: Host-based grouping & incident list */}
          <Panel
            title="Host-based incident groups"
            subtitle={`${filteredIncidents.length} incident${filteredIncidents.length === 1 ? "" : "s"} across ${incidentsByHost.length} host${incidentsByHost.length === 1 ? "" : "s"}`}
            className="xl:col-span-5"
            bodyClassName="max-h-[680px] space-y-4 overflow-y-auto p-3"
          >
            {incidentsByHost.map(([hostName, hostIncidents]) => (
              <div key={hostName} className="space-y-1.5">
                <div className="flex items-center justify-between px-1">
                  <span className="flex items-center gap-1.5 font-mono text-xs font-semibold text-foreground">
                    <Server className="size-3.5 text-primary" aria-hidden />
                    {hostName}
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {hostIncidents.length} inc · {hostIncidents.reduce((sum, i) => sum + i.alert_count, 0)} alerts
                  </span>
                </div>
                <ul className="space-y-1.5">
                  {hostIncidents.map((inc) => {
                    const selected = inc.id === activeIncidentId;
                    return (
                      <li key={inc.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedIncidentId(inc.id)}
                          className={cn(
                            "w-full rounded-sm border p-2.5 text-left transition-colors",
                            selected
                              ? "border-primary/60 bg-primary/10"
                              : "border-border bg-surface/50 hover:border-border-strong hover:bg-accent/35",
                          )}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-primary">INC #{inc.id}</span>
                            <div className="flex items-center gap-1.5">
                              <SeverityBadge severity={inc.severity} />
                              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground">
                                <Layers className="size-3" aria-hidden />
                                {inc.alert_count}
                              </span>
                            </div>
                          </div>
                          <p className="mt-1 truncate text-xs text-foreground">{inc.title}</p>
                          <p className="mt-1 flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
                            <Clock className="size-3" aria-hidden />
                            <span>
                              {formatTime(inc.first_seen)} → {formatTime(inc.last_seen)} IST ({formatDuration(inc.first_seen, inc.last_seen)})
                            </span>
                          </p>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </Panel>

          {/* Right: Incident-to-alert relationship & chronological timeline */}
          <div className="space-y-4 xl:col-span-7">
            {activeIncident ? (
              <>
                <Panel
                  title={`Incident #${activeIncident.id} — Correlation flow`}
                  subtitle={`${activeIncident.alert_count} alerts grouped on host ${activeIncident.host}`}
                  actions={
                    <Link
                      to="/incidents/$incidentId"
                      params={{ incidentId: activeIncident.id }}
                      className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
                    >
                      Open investigation <ExternalLink className="size-3" aria-hidden />
                    </Link>
                  }
                >
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <KeyValue label="Host" value={activeIncident.host} mono />
                    <KeyValue label="Source IP" value={valueOrUnavailable(activeIncident.source_ip)} mono />
                    <KeyValue label="Alerts in group" value={`${activeIncident.alert_count} alerts`} mono />
                    <KeyValue label="Status" value={<StatusBadge status={activeIncident.status} />} />
                  </div>

                  {/* Grouping reasons */}
                  <div className="mt-4 border-t border-border pt-3">
                    <p className="label-caps mb-2">Correlation reason</p>
                    {activeCorrQuery.isLoading ? (
                      <LoadingState label="Loading correlation reasoning…" className="min-h-16 py-2" />
                    ) : activeCorr ? (
                      <div className="space-y-1">
                        {activeCorr.reasons.map((r, i) => (
                          <div key={r.label}>
                            <div className="rounded-sm border border-border bg-surface px-3 py-2 text-xs">
                              <p className="font-medium text-foreground">{r.label}</p>
                              <p className="mt-0.5 text-[11px] text-muted-foreground">{r.detail}</p>
                            </div>
                            {i < activeCorr.reasons.length - 1 && (
                              <ArrowDown className="mx-auto my-0.5 size-3 text-muted-foreground" aria-hidden />
                            )}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-muted-foreground">
                        Alerts sharing host <span className="font-mono text-foreground">{activeIncident.host}</span> with
                        consecutive gaps ≤ 5 minutes.
                      </p>
                    )}
                  </div>
                </Panel>

                <Panel
                  title="Chronological alert timeline"
                  subtitle={`Actual timestamps and time gaps between consecutive alerts linked to #${activeIncident.id}`}
                  bodyClassName="p-0"
                >
                  {activeAlertsQuery.isLoading ? (
                    <div className="p-4">
                      <LoadingState label="Loading linked alerts…" />
                    </div>
                  ) : activeAlertsQuery.data?.error ? (
                    <div className="p-4">
                      <ErrorState
                        title="Unable to load linked alerts"
                        detail={activeAlertsQuery.data.error}
                        onRetry={() => void activeAlertsQuery.refetch()}
                      />
                    </div>
                  ) : activeAlerts.length === 0 ? (
                    <div className="p-4">
                      <EmptyState title="No alerts linked to this incident" />
                    </div>
                  ) : (
                    <ol className="divide-y divide-border">
                      {activeAlerts.map((a, i) => {
                        const prev = i > 0 ? activeAlerts[i - 1] : null;
                        return (
                          <li key={a.id} className="flex gap-3 px-4 py-2.5 text-xs">
                            <div className="flex w-20 shrink-0 flex-col items-end font-mono">
                              <span className="text-foreground">{formatTime(a.timestamp)}</span>
                              <span className="text-[10px] text-muted-foreground">
                                {prev ? formatTimeGap(prev.timestamp, a.timestamp) : "start"}
                              </span>
                            </div>
                            <div className="flex flex-col items-center pt-1">
                              <span className={cn("size-2 rounded-full", severityMeta[a.severity].bar)} aria-hidden />
                              {i < activeAlerts.length - 1 && <span className="mt-1 flex-1 w-px bg-border" aria-hidden />}
                            </div>
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[11px] font-medium text-primary">#{a.id}</span>
                                <SeverityBadge severity={a.severity} />
                                <span className="font-mono text-[11px] text-muted-foreground">rule {a.rule_id}</span>
                                <span className="text-[11px] text-muted-foreground">{eventTypeLabel(a.event_type)}</span>
                              </div>
                              <p className="mt-0.5 text-foreground">{valueOrUnavailable(a.rule_description)}</p>
                              <p className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                                Host {valueOrUnavailable(a.host)} · Source {valueOrUnavailable(a.source_ip)} ·{" "}
                                {prev ? `Within 5m window (${formatTimeGap(prev.timestamp, a.timestamp)} after previous alert)` : `Window anchor · ${formatDateTimeWithZone(a.timestamp)}`}
                              </p>
                            </div>
                          </li>
                        );
                      })}
                    </ol>
                  )}
                </Panel>
              </>
            ) : (
              <EmptyState title="Select an incident to inspect its correlation timeline" />
            )}
          </div>
        </div>
      )}

      {/* When bulk /api/correlations groups exist (e.g. demo mode), also expose the summary cards */}
      {hasBulkGroups && (
        <Panel title="Correlation group summaries" subtitle="Returned directly by /api/correlations (demo / bulk feed)">
          <div className="grid gap-3 md:grid-cols-2">
            {groups
              .filter((g) => selectedHost === "all" || g.hosts.includes(selectedHost))
              .map((g) => (
                <div key={g.id} className="rounded-sm border border-border bg-surface/50 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-foreground">{g.id}</span>
                    {g.incident_id && (
                      <Link to="/incidents/$incidentId" params={{ incidentId: g.incident_id }} className="font-mono text-primary hover:underline">
                        {g.incident_id}
                      </Link>
                    )}
                  </div>
                  <p className="mt-1 text-muted-foreground">
                    {g.alert_count} alerts · {g.window_minutes}m window · {formatDuration(g.first_seen, g.last_seen)} span
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                    Hosts: {g.hosts.join(", ") || "Not available"} · Sources: {g.source_ips.join(", ") || "Not available"}
                  </p>
                </div>
              ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
