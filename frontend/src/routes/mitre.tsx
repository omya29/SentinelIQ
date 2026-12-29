import { createFileRoute, Link } from "@tanstack/react-router";
import { useQueries } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { ExternalLink, Grid3x3, Info } from "lucide-react";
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
import { getIncidentMitre } from "@/lib/sentineliq/api";
import { useDashboardMetrics, useIncidents } from "@/lib/sentineliq/hooks";
import { useMode } from "@/lib/sentineliq/mode";
import { formatDateTimeWithZone, formatMitreRuleScore, valueOrUnavailable } from "@/lib/sentineliq/display";
import type { Incident, MitreTechnique } from "@/lib/sentineliq/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/mitre")({
  head: () => ({
    meta: [
      { title: "MITRE ATT&CK Context — SentinelIQ" },
      {
        name: "description",
        content: "Explore MITRE ATT&CK techniques, tactics, supporting alert evidence and associated incidents from backend-provided mappings.",
      },
      { property: "og:title", content: "MITRE ATT&CK Context — SentinelIQ" },
      {
        property: "og:description",
        content: "Techniques, tactics, evidence and incident relationships observed in the lab environment.",
      },
    ],
  }),
  component: MitrePage,
});

interface AggregatedTechnique {
  technique_id: string;
  name: string;
  tactics: string[];
  incidents: Incident[];
  totalAlerts: number;
  evidences: string[];
  ruleScores: number[];
}

function MitrePage() {
  const { mode } = useMode();
  const metricsQuery = useDashboardMetrics();
  const incidentsQuery = useIncidents();
  const [selectedId, setSelectedId] = useState<string>("");
  const [showUnmapped, setShowUnmapped] = useState(false);

  const incidents = incidentsQuery.data?.data ?? [];
  const distribution = metricsQuery.data?.data?.mitre_distribution ?? [];

  const mappedIncidents = useMemo(
    () => incidents.filter((inc) => inc.mitre_techniques.length > 0),
    [incidents],
  );

  // Fetch real per-incident MITRE details (tactic, evidence, rule weight) for mapped incidents only.
  const detailQueries = useQueries({
    queries: mappedIncidents.map((inc) => ({
      queryKey: ["incident-mitre", mode, inc.id],
      queryFn: () => getIncidentMitre(mode, inc.id),
      staleTime: 60_000,
    })),
  });

  const isDetailsLoading = detailQueries.some((q) => q.isLoading);

  const techniques = useMemo<AggregatedTechnique[]>(() => {
    const map = new Map<string, AggregatedTechnique>();

    for (const d of distribution) {
      map.set(d.technique_id, {
        technique_id: d.technique_id,
        name: d.name,
        tactics: [],
        incidents: [],
        totalAlerts: 0,
        evidences: [],
        ruleScores: [],
      });
    }

    mappedIncidents.forEach((inc, idx) => {
      const rows: MitreTechnique[] = detailQueries[idx]?.data?.data ?? [];
      for (const tid of inc.mitre_techniques) {
        const entry = map.get(tid) ?? {
          technique_id: tid,
          name: tid,
          tactics: [],
          incidents: [],
          totalAlerts: 0,
          evidences: [],
          ruleScores: [],
        };
        if (!entry.incidents.some((existing) => existing.id === inc.id)) {
          entry.incidents.push(inc);
          entry.totalAlerts += inc.alert_count;
        }
        map.set(tid, entry);
      }

      for (const t of rows) {
        const entry = map.get(t.technique_id) ?? {
          technique_id: t.technique_id,
          name: t.name,
          tactics: [],
          incidents: [],
          totalAlerts: 0,
          evidences: [],
          ruleScores: [],
        };
        if (t.name && entry.name === entry.technique_id) entry.name = t.name;
        if (t.tactic && !entry.tactics.includes(t.tactic)) entry.tactics.push(t.tactic);
        if (t.evidence) {
          for (const part of t.evidence.split(";").map((p) => p.trim()).filter(Boolean)) {
            if (!entry.evidences.includes(part)) entry.evidences.push(part);
          }
        }
        if (t.confidence != null && !entry.ruleScores.includes(t.confidence)) {
          entry.ruleScores.push(t.confidence);
        }
        map.set(t.technique_id, entry);
      }
    });

    return [...map.values()].sort((a, b) => b.incidents.length - a.incidents.length || a.technique_id.localeCompare(b.technique_id));
  }, [distribution, mappedIncidents, detailQueries]);

  const activeTech = techniques.find((t) => t.technique_id === selectedId) ?? techniques[0] ?? null;
  const maxIncidents = Math.max(1, ...techniques.map((t) => t.incidents.length));
  const matrixIncidents = showUnmapped ? incidents : mappedIncidents;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Analysis"
        title="MITRE ATT&CK"
        description="Explore techniques mapped by the SentinelIQ backend from Wazuh alert descriptions. Select a technique to inspect tactics, associated incidents, alert counts and supporting evidence."
        actions={<SourceBadge source={incidentsQuery.data?.source ?? metricsQuery.data?.source} error={incidentsQuery.data?.error} />}
      />

      <div className="panel flex items-start gap-2.5 px-4 py-3 text-xs">
        <Info className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
        <p className="text-muted-foreground">
          <strong className="font-medium text-foreground">Mapping method:</strong> Backend rule-based keyword matching
          against Wazuh alert descriptions. Quoted strings represent <strong className="text-foreground">observed alert evidence</strong>;
          technique IDs and tactics are <strong className="text-foreground">inferred contextual mappings</strong>, not proof of confirmed adversary intent.
        </p>
      </div>

      {incidentsQuery.isLoading || metricsQuery.isLoading ? (
        <LoadingState label="Loading MITRE ATT&CK mappings…" />
      ) : incidentsQuery.data?.error ? (
        <ErrorState
          title="Unable to load MITRE mappings"
          detail={incidentsQuery.data.error}
          onRetry={() => {
            void incidentsQuery.refetch();
            void metricsQuery.refetch();
          }}
        />
      ) : techniques.length === 0 ? (
        <EmptyState
          title="No MITRE ATT&CK techniques mapped"
          description="None of the current incidents matched the backend MITRE rule patterns."
        />
      ) : (
        <div className="grid gap-4 xl:grid-cols-12">
          {/* Technique list */}
          <Panel
            title="Mapped techniques"
            subtitle={`${techniques.length} technique${techniques.length === 1 ? "" : "s"} observed across ${mappedIncidents.length} incident${mappedIncidents.length === 1 ? "" : "s"}`}
            className="xl:col-span-6"
            bodyClassName="p-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full min-w-[540px] text-left text-[13px]">
                <thead className="border-b border-border bg-surface">
                  <tr className="label-caps">
                    <th className="px-4 py-2 font-medium">Technique</th>
                    <th className="px-3 py-2 font-medium">Tactic</th>
                    <th className="px-3 py-2 text-right font-medium">Incidents</th>
                    <th className="px-3 py-2 text-right font-medium">Alerts</th>
                  </tr>
                </thead>
                <tbody>
                  {techniques.map((t) => {
                    const selected = activeTech?.technique_id === t.technique_id;
                    return (
                      <tr
                        key={t.technique_id}
                        onClick={() => setSelectedId(t.technique_id)}
                        className={cn(
                          "cursor-pointer border-b border-border last:border-0 transition-colors",
                          selected ? "bg-primary/10" : "hover:bg-accent/40",
                        )}
                      >
                        <td className="px-4 py-2.5">
                          <div className="font-mono text-xs font-semibold text-primary">{t.technique_id}</div>
                          <div className="text-xs text-foreground">{t.name}</div>
                          <div className="mt-1.5 h-1 w-full max-w-44 overflow-hidden rounded-full bg-secondary">
                            <div
                              className="h-full rounded-full bg-primary"
                              style={{ width: `${Math.round((t.incidents.length / maxIncidents) * 100)}%` }}
                            />
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-xs text-muted-foreground">
                          {t.tactics.length > 0 ? t.tactics.join(", ") : isDetailsLoading ? "Loading…" : "Not available"}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-xs font-medium text-foreground">
                          {t.incidents.length}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-xs text-muted-foreground">
                          {t.totalAlerts}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Technique detail panel */}
          <Panel
            title={
              activeTech ? (
                <span className="flex items-center gap-2">
                  <Grid3x3 className="size-4 text-primary" aria-hidden />
                  <span className="font-mono text-primary">{activeTech.technique_id}</span>
                  <span>{activeTech.name}</span>
                </span>
              ) : (
                "Technique detail"
              )
            }
            subtitle="Selected technique breakdown, evidence and associated incidents"
            className="xl:col-span-6"
          >
            {!activeTech ? (
              <EmptyState title="Select a technique row to inspect its details" />
            ) : (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <KeyValue label="Technique ID" value={activeTech.technique_id} mono />
                  <KeyValue label="Incidents" value={activeTech.incidents.length} mono />
                  <KeyValue label="Associated alerts" value={activeTech.totalAlerts} mono />
                  <KeyValue
                    label="Rule weight"
                    value={activeTech.ruleScores[0] != null ? (formatMitreRuleScore(activeTech.ruleScores[0]) ?? "Not available") : "Not available"}
                    mono
                  />
                </div>

                <div className="grid gap-3 border-t border-border pt-3 sm:grid-cols-2">
                  <div>
                    <p className="label-caps">Tactic(s)</p>
                    <p className="mt-1 text-xs text-foreground">
                      {activeTech.tactics.length > 0 ? activeTech.tactics.join(" · ") : isDetailsLoading ? "Loading…" : "Not available"}
                    </p>
                  </div>
                  <div>
                    <p className="label-caps">Mapping method</p>
                    <p className="mt-1 text-xs text-muted-foreground">Rule-based keyword match on Wazuh alert descriptions</p>
                  </div>
                </div>

                <div className="border-t border-border pt-3">
                  <p className="label-caps">Observed supporting alert evidence</p>
                  {isDetailsLoading && activeTech.evidences.length === 0 ? (
                    <LoadingState label="Loading evidence…" className="min-h-12 py-2" />
                  ) : activeTech.evidences.length === 0 ? (
                    <p className="mt-1 text-xs text-muted-foreground">Not available</p>
                  ) : (
                    <ul className="mt-1.5 space-y-1">
                      {activeTech.evidences.slice(0, 6).map((ev) => (
                        <li key={ev} className="rounded-sm border border-border bg-surface px-2.5 py-1.5 font-mono text-[11px] text-foreground">
                          {ev}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="border-t border-border pt-3">
                  <p className="label-caps mb-1.5">Associated incidents ({activeTech.incidents.length})</p>
                  <ul className="max-h-60 space-y-1.5 overflow-y-auto pr-1">
                    {activeTech.incidents
                      .sort((a, b) => b.priority_score - a.priority_score)
                      .map((inc) => (
                        <li key={inc.id}>
                          <Link
                            to="/incidents/$incidentId"
                            params={{ incidentId: inc.id }}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border bg-surface/60 px-2.5 py-2 text-xs transition-colors hover:border-border-strong hover:bg-accent/40"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-semibold text-primary">#{inc.id}</span>
                                <SeverityBadge severity={inc.severity} />
                                <StatusBadge status={inc.status} />
                              </div>
                              <p className="mt-0.5 truncate text-muted-foreground">
                                {valueOrUnavailable(inc.host)} · {inc.alert_count} alerts · {formatDateTimeWithZone(inc.last_seen)}
                              </p>
                            </div>
                            <ExternalLink className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
                          </Link>
                        </li>
                      ))}
                  </ul>
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* Incident ↔ technique matrix */}
      {techniques.length > 0 && (
        <Panel
          title="Incident ↔ technique matrix"
          subtitle={`${matrixIncidents.length} incident${matrixIncidents.length === 1 ? "" : "s"} displayed`}
          bodyClassName="p-0"
          actions={
            <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground">
              <input
                type="checkbox"
                checked={showUnmapped}
                onChange={(e) => setShowUnmapped(e.target.checked)}
                className="accent-primary"
              />
              Include unmapped ({incidents.length - mappedIncidents.length})
            </label>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-[13px]">
              <thead className="border-b border-border bg-surface">
                <tr className="label-caps">
                  <th className="px-4 py-2 font-medium">Incident</th>
                  <th className="px-3 py-2 font-medium">Host</th>
                  <th className="px-3 py-2 font-medium">Severity</th>
                  {techniques.map((t) => (
                    <th key={t.technique_id} className="px-3 py-2 text-center font-mono font-medium">
                      {t.technique_id}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {matrixIncidents.map((inc) => (
                  <tr key={inc.id} className="border-b border-border last:border-0 hover:bg-accent/30">
                    <td className="px-4 py-2">
                      <Link to="/incidents/$incidentId" params={{ incidentId: inc.id }} className="font-mono text-xs text-primary hover:underline">
                        #{inc.id}
                      </Link>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-muted-foreground">{inc.host}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={inc.severity} /></td>
                    {techniques.map((t) => (
                      <td key={t.technique_id} className="px-3 py-2 text-center">
                        {inc.mitre_techniques.includes(t.technique_id) ? (
                          <span
                            title={`${t.technique_id} mapped on incident #${inc.id}`}
                            className="inline-block size-3 rounded-sm bg-primary"
                            aria-label="mapped"
                          />
                        ) : (
                          <span className="inline-block size-3 rounded-sm border border-border" aria-hidden />
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
