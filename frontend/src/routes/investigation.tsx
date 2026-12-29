import { createFileRoute, Link } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Input } from "@/components/ui/input";
import { AbstentionBadge } from "@/components/soc/abstention";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
  SourceBadge,
  StatusBadge,
} from "@/components/soc/primitives";
import { PipelineFlow } from "@/components/soc/pipeline";
import { useIncidents } from "@/lib/sentineliq/hooks";
import { formatDateTimeWithZone, valueOrUnavailable } from "@/lib/sentineliq/display";

export const Route = createFileRoute("/investigation")({
  head: () => ({
    meta: [
      { title: "Investigation Workspace — SentinelIQ" },
      {
        name: "description",
        content: "Select a correlated incident to open the full SentinelIQ investigation workspace.",
      },
      { property: "og:title", content: "Investigation Workspace — SentinelIQ" },
      {
        property: "og:description",
        content: "Start an incident investigation from the correlated incident queue.",
      },
    ],
  }),
  component: InvestigationIndex,
});

function InvestigationIndex() {
  const { data, isLoading, refetch } = useIncidents();
  const [q, setQ] = useState("");
  const incidents = data?.data ?? [];

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return [...incidents]
      .filter((inc) =>
        query
          ? `${inc.id} ${inc.title} ${inc.host} ${inc.source_ip ?? ""} ${inc.mitre_techniques.join(" ")}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => b.priority_score - a.priority_score);
  }, [incidents, q]);

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Analysis"
        title="Investigation"
        description="Select a correlated incident to open the analyst workspace: factual summary, priority assessment, correlated alerts, SHAP explanation, conformal uncertainty, MITRE context, AI summary and actions."
        actions={<SourceBadge source={data?.source} error={data?.error} />}
      />

      <div className="relative max-w-md">
        <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" aria-hidden />
        <Input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search incidents by ID, title, host, IP, technique…"
          className="h-9 pl-8 text-xs"
        />
      </div>

      {isLoading ? (
        <LoadingState label="Loading incidents…" />
      ) : data?.error ? (
        <ErrorState title="Unable to load incidents" detail={data.error} onRetry={() => void refetch()} />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No incidents found"
          description={q ? `No incidents matched "${q}".` : "Correlated incidents will appear here once ingested."}
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((inc) => (
            <Link
              key={inc.id}
              to="/incidents/$incidentId"
              params={{ incidentId: inc.id }}
              className="panel block p-3.5 transition-colors hover:border-border-strong hover:bg-accent/30"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-primary">INC #{inc.id}</span>
                <SeverityBadge severity={inc.severity} />
              </div>
              <p className="mt-2 truncate text-sm font-medium text-foreground">{inc.title}</p>
              <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                {inc.host} · {valueOrUnavailable(inc.source_ip)} · {inc.alert_count} alerts · {inc.priority_score}/100
              </p>
              <p className="mt-1 font-mono text-[11px] text-muted-foreground">{formatDateTimeWithZone(inc.last_seen)}</p>
              <div className="mt-2">
                <AbstentionBadge incident={inc} compact />
              </div>
              <div className="mt-2 flex items-center gap-2">
                <StatusBadge status={inc.status} />
                <span className="text-[11px] text-muted-foreground">{inc.assigned_analyst ?? "Unassigned"}</span>
              </div>
            </Link>
          ))}
        </div>
      )}

      <Panel title="What the investigation workspace covers" subtitle="Responsibility of each stage">
        <PipelineFlow />
      </Panel>
    </div>
  );
}
