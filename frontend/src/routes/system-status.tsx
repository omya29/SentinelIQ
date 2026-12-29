import { createFileRoute } from "@tanstack/react-router";
import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SourceBadge,
  StateIndicator,
} from "@/components/soc/primitives";
import { PipelineFlow } from "@/components/soc/pipeline";
import { useHealth } from "@/lib/sentineliq/hooks";
import { API_BASE_URL, API_ENDPOINTS } from "@/lib/sentineliq/api";
import { formatDateTimeWithZone } from "@/lib/sentineliq/display";

export const Route = createFileRoute("/system-status")({
  head: () => ({
    meta: [
      { title: "System Status — SentinelIQ" },
      {
        name: "description",
        content: "Component health for Wazuh Manager, Wazuh Indexer, SentinelIQ API, PostgreSQL, XGBoost, SHAP, Ollama and the React frontend.",
      },
      { property: "og:title", content: "System Status — SentinelIQ" },
      {
        property: "og:description",
        content: "Live component health as reported by the SentinelIQ backend health endpoint.",
      },
    ],
  }),
  component: SystemStatusPage,
});

function SystemStatusPage() {
  const healthQuery = useHealth();
  const health = healthQuery.data?.data;

  const components = health?.components ?? [];
  const hasManagerEntry = components.some((c) => c.key === "wazuh_manager");
  const displayComponents = hasManagerEntry
    ? components
    : [
        ...components,
        {
          key: "wazuh_manager",
          name: "Wazuh Manager",
          role: "Detection engine and alert producer (separate from Indexer)",
          state: "unknown" as const,
          detail: "Not polled separately by GET /api/health; only Wazuh Indexer reachability is currently checked.",
          latency_ms: null,
        },
      ];

  const disconnected = displayComponents.filter(
    (c) => c.state === "disconnected" || c.state === "unavailable" || c.state === "not_loaded",
  );

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Platform"
        title="System Status"
        description={`Component states are read from GET /api/health on the SentinelIQ backend (${API_BASE_URL}). Disconnected integrations are reported individually — a single unreachable service does not mean the whole console is down.`}
        actions={
          <div className="flex items-center gap-2">
            <SourceBadge source={healthQuery.data?.source} error={healthQuery.data?.error} />
            <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" onClick={() => void healthQuery.refetch()}>
              <RefreshCw className="size-3.5" aria-hidden /> Recheck
            </Button>
          </div>
        }
      />

      {healthQuery.data?.error && (
        <ErrorState
          title="SentinelIQ API unreachable"
          detail={`GET ${API_BASE_URL}/api/health failed (${healthQuery.data.error}). Other components cannot be checked until the API responds.`}
          onRetry={() => void healthQuery.refetch()}
        />
      )}

      {!healthQuery.data?.error && disconnected.length > 0 && (
        <div className="rounded-md border border-medium/40 bg-medium-soft px-4 py-2.5 text-xs text-foreground">
          <strong className="font-semibold text-medium">Partial degradation:</strong>{" "}
          {disconnected.map((c) => c.name).join(", ")} {disconnected.length === 1 ? "is" : "are"} currently unreachable.
          Existing stored incidents, alerts, and analysis views remain usable from PostgreSQL.
        </div>
      )}

      <Panel
        title="Component health"
        subtitle={health ? `Last checked ${formatDateTimeWithZone(health.checked_at)}` : "Awaiting health response"}
        bodyClassName="p-0"
      >
        {healthQuery.isLoading ? (
          <div className="p-4">
            <LoadingState label="Checking system components…" />
          </div>
        ) : displayComponents.length === 0 ? (
          <div className="p-4">
            <EmptyState title="No health components returned" />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-[13px]">
              <thead className="border-b border-border bg-surface">
                <tr className="label-caps">
                  <th className="px-4 py-2 font-medium">Component</th>
                  <th className="px-3 py-2 font-medium">Responsibility</th>
                  <th className="px-3 py-2 font-medium">State</th>
                  <th className="px-3 py-2 text-right font-medium">Latency</th>
                  <th className="px-3 py-2 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody>
                {displayComponents.map((c) => (
                  <tr key={c.key} className="border-b border-border last:border-0">
                    <td className="px-4 py-2.5 font-medium text-foreground">{c.name}</td>
                    <td className="px-3 py-2.5 text-xs text-muted-foreground">{c.role ?? "—"}</td>
                    <td className="px-3 py-2.5"><StateIndicator state={c.state} /></td>
                    <td className="px-3 py-2.5 text-right font-mono text-xs text-muted-foreground">
                      {c.latency_ms != null ? `${c.latency_ms} ms` : "—"}
                    </td>
                    <td className="px-3 py-2.5 text-xs text-muted-foreground">{c.detail ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title="Architecture" subtitle="Browser talks only to SentinelIQ FastAPI; Wazuh is reached server-side">
        <PipelineFlow />
      </Panel>

      <Panel title="Backend endpoints expected by this dashboard" bodyClassName="p-0">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px] text-left text-[13px]">
            <thead className="border-b border-border bg-surface">
              <tr className="label-caps">
                <th className="px-4 py-2 font-medium">Method</th>
                <th className="px-3 py-2 font-medium">Path</th>
                <th className="px-3 py-2 font-medium">Purpose</th>
              </tr>
            </thead>
            <tbody>
              {API_ENDPOINTS.map((e) => (
                <tr key={`${e.method}-${e.path}`} className="border-b border-border last:border-0">
                  <td className="px-4 py-1.5 font-mono text-xs text-primary">{e.method}</td>
                  <td className="px-3 py-1.5 font-mono text-xs text-foreground">{e.path}</td>
                  <td className="px-3 py-1.5 text-xs text-muted-foreground">{e.purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
