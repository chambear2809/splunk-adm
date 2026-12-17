import { DeploymentWriteError } from "../../frontend/src/data/deploymentClient";
import { createRoot } from "react-dom/client";
import ThemeProviderExport from "@splunk/themes/SplunkThemeProvider";
import { toolkitDefault } from "../../frontend/src/app/interop";
import { DeepLinkNotice } from "../../frontend/src/app/DeepLinkNotice";
import { AtlasApp } from "../../frontend/src/app/AtlasApp";
import { EndpointsPage } from "../../frontend/src/pages/EndpointsPage";
import {
  recoverUrlState,
  writeUrlState,
  type Page,
} from "../../frontend/src/app/urlState";
import type {
  SearchClient,
  SearchRequest,
} from "../../frontend/src/data/searchClient";
import {
  incompleteSearchError,
  SearchResultLimitError,
  SearchAccessDeniedError,
} from "../../frontend/src/data/searchClient";
import type {
  SetupClient,
  SetupSnapshot,
  SetupMacro,
  BuilderSearch,
  IndexMacro,
  CiscoIntegrationStatus,
} from "../../frontend/src/data/setupClient";
import {
  defaultExpectations,
  type DeploymentClient,
  type DeploymentExpectations,
  type DeploymentSnapshot,
} from "../../frontend/src/data/deploymentHealth";
import scopes from "../../fixtures/demo-scopes.json";
import aciRows from "../../fixtures/demo-rows-aci.json";
import catalogCapture from "../../fixtures/demo-catalog.json";
import findCapture from "../../fixtures/demo-find.json";
import aciTopologyRows from "../../fixtures/demo-topology-aci.json";
import vsphereRows from "../../fixtures/demo-topology-aci-vsphere.json";
import pathTraceCapture from "../../fixtures/demo-path-trace-aci.json";
import multicastCandidates from "../../fixtures/multicast/candidates.json";
import nxosCohort from "../../fixtures/multicast/forwarding-cohort.json";

/** adm_ip_identity rows adm_path_trace appends for the demo pair. */
const PATH_TRACE_ENDPOINTS = [
  {
    row_type: "endpoint",
    ip: "10.30.40.25",
    scope: "prod",
    entity_kind: "vm",
    entity_name: "win-client-01",
    attach_device: "pod-1/node-103",
    attach_interface: "eth1/5",
    epg: "win-clients",
  },
  {
    row_type: "endpoint",
    ip: "10.20.30.40",
    scope: "prod",
    entity_kind: "vm",
    entity_name: "orders-db-01",
    attach_device: "pod-1/node-102",
    attach_interface: "eth1/6",
    epg: "db",
  },
];
const PATH_TRACE_NAMES: Record<string, string> = {
  "win-client-01": "10.30.40.25",
  "orders-db-01": "10.20.30.40",
};
import "../../frontend/src/styles.css";
const ThemeProvider = toolkitDefault(ThemeProviderExport);
const queryParams = new URLSearchParams(location.search);
const faultScenario = queryParams.get("fault") ?? queryParams.get("scenario");
const setupRequest = (value: string) => {
  const target = window as Window & { __ADM_SETUP_REQUESTS__?: string[] };
  target.__ADM_SETUP_REQUESTS__ ??= [];
  target.__ADM_SETUP_REQUESTS__.push(value);
};

class FakeDeploymentClient implements DeploymentClient {
  private snapshot: DeploymentSnapshot;
  private reads = 0;
  private uncommitted = faultScenario === "deployment-write-uncertain";
  private uncertain?: string;
  constructor() {
    const settings = defaultExpectations();
    settings.sources.aci.state = "active";
    if (faultScenario === "deployment-absent") {
      this.snapshot = { state: "absent", activeContract: 1, canWrite: true };
      return;
    }
    this.snapshot = {
      state: "configured",
      settings,
      ...(faultScenario?.startsWith("setup-probe")
        ? {
            preparationGrant: {
              enabled: true,
              indexes: ["approved"],
              jobs: [],
              serverSeconds: 10,
              maxJobs: 1,
            },
          }
        : {}),
      activeContract: 1,
      canWrite: !["setup-unknown", "deployment-write-disabled"].includes(
        faultScenario ?? "",
      ),
      ...(faultScenario === "deployment-write-disabled"
        ? {
            writeUnavailableReason:
              "Settings writes are disabled. An operator must qualify this deployment and configure adm_settings.conf write_mode.",
          }
        : {}),
    };
  }
  async read(signal?: AbortSignal) {
    window.__ADM_DEPLOYMENT_READS__ =
      (window.__ADM_DEPLOYMENT_READS__ ?? 0) + 1;
    if (signal?.aborted) throw new Error("Cancelled");
    this.reads += 1;
    if (faultScenario === "deployment-revision-change" && this.reads > 1) {
      this.snapshot.settings = {
        ...this.snapshot.settings!,
        revision: "externally-updated",
        sources: {
          ...this.snapshot.settings!.sources,
          netflow: {
            ...this.snapshot.settings!.sources.netflow,
            state: "staged",
          },
        },
      };
    }
    if (faultScenario === "deployment-unavailable")
      return {
        state: "unavailable",
        canWrite: false,
        error: "Deployment settings permission denied.",
      } as const;
    return structuredClone(this.snapshot);
  }
  async write(
    settings: DeploymentExpectations,
    expectedRevision?: string,
    signal?: AbortSignal,
  ) {
    if (signal?.aborted) throw new Error("Cancelled");
    if (!this.snapshot.canWrite)
      throw new Error("Administrator permission required.");
    if (faultScenario === "deployment-server-conflict") {
      this.snapshot.settings = {
        ...this.snapshot.settings!,
        revision: "server-newer-revision",
        sources: {
          ...this.snapshot.settings!.sources,
          netflow: {
            ...this.snapshot.settings!.sources.netflow,
            state: "staged",
          },
        },
      };
      throw new DeploymentWriteError(
        "conflict",
        "Deployment expectations changed. Your draft is preserved; reload before saving.",
      );
    }
    const operation = JSON.stringify([expectedRevision, settings.sources]);
    if (this.uncertain === operation) {
      // The server resolves a retried request ID to its committed revision.
      this.uncertain = undefined;
      setupRequest("deployment:recovered");
      return this.read(signal);
    }
    if (expectedRevision !== this.snapshot.settings?.revision)
      throw new DeploymentWriteError(
        "conflict",
        "Deployment settings changed.",
      );
    if (faultScenario === "deployment-write-fails")
      throw new Error("Deployment settings readback did not match.");
    this.snapshot = {
      ...this.snapshot,
      state: "configured",
      settings: {
        ...structuredClone(settings),
        revision: crypto.randomUUID(),
      },
    };
    if (this.uncommitted) {
      this.uncommitted = false;
      this.uncertain = operation;
      throw new DeploymentWriteError(
        "uncertain",
        "Save outcome is uncertain. Your draft is preserved; retry the same save to verify it.",
      );
    }
    setupRequest("deployment:verified");
    return this.read(signal);
  }
}

class FakeSetupClient implements SetupClient {
  private snapshot: SetupSnapshot;
  private writes = 0;
  constructor() {
    const uppercase = faultScenario === "setup-uppercase";
    const names = [
      "adm_index_netflow",
      "adm_index_dcn",
      "adm_index_ftd",
      "adm_index_isovalent",
      "adm_index_k8s",
      "adm_index_traces",
      "adm_index_hubble",
      "adm_index_summary",
      "adm_summary_index_name",
    ] as const;
    const macros: SetupMacro[] = names.map((name) => ({
      name,
      definition:
        name === "adm_summary_index_name"
          ? "adm_summary"
          : name === "adm_index_summary"
            ? "index=adm_summary"
            : "index=adm_" + name.slice(10),
      canWrite: true,
    }));
    const builders = [
      "ADM - Identity builder",
      "ADM - Service binding",
      "ADM - Service backends",
      "ADM - ACI policy",
      "ADM - Interface inventory",
      "ADM - Conversation rollup",
      "ADM - Application catalog",
    ] as const;
    this.snapshot = {
      authorized: faultScenario !== "setup-unknown",
      macros,
      summaryIndex: { name: "adm_summary", exists: true },
      observerScopes: {
        rows:
          faultScenario === "setup-blank"
            ? []
            : [
                {
                  _key: "aci:prod",
                  observer_kind: uppercase ? "APIC" : "apic",
                  observer: uppercase ? "ACI-01" : "aci-01",
                  scope: "prod",
                  cluster: "cluster-a",
                },
              ],
        complete: true,
      },
      savedSearches: builders.map((name) => ({
        name,
        disabled: true,
        scheduled: true,
        canWrite: true,
      })),
      ciscoIntegration: {
        macros: [
          {
            name: "adm_data_contract_version",
            definition: "1",
            canWrite: false,
          },
          {
            name: "adm_graph",
            definition: "search index=adm_summary",
            canWrite: false,
          },
          {
            name: "adm_graph_v2",
            definition: "search index=adm_summary_v2",
            canWrite: false,
          },
          {
            name: "adm_index_summary_v2",
            definition: "index=adm_summary_v2",
            canWrite: false,
          },
          {
            name: "adm_summary_index_v2_name",
            definition: "adm_summary_v2",
            canWrite: false,
          },
          {
            name: "adm_network_client_history_observations",
            definition: "search index=adm_network_client_history",
            canWrite: false,
          },
          {
            name: "adm_network_client_history_build",
            definition: "search index=cisco_catalyst OR index=cisco_meraki",
            canWrite: false,
          },
        ],
        searches: [
          "ADM - Network client history builder",
          "ADM - Conversation rollup v2",
          "ADM - Traffic observation rollup v2",
        ].map((name) => ({
          name,
          disabled: true,
          scheduled: true,
          canWrite: false,
        })),
        summaryIndex: { name: "adm_summary_v2", exists: true },
        sourceProfiles: {
          rows: [
            {
              _key: "a".repeat(64),
              mapping_key: "c".repeat(64),
              duplicate_count: 1,
              source: "stream_ipfix",
              source_authority: "192.0.2.20",
              domain_kind: "exporter",
              observation_domain_present: "1",
              observation_domain_id: "0",
              vpn_id: "42",
              routing_domain: "42",
              scope: "prod",
              cluster: "cluster-a",
              mapping_status: "mapped",
              profile: "catalyst_sdwan_ipfix",
            },
          ],
          complete: true,
        },
        clusterSettings: {
          rows: [
            {
              _key: "b".repeat(64),
              cluster: "cluster-a",
              lb_mode: "snat",
              ingress_mode: "dedicated",
              l2announcements_enabled: "0",
              mapping_status: "mapped",
            },
          ],
          complete: true,
        },
        state: "staged",
        reasons: [],
      } satisfies CiscoIntegrationStatus,
      warnings: [],
    };
  }
  async listIndexes() {
    return { names: ["approved", "other"], truncated: false };
  }
  async read(signal?: AbortSignal) {
    setupRequest("read");
    if (faultScenario === "setup-stale")
      await new Promise((resolve) => setTimeout(resolve, 250));
    if (faultScenario === "setup-partial" && this.writes > 0)
      throw new Error("verification failed");
    if (signal?.aborted) throw new Error("cancelled");
    return this.snapshot;
  }
  async setIndexMacro(name: IndexMacro, index: string) {
    setupRequest(`macro:${name}:${index}`);
    this.writes += 1;
    if (faultScenario === "setup-fail")
      throw new Error("setup mutation failed");
    const macro = this.snapshot.macros.find((row) => row.name === name);
    if (macro)
      macro.definition =
        name === "adm_summary_index_name" ? index : `index=${index}`;
  }
  async setBuilderEnabled(name: BuilderSearch) {
    setupRequest(`builder:${name}`);
    this.writes += 1;
    if (faultScenario === "setup-fail")
      throw new Error("setup mutation failed");
    const job = this.snapshot.savedSearches.find((row) => row.name === name);
    if (job) job.disabled = false;
  }
}
class FakeSearchClient implements SearchClient {
  async search(request: SearchRequest) {
    window.__ADM_REQUESTS__ ??= [];
    window.__ADM_REQUESTS__.push({
      spl: request.search,
      earliest: request.earliest,
      latest: request.latest ?? "now",
    });
    if (request.search.includes("by index, sourcetype"))
      return {
        rows: [
          { index: "approved", sourcetype: "stream:netflow", count: 32 },
          { index: "other", sourcetype: "otel:traces", count: 10 },
        ],
        warnings: faultScenario === "setup-probe-partial" ? ["partial"] : [],
        errors: [],
      };
    if (
      window.__ADM_APPD_ROWS__ &&
      request.search.includes('sourcetype="adm:appdynamics_inventory"')
    ) {
      const indexes = new Set(
        [...request.search.matchAll(/\bindex=([a-z0-9_-]+)/g)].map(
          (match) => match[1],
        ),
      );
      return {
        rows: window.__ADM_APPD_ROWS__.filter((row) => indexes.has(row.index)),
        warnings: [],
        errors: [],
      };
    }
    const appdNetwork = window.__ADM_APPD_NETWORK__;
    if (
      appdNetwork &&
      request.search.includes("adm_pod_start") &&
      request.search.includes('source="k8s_pods"')
    ) {
      return { rows: appdNetwork.identity, warnings: [], errors: [] };
    }
    if (
      appdNetwork &&
      request.search.includes("adm_path_hubble_fields") &&
      request.search.includes("drop_first")
    ) {
      return { rows: appdNetwork.flows, warnings: [], errors: [] };
    }
    if (faultScenario === "device-capped") {
      const token = /adm_device_flows\((192\.0\.2\.[12])\)/.exec(
        request.search,
      )?.[1];
      const drop = token === "192.0.2.2";
      const rows =
        request.search === "`adm_topology`"
          ? [
              {
                row_type: "device",
                device_id: "test-vds",
                name: "Test VDS",
                device_kind: "virtual_switch",
                ipfix_observers: ["192.0.2.1", "192.0.2.2"],
              },
            ]
          : token
            ? [
                {
                  device: token,
                  src: "198.51.100.1",
                  dst: "198.51.100.2",
                  protocol: "tcp",
                  dest_port: 443,
                  ...(!drop && { bytes: 1000 }),
                  flows: drop ? 1 : 10,
                  blocked: drop ? 1 : 0,
                  drops: drop ? 1 : 0,
                  sources: drop ? "aci_acllog" : "netflow",
                  total_conversations: drop ? 3 : 4,
                  truncated: 1,
                  flows_limit: 1,
                },
              ]
            : [];
      return { rows, warnings: [], errors: [] };
    }
    // Minimal VM graph used by deep-link/saved-view regression coverage. Keep
    // this behind the VM reader macro so ordinary live fixtures remain exact.
    if (request.search.includes("adm_vm_application_graph_read")) {
      return {
        rows: [
          {
            row_type: "meta",
            generated_at: request.latest,
            window_start: request.earliest,
            window_end: request.latest,
          },
          {
            row_type: "node",
            id: "service:vm/validation-invoice-hs2/invoice/validation",
            label: "Invoice",
            kind: "service",
            attr_scope: "validation-invoice-hs2",
          },
        ],
        warnings: [],
        errors: [],
      };
    }
    if (request.optionalSource === "multicast_nxos") {
      return {
        rows: [
          {
            kind: "record",
            index: "netflow",
            host: "atlas-nxos-snapshot",
            mc_epoch: String(nxosCohort.observedAt),
            oversized: 0,
            payload: JSON.stringify(nxosCohort),
          },
          { kind: "completion", input_count: "1", returned_count: "1" },
        ],
        warnings: [],
        errors: [],
      };
    }
    if (
      request.optionalSource === "multicast_igmp" ||
      request.optionalSource === "multicast_netflow"
    ) {
      if (faultScenario === "multicast-blocked")
        throw new SearchAccessDeniedError();
      if (faultScenario === "multicast-slow")
        await new Promise((resolve, reject) => {
          const timer = setTimeout(resolve, 5000);
          request.signal.addEventListener(
            "abort",
            () => {
              clearTimeout(timer);
              window.__ADM_ABORTED__ = (window.__ADM_ABORTED__ ?? 0) + 1;
              reject(request.signal.reason);
            },
            { once: true },
          );
        });
      const isIgmp = request.optionalSource === "multicast_igmp";
      // Scope-wide group summaries: one stats row per group plus completion.
      // Groups mirror the candidate payloads: 239.1.2.4 only has IGMPv3
      // interest, and a general query from 192.0.2.1 counts as query evidence.
      if (request.search.includes("AS group_count")) {
        const seen = Number(request.earliest) + 1;
        const records = isIgmp
          ? [
              {
                group: "0.0.0.0",
                reports: 0,
                leaves: 0,
                group_queries: 0,
                last_general_query: seen + 60,
                reporters: [],
                reporter_count: 0,
                query_senders: [`192.0.2.1|${seen + 60}|${seen + 60}`],
                query_sender_count: 1,
                first_seen: seen + 60,
                last_seen: seen + 60,
              },
              {
                group: "239.1.2.3",
                reports: 2,
                leaves: 0,
                group_queries: 0,
                reporters: ["192.0.2.10", "192.0.2.11"],
                reporter_count: 2,
                query_senders: [],
                query_sender_count: 0,
                first_seen: seen,
                last_seen: seen,
              },
              {
                group: "239.1.2.4",
                reports: 1,
                leaves: 0,
                group_queries: 0,
                reporters: ["192.0.2.11"],
                reporter_count: 1,
                query_senders: [],
                query_sender_count: 0,
                first_seen: seen,
                last_seen: seen,
              },
            ]
          : [
              {
                group: "239.1.2.3",
                senders: ["192.0.2.20"],
                sender_count: 1,
                packets: 8,
                bytes: 1024,
                first_seen: seen,
                last_seen: seen,
              },
            ];
        const groups = records.filter((record) => record.group !== "0.0.0.0");
        return {
          rows: [
            ...records.map((record) => ({ kind: "record", ...record })),
            {
              kind: "completion",
              returned_count: records.length,
              group_count: groups.length,
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      const payloads = isIgmp
        ? [
            { ...multicastCandidates.igmpV2, network_interface: "eth0" },
            { ...multicastCandidates.igmpV3Flat, network_interface: "eth0" },
          ]
        : [{ ...multicastCandidates.netflow }];
      return {
        rows: [
          ...payloads.map((payload) => ({
            kind: "record",
            index: "netflow",
            host: "atlas-multicast-fixture",
            mc_epoch: String(Number(request.earliest) + 1),
            payload: JSON.stringify(payload),
          })),
          {
            kind: "completion",
            input_count: String(payloads.length),
            returned_count: String(payloads.length),
            oversized_count: "0",
          },
        ],
        warnings: [],
        errors: [],
      };
    }
    const resolve = /adm_path_trace_resolve\(([^)]*)\)/.exec(request.search);
    if (resolve) {
      const ip = PATH_TRACE_NAMES[resolve[1]];
      return {
        rows: ip ? [{ entity_name: resolve[1], ip, query: resolve[1] }] : [],
        warnings: [],
        errors: [],
      };
    }
    if (request.search.includes("adm_path_trace(")) {
      if (faultScenario === "trace-error")
        throw new Error("The Splunk search failed. Splunk reported: timeout");
      return {
        rows: [
          ...pathTraceCapture.rows,
          ...PATH_TRACE_ENDPOINTS,
          ...vsphereRows,
        ] as Record<string, unknown>[],
        warnings: [],
        errors: [],
      };
    }
    // The map reads `adm_topology` and `adm_map_vsphere_inventory` side by
    // side (the halves of `adm_topology_with_vsphere`); other pages read
    // `adm_topology`. The VMM half adds nothing to the ACI topology capture.
    if (request.search === "| `adm_map_vsphere_inventory`")
      return { rows: [], warnings: [], errors: [] };
    const topologyRead = /^`adm_topology(?:_with_vsphere)?`$/.test(
      request.search,
    );
    if (topologyRead && faultScenario === "path-trace")
      return {
        rows: aciTopologyRows as Record<string, unknown>[],
        warnings: [],
        errors: [],
      };
    if (
      faultScenario === "health-hold" &&
      request.search.includes("adm_health")
    ) {
      const target = window as Window & {
        __ADM_HOLD_HEALTH__?: boolean;
        __ADM_HELD__?: (() => void)[];
      };
      if (target.__ADM_HOLD_HEALTH__)
        await new Promise<void>((resolve) =>
          (target.__ADM_HELD__ ??= []).push(resolve),
        );
    }
    if (request.search.includes("adm_health_jobs")) {
      if (faultScenario === "health-permission")
        throw new Error("Scheduler evidence permission denied.");
      const runFault = [
        "health-failed",
        "health-skipped",
        "health-overdue",
      ].includes(faultScenario ?? "");
      const now = Math.floor(Date.now() / 1000);
      return {
        rows: [
          {
            kind: "job",
            name: "ADM - Identity builder",
            disabled: 1,
            is_scheduled: 1,
            last_run: runFault ? now - 60 : 1700000000,
            last_success: runFault ? now - 3600 : 1700000000,
            last_status:
              faultScenario === "health-failed"
                ? "failed"
                : faultScenario === "health-skipped"
                  ? "skipped"
                  : "success",
          },
        ],
        warnings: [],
        errors: [],
      };
    }
    if (request.search.startsWith("| `adm_application_catalog_read`")) {
      const catalogRows = catalogCapture.rows.map((row) => {
        const now = Math.floor(Date.now() / 1000);
        const stale = faultScenario === "catalog-stale";
        if (!stale) return { ...row, updated: now - 60 };
        return {
          ...row,
          updated: now - 4 * 60 * 60,
          window_start: now - 5 * 60 * 60,
          window_end: now - 4 * 60 * 60,
        };
      });
      if (
        faultScenario === "catalog-overlimit-service-race" &&
        !request.search.includes('| search service="')
      ) {
        const target = window as Window & {
          __ADM_CATALOG_RELEASE__?: () => void;
        };
        await new Promise<void>((resolve) => {
          target.__ADM_CATALOG_RELEASE__ = resolve;
        });
      }
      if (
        [
          "catalog-overlimit-narrowed",
          "catalog-overlimit-find-warning",
          "catalog-overlimit-service-race",
        ].includes(faultScenario ?? "") &&
        request.search.includes('| search service="')
      )
        return {
          rows: catalogRows,
          warnings: ["narrowed warning"],
          errors: [],
        };
      if (
        [
          "catalog-overlimit",
          "catalog-overlimit-narrowed",
          "catalog-overlimit-find-warning",
          "catalog-overlimit-service-race",
        ].includes(faultScenario ?? "")
      )
        throw new SearchResultLimitError(5000);
      if (
        ["empty-catalog", "empty-catalog-fallback-fails"].includes(
          faultScenario ?? "",
        )
      )
        return { rows: [], warnings: [], errors: [] };
      if (faultScenario === "marker-only-catalog")
        return {
          rows: [{ _key: "adm-catalog-empty", updated: 10 }],
          warnings: [],
          errors: [],
        };
      if (faultScenario === "catalog-and-fallback-fail")
        throw new Error("Catalog unavailable.");
      if (faultScenario === "stale") {
        await new Promise((resolve) => setTimeout(resolve, 250));
        return { rows: catalogRows, warnings: [], errors: [] };
      }
      const service = request.search.match(/\| search service="([^"]+)"/)?.[1];
      return {
        rows: service
          ? catalogRows.filter((row) => row.service === service)
          : catalogRows,
        warnings: [],
        errors: [],
      };
    }
    if (request.search === "| `adm_scope_options`") {
      if (
        ["empty-catalog-fallback-fails", "catalog-and-fallback-fail"].includes(
          faultScenario ?? "",
        )
      )
        throw new Error("Configured scopes unavailable.");
      if (faultScenario === "empty-scopes") {
        // Mirrors ToolkitSearchClient, which rejects empty results by default.
        if (!request.allowEmpty) throw new Error("Search returned no rows.");
        return { rows: [], warnings: [], errors: [] };
      }
      return {
        rows:
          faultScenario === "single-scope"
            ? scopes.rows
                .filter((row) => row.service === "frontend")
                .slice(0, 1)
            : scopes.rows,
        warnings: [],
        errors: [],
      };
    }
    if (request.search.startsWith('| `adm_find("')) {
      const query = request.search.match(/adm_find\("(.*)"\)/)?.[1] ?? "";
      if (faultScenario === "find-app-fails")
        throw new Error("application search permission denied");
      const capture = findCapture.queries.find((item) => item.query === query);
      if (faultScenario === "find-stale" && query === "10.42.0.15")
        await new Promise((resolve) => setTimeout(resolve, 250));
      if (faultScenario === "find-stale" && query === "db")
        return {
          rows: findCapture.queries
            .flatMap((item) => item.rows)
            .filter((row) => row.service === "checkout"),
          warnings: [],
          errors: [],
        };
      return {
        rows: capture?.rows ?? [],
        warnings:
          faultScenario === "catalog-overlimit-find-warning"
            ? ["Find evidence is partial."]
            : [],
        errors: [],
      };
    }
    if (request.search.startsWith('| `adm_find_network_client("')) {
      if (faultScenario === "find-client-fails")
        throw new Error("network-client search was truncated");
      return {
        rows: [
          {
            row_type: "network_client",
            _key: "meraki:org-a/network-a:00:11:22:33:44:55",
            client_mac: "00:11:22:33:44:55",
            client_ip: "10.71.0.20",
            source: "meraki",
            access_platform: "Meraki",
            source_authority: "org-a/network-a",
            routing_domain: "vrf-a",
            attachment_status: "unmapped",
            mapping_status: "unmapped",
            attachment_basis: "meraki_association_event",
            source_time: 1791700000,
            received_time: 1791700001,
            attachment_event_time: 1791700000,
            attachment_received_time: 1791700001,
            quality_reason: "No exact routing scope mapping",
          },
        ],
        warnings:
          faultScenario === "find-client-warning"
            ? ["Network-client evidence may be incomplete."]
            : [],
        errors: [],
      };
    }
    if (topologyRead) return { rows: [], warnings: [], errors: [] };
    window.__ADM_LAST_EARLIEST__ = request.earliest;
    window.__ADM_LAST_GRAPH_SEARCH__ = request.search;
    const scenario = faultScenario;
    if (scenario === "permission")
      throw new Error(
        "The Splunk search failed. Splunk reported: index=otel permission denied",
      );
    if (scenario === "incomplete") {
      throw new Error(incompleteSearchError({ content: { isFinalized: "1" } }));
    }
    const rows = structuredClone(aciRows.rows) as Record<string, unknown>[];
    if (
      scenario === "partial-shared-handoff" ||
      scenario === "missing-client-handoff"
    ) {
      const frontend = rows.find(
        (row) =>
          row.row_type === "node" &&
          row.id ===
            "k8s_service:demo-cluster/shop/checkout-api/10.50.0.20:8080",
      );
      if (!frontend)
        throw new Error("Captured checkout frontend is unavailable.");
      const aggregate = rows.find(
        (row) =>
          row.row_type === "edge" &&
          row.relationship === "forwards_to" &&
          row.source === frontend.id,
      );
      const selectedClientEdge = rows.find(
        (row) =>
          row.row_type === "edge" &&
          row.relationship === "communicates_with" &&
          row.source === "vm:prod/10.30.40.25" &&
          row.target === frontend.id,
      );
      if (!aggregate || !selectedClientEdge)
        throw new Error("Captured checkout handoff edges are unavailable.");
      if (scenario === "partial-shared-handoff") {
        const determinedTarget = aggregate.target;
        Object.assign(frontend, {
          attr_handoff_coverage: "partial",
          attr_handoff_connections: "2",
          attr_handoff_determined: "1",
          attr_handoff_unresolved: "1",
        });
        Object.assign(selectedClientEdge, {
          client_handoff_coverage: "partial",
          client_handoff_connections: "2",
          client_handoff_determined: "1",
          client_handoff_unresolved: "1",
          client_handoffs: JSON.stringify([
            {
              target: determinedTarget,
              basis: "hubble_client_tuple",
              connections: 1,
              receiving_nodes: ["node-b"],
              observers: ["hubble:node-b"],
            },
          ]),
        });
      } else {
        Object.assign(frontend, {
          attr_handoff_coverage: "complete",
          attr_handoff_connections: "1",
          attr_handoff_determined: "1",
          attr_handoff_unresolved: "0",
        });
        delete selectedClientEdge.client_handoff_coverage;
        delete selectedClientEdge.client_handoff_connections;
        delete selectedClientEdge.client_handoff_determined;
        delete selectedClientEdge.client_handoff_unresolved;
        delete selectedClientEdge.client_handoffs;
      }
    }
    if (scenario === "vlan-ui") {
      const node = rows.find(
        (row) =>
          row.row_type === "node" && row.endpoint_kind === "k8s_node_proxy",
      );
      if (node) {
        node.attr_epg = "EPG-ui";
        node.attr_vlan = "1030";
        node.attr_bridge_domain = "bd-clients";
        node.attr_network_history_capped = "1";
      }
      const edge = rows.find(
        (row) =>
          row.row_type === "edge" && row.relationship === "communicates_with",
      );
      if (edge)
        edge.vlan_observations = JSON.stringify([
          {
            vlan: 1030,
            position: "ingress",
            exporter: "198.51.100.10",
            interface_index: "49",
            src_ip: "10.0.0.1",
            dest_ip: "10.0.0.2",
            first_seen: 1791373500,
            last_seen: 1791373520,
          },
        ]);
      const incomplete = rows.find(
        (row) =>
          row.row_type === "node" &&
          row.endpoint_kind === "k8s_node_proxy" &&
          row !== node,
      );
      if (incomplete) {
        incomplete.attr_tenant = "shop";
        incomplete.attr_epg = "EPG-incomplete";
        incomplete.attr_mac = "02:00:00:00:00:02";
        incomplete.attr_vlan_status = "incomplete";
        incomplete.attr_bridge_domain_status = "incomplete";
      }
    }
    return {
      rows,
      warnings:
        scenario === "graph-warning" ? ["Peer indexer-3 was unreachable."] : [],
      errors: [],
    };
  }
}
const params = new URLSearchParams(location.search);
const page = params.get("page") ?? "map";
const stateParams = new URLSearchParams(params);
// Fault scenarios are harness configuration, not demo scenario state.
if (
  params.get("scenario") === "permission" ||
  params.get("scenario") === "incomplete" ||
  params.get("scenario") === "graph-warning"
)
  stateParams.delete("scenario");
const root = document.getElementById("adm-root");
if (!root) throw new Error("Missing browser test root");
const endpointCompletion = {
  row_type: "completion",
  schema_version: 1,
  input_count: 1,
  output_count: 1,
  input_capped: 0,
  output_capped: 0,
  unprotected_count: 0,
};
const endpointSearch: SearchClient = {
  async search({ search, signal }) {
    const conversation = search.includes('source="adm:conversation"');
    if (!conversation && !search.includes('source="adm:traffic_observation"'))
      throw new Error("Unexpected Endpoint search");
    const harnessWindow = globalThis as typeof globalThis & {
      __ADM_ENDPOINT_NEXT__?: "fail" | "hold";
    };
    if (conversation) {
      const outcome = harnessWindow.__ADM_ENDPOINT_NEXT__;
      delete harnessWindow.__ADM_ENDPOINT_NEXT__;
      if (outcome === "fail") throw new Error("Endpoint rerun failed.");
      if (outcome === "hold") {
        await new Promise<void>((resolve) => {
          if (signal.aborted) resolve();
          else
            signal.addEventListener("abort", () => resolve(), { once: true });
        });
      }
    }
    const evidence = conversation
      ? {
          row_type: "conversation",
          adm_root: "192.0.2.1",
          adm_client: "192.0.2.1",
          adm_server: "192.0.2.2",
          adm_peer: "192.0.2.2",
          adm_port: 443,
          adm_transport: "tcp",
          adm_records: 3,
          adm_conns: "50000@110@120",
          adm_bcs: 2048,
          adm_bsc: 1024,
          adm_packets: 12,
        }
      : {
          row_type: "traffic_observation",
          source_ip: "192.0.2.1",
          destination_ip: "192.0.2.3",
          source_port: 50001,
          destination_port: 443,
          transport: "tcp",
          adm_quality_status: "accepted",
          counter_semantics: "unknown",
        };
    return {
      rows: [
        { ...evidence, scope: "prod", adm_first: 110, adm_last: 120 },
        ...(conversation
          ? []
          : [
              {
                row_type: "traffic_observation",
                scope: "prod",
                source_ip: "192.0.2.1",
                destination_ip: "192.0.2.4",
                transport: "icmp",
                adm_quality_status: "accepted",
                adm_first: 110,
                adm_last: 120,
              },
            ]),
        conversation
          ? endpointCompletion
          : { ...endpointCompletion, input_count: 2, output_count: 2 },
      ],
      warnings: [],
      errors: [],
    };
  },
};
try {
  const { state, notice } = recoverUrlState(stateParams);
  if (notice) writeUrlState(state);
  const dark = params.get("theme") === "dark";
  createRoot(root).render(
    <ThemeProvider family="enterprise" colorScheme={dark ? "dark" : "light"}>
      <DeepLinkNotice message={notice} />
      {location.pathname === "/en-US/app/splunk_adm/endpoints" ? (
        <EndpointsPage
          live
          client={endpointSearch}
          configurationClient={{
            async read() {
              return {
                trafficContract: 2,
                summaryIndexes: ["adm_summary_v2"],
                fingerprint: "a".repeat(64),
                mappings: [
                  {
                    observer_kind: "exporter",
                    observer: "router-a",
                    scope: "prod",
                    cluster: "",
                    mapping_status: "verified",
                  },
                ],
                identities: [
                  {
                    ip: "192.0.2.1",
                    scope: "prod",
                    entity_id: "checkout",
                    entity_kind: "workload",
                    valid_from: 100,
                  },
                ],
                identityAvailable: true,
                dns: [],
                maxAgeSeconds: 3600,
              };
            },
          }}
        />
      ) : (
        <AtlasApp
          user="browser-viewer"
          usePersonaDefault={!queryParams.has("tab")}
          page={page as Page}
          state={state}
          client={new FakeSearchClient()}
          setupClient={new FakeSetupClient()}
          deploymentClient={new FakeDeploymentClient()}
          theme={dark ? "dark" : "light"}
        />
      )}
    </ThemeProvider>,
  );
} catch (error) {
  root.textContent = error instanceof Error ? error.message : "Invalid state";
}
