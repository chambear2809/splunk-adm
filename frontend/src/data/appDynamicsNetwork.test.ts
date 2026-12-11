import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadAppDynamicsNetwork } from "./appDynamicsNetwork";
import type { Row } from "../rows";

const now = 1_796_930_000;
const node = {
  id: "103685",
  name: "ecommerce-pod",
  machine: "appd-k8-4",
  addresses: ["10.245.3.95"],
};
const identity = {
  entity_kind: "pod",
  source: "k8s_pods",
  entity_name: node.name,
  node: node.machine,
  ip: "10.245.3.95",
  entity_id: "pod-uid",
  scope: "CV",
  cluster: "K8-Fabrix-AI",
  namespace: "ad-ecommerce-microk8s",
  scope_mapping_verified: 1,
  adm_pod_start: now - 200,
};
const drop = {
  observed_at: now - 10,
  source_ip: "10.245.3.95",
  destination_ip: "10.1.12.161",
  adm_src_pod: "ad-ecommerce-microk8s/ecommerce-pod",
  flow_cluster: "K8-Fabrix-AI",
  adm_hp_dport: "3306",
  adm_hp_proto: "tcp",
  adm_hp_verdict: "DROPPED",
  adm_hp_reason: "POLICY_DENIED",
};

function searchWith(identities: Row[], flows: Row[], warnings: string[] = []) {
  return vi
    .fn()
    .mockResolvedValueOnce({ rows: identities, warnings: [], errors: [] })
    .mockResolvedValueOnce({ rows: flows, warnings, errors: [] });
}
const inspect = (search: ReturnType<typeof searchWith>, earliest = "-15m") =>
  loadAppDynamicsNetwork(
    { search },
    node,
    now - 120,
    earliest,
    "now",
    new AbortController().signal,
  );

describe("AppDynamics network observations", () => {
  beforeEach(() => vi.spyOn(Date, "now").mockReturnValue(now * 1000));
  afterEach(() => vi.restoreAllMocks());

  it("searches the verified workload and keeps native verdicts distinct", async () => {
    const forwarded = {
      ...drop,
      adm_hp_verdict: "FORWARDED",
      adm_hp_reason: undefined,
    };
    const search = searchWith([identity], [drop, forwarded]);
    const result = await inspect(search);
    expect(result).toMatchObject({
      state: "observed",
      identity: { scope: "CV", namespace: identity.namespace },
      start: now - 200,
      end: now,
      capped: false,
      observations: [
        { verdict: "DROPPED", destinationPort: 3306, reason: "POLICY_DENIED" },
        { verdict: "FORWARDED" },
      ],
    });
    const options = search.mock.calls[1][0];
    expect(options.earliest).toBe(String(now - 200));
    expect(options.search).toContain(
      "`adm_index_hubble` `adm_hubble_sourcetypes`",
    );
    expect(options.search).toContain('flow_cluster=="K8-Fabrix-AI"');
    expect(options.search).toContain(
      'adm_src_pod=="ad-ecommerce-microk8s/ecommerce-pod"',
    );
    expect(options.search).not.toContain("outputlookup");
  });

  it("does not search flows for ambiguous, stale or unverified identities", async () => {
    for (const records of [
      [],
      [identity, { ...identity, cluster: "other" }],
      [{ ...identity, adm_pod_end: now - 1 }],
      [{ ...identity, scope_mapping_verified: 0 }],
      [{ ...identity, node: "reassigned-machine" }],
    ]) {
      const search = searchWith(records, []);
      await expect(inspect(search)).resolves.toEqual({
        state: "identity-unavailable",
      });
      expect(search).toHaveBeenCalledTimes(1);
    }
  });

  it("rejects an address-only match, a cross-cluster event, or an expired observation", async () => {
    for (const row of [
      { ...drop, adm_src_pod: "other-namespace/ecommerce-pod" },
      { ...drop, source_cluster: "other-cluster" },
      { ...drop, observed_at: now - 201 },
    ]) {
      await expect(inspect(searchWith([identity], [row]))).rejects.toThrow(
        "did not match the selected workload",
      );
    }
  });

  it("accepts Cilium default only for the verified collector and observing pod node", async () => {
    const localDrop = {
      ...drop,
      collector_cluster: identity.cluster,
      node_path: node.machine,
      source_cluster: "default",
    };
    const localForwarded = {
      ...localDrop,
      node_path: `${identity.cluster}/${node.machine}`,
      source_ip: drop.destination_ip,
      destination_ip: drop.source_ip,
      adm_src_pod: undefined,
      adm_dst_pod: drop.adm_src_pod,
      source_cluster: undefined,
      destination_cluster: "default",
      adm_hp_verdict: "FORWARDED",
      adm_hp_reason: undefined,
    };
    const search = searchWith([identity], [localDrop, localForwarded]);
    await expect(inspect(search)).resolves.toMatchObject({
      observations: [{ verdict: "DROPPED" }, { verdict: "FORWARDED" }],
    });
    expect(search.mock.calls[1][0].search).toContain(
      'collector_cluster=="K8-Fabrix-AI" AND (node_path=="appd-k8-4" OR node_path=="K8-Fabrix-AI/appd-k8-4")',
    );
    for (const row of [
      { ...localDrop, collector_cluster: undefined },
      { ...localDrop, collector_cluster: "other-cluster" },
      { ...localDrop, node_path: undefined },
      { ...localDrop, node_path: "appd-k8-5" },
      { ...localDrop, node_path: "other-cluster/appd-k8-4" },
      { ...localDrop, source_cluster: "remote-cluster" },
      { ...localDrop, adm_src_pod: "elsewhere/ecommerce-pod" },
      { ...localDrop, source_ip: "10.245.3.96" },
    ]) {
      await expect(inspect(searchWith([identity], [row]))).rejects.toThrow(
        "did not match the selected workload",
      );
    }
  });

  it("distinguishes empty results, caps, and incomplete searches", async () => {
    await expect(inspect(searchWith([identity], []))).resolves.toMatchObject({
      state: "observed",
      observations: [],
      capped: false,
    });
    const capped = await inspect(
      searchWith(
        [identity],
        Array.from({ length: 101 }, () => drop),
      ),
    );
    expect(capped.state === "observed" && capped.observations.length).toBe(100);
    expect(capped).toMatchObject({ capped: true });
    await expect(
      inspect(searchWith([identity], [], ["timed out"])),
    ).rejects.toThrow("incomplete");
  });
});
