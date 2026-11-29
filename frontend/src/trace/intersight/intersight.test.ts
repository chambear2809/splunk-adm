import { describe, expect, it } from "vitest";
import type { TraceHop } from "../../data/pathTrace";
import {
  INTERSIGHT_FORBIDDEN_SOURCETYPE,
  attachIntersightFiHops,
  buildIntersightPinSearch,
  extractIntersightRedundancyFlags,
} from "./index";

const EARLIEST = 1790000000;
const LATEST = 1790003600;
const WITHIN = 1790001800;
const SCOPE = "dc1:prod";

function makeDualVdsAndFiHops(): TraceHop[] {
  return [
    {
      kind: "virtual_switch",
      label: "VDS · esx-03",
      detail: "VDS · on esx-03 · inferred portgroup",
      out: "vmnic2, vmnic3",
      evidence: "inferred",
      sources: ["VMware vSphere"],
      seen: [],
    },
    {
      kind: "switch",
      label: "UCS FI-A / FI-B",
      detail: "Fabric Interconnect · host uplinks",
      evidence: "inferred",
      sources: [],
      seen: [],
      alternatives: [
        { device: "ucs-fi-a", label: "ucs-fi-a" },
        { device: "ucs-fi-b", label: "ucs-fi-b" },
      ],
    },
    {
      kind: "switch",
      device: "leaf-103",
      label: "leaf-103",
      detail: "ACI leaf",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Eth1/12"],
    },
  ];
}

function makeDualFabricRows() {
  return [
    {
      _time: WITHIN,
      row_type: "esxi_vmnic",
      host: "esx-03",
      vmnic: "vmnic2",
      mac: "00:25:B5:0A:00:01",
      scope: SCOPE,
    },
    {
      _time: WITHIN,
      row_type: "esxi_vmnic",
      host: "esx-03",
      vmnic: "vmnic3",
      mac: "00:25:B5:0B:00:01",
      scope: SCOPE,
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "adapterHostEthInterface",
      ObjectType: "adapter.HostEthInterface",
      Moid: "ahei-001",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Name: "vnic-esx03-a",
      MacAddress: "00:25:b5:0a:00:01",
      OperState: "up",
      Vethernet: {
        OperState: "up",
        PinnedInterfaceDn: "sys/switch-A/slot-1/switch-ether/port-9",
        PinnedInterface: { Moid: "epp-a-1-9", SlotId: 1, PortId: 9 },
        NetworkElement: { SwitchId: "A" },
        BoundInterface: { PortChannelId: 101 },
      },
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "adapterHostEthInterface",
      ObjectType: "adapter.HostEthInterface",
      Moid: "ahei-002",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Name: "vnic-esx03-b",
      MacAddress: "00:25:b5:0b:00:01",
      OperState: "up",
      Vethernet: {
        OperState: "up",
        PinnedInterfaceDn: "sys/switch-B/slot-1/switch-ether/port-9",
        PinnedInterface: { Moid: "epp-b-1-9", SlotId: 1, PortId: 9 },
        NetworkElement: { SwitchId: "B" },
        BoundInterface: { PortChannelId: 102 },
      },
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "etherPhysicalPort",
      ObjectType: "ether.PhysicalPort",
      Moid: "epp-a-1-9",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Parent: { Moid: "ne-fi-a" },
      SwitchId: "A",
      SlotId: 1,
      PortId: 9,
      PortChannelId: 101,
      Dn: "sys/switch-A/slot-1/switch-ether/port-9",
      OperState: "up",
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "etherPhysicalPort",
      ObjectType: "ether.PhysicalPort",
      Moid: "epp-b-1-9",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Parent: { Moid: "ne-fi-b" },
      SwitchId: "B",
      SlotId: 1,
      PortId: 9,
      PortChannelId: 102,
      Dn: "sys/switch-B/slot-1/switch-ether/port-9",
      OperState: "up",
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "etherPortChannel",
      ObjectType: "ether.PortChannel",
      Moid: "epc-a-101",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Parent: { Moid: "ne-fi-a" },
      SwitchId: "A",
      PortChannelId: 101,
      Name: "pc-101",
      OperState: "up",
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:networkobjects",
      source: "etherPortChannel",
      ObjectType: "ether.PortChannel",
      Moid: "epc-b-102",
      AccountMoid: "acct-1",
      RegisteredDevice: { Moid: "reg-fi-pair-1" },
      Parent: { Moid: "ne-fi-b" },
      SwitchId: "B",
      PortChannelId: 102,
      Name: "pc-102",
      OperState: "up",
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:profiles",
      source: "fabricSwitchProfile",
      ObjectType: "fabric.SwitchProfile",
      Moid: "fsp-a",
      AccountMoid: "acct-1",
      Name: "ucs-fi-a",
      SwitchId: "A",
      AssociatedSwitch: { Moid: "ne-fi-a" },
      SwitchClusterProfile: { Moid: "fscp-1" },
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:profiles",
      source: "fabricSwitchProfile",
      ObjectType: "fabric.SwitchProfile",
      Moid: "fsp-b",
      AccountMoid: "acct-1",
      Name: "ucs-fi-b",
      SwitchId: "B",
      AssociatedSwitch: { Moid: "ne-fi-b" },
      SwitchClusterProfile: { Moid: "fscp-1" },
    },
    {
      _time: WITHIN,
      sourcetype: "cisco:intersight:profiles",
      source: "fabricSwitchClusterProfile",
      ObjectType: "fabric.SwitchClusterProfile",
      Moid: "fscp-1",
      AccountMoid: "acct-1",
      Name: "ucs-dc1-fi-cluster",
      DeployStatus: "Complete",
      SwitchProfilesCount: 2,
      SwitchProfiles: [{ Moid: "fsp-a" }, { Moid: "fsp-b" }],
    },
  ];
}

describe("attachIntersightFiHops", () => {
  it("1. annotates dual-fabric (A+B) inferred FI hops without upgrading evidence to packet-observed", () => {
    const hops = makeDualVdsAndFiHops();
    const out = attachIntersightFiHops(hops, makeDualFabricRows(), {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    const fiHop = out[1];
    expect(fiHop.evidence).toBe("inferred");
    expect(fiHop.sources).toContain("Cisco Intersight");
    expect(fiHop.intersight?.coverage).toBe("covered");
    expect(fiHop.intersight?.redundancy).toBe("dual_fabric");
    expect(fiHop.intersight?.fabrics).toEqual(["A", "B"]);
    expect(fiHop.intersight?.singleFabricFlag).toBeUndefined();
    expect(fiHop.intersight?.basis).toBe("inventory_pinning");
    expect(fiHop.detail).toContain("not packet observation");
    expect(extractIntersightRedundancyFlags(out)).toEqual([]);
    // Non-FI leaf hop remains untouched
    expect(out[2]).toEqual(hops[2]);
  });

  it("2. keeps single-fabric (A only) hop as inferred and emits degraded/outage-risk Blast Radius flag when all host vmnics resolve to one fabric", () => {
    const hops = makeDualVdsAndFiHops().map((h) =>
      h.kind === "virtual_switch" ? { ...h, out: "vmnic2" } : h,
    );
    const singleFabricRows = makeDualFabricRows().filter(
      (r) =>
        !("Moid" in r && (r.Moid === "ahei-002" || r.Moid === "epp-b-1-9")) &&
        !("vmnic" in r && r.vmnic === "vmnic3"),
    );

    const out = attachIntersightFiHops(hops, singleFabricRows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    const fiHop = out[1];
    expect(fiHop.evidence).toBe("inferred");
    expect(fiHop.intersight?.coverage).toBe("covered");
    expect(fiHop.intersight?.redundancy).toBe("single_fabric");
    expect(fiHop.intersight?.fabrics).toEqual(["A"]);
    expect(fiHop.intersight?.singleFabricFlag).toEqual(
      expect.objectContaining({
        status: "single_fabric",
        presentFabric: "A",
        missingFabric: "B",
        blastRadiusSeverity: "outage",
        risk: "outage_risk",
        degraded: true,
      }),
    );
    expect(extractIntersightRedundancyFlags(out)).toHaveLength(1);
  });

  it("2c. stays partial (neither dual nor single) when vswitch.out lists only one uplink and another host vmnic pins to the other fabric", () => {
    const hops = makeDualVdsAndFiHops().map((h) =>
      h.kind === "virtual_switch" ? { ...h, out: "vmnic2" } : h,
    );
    const out = attachIntersightFiHops(hops, makeDualFabricRows(), {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].intersight?.coverage).toBe("partial");
    expect(out[1].intersight?.redundancy).toBe("partial");
    expect(out[1].intersight?.fabrics).toEqual(["A", "B"]);
    expect(out[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(out[1].intersight?.reason).toContain("vmnic2");
    expect(extractIntersightRedundancyFlags(out)).toEqual([]);
  });

  it("2e. never reports dual_fabric when only a vmnic on another vSwitch reaches the second fabric", () => {
    // Data vDS uplinks vmnic2 + vmnic4 both pin to FI-A; storage vSwitch vmnic3 pins to FI-B.
    const hops = makeDualVdsAndFiHops().map((h) =>
      h.kind === "virtual_switch" ? { ...h, out: "vmnic2, vmnic4" } : h,
    );
    const rows = [
      ...makeDualFabricRows(),
      {
        _time: WITHIN,
        row_type: "esxi_vmnic",
        host: "esx-03",
        vmnic: "vmnic4",
        mac: "00:25:B5:0A:00:02",
        scope: SCOPE,
      },
      {
        _time: WITHIN,
        sourcetype: "cisco:intersight:networkobjects",
        source: "adapterHostEthInterface",
        Moid: "ahei-003",
        AccountMoid: "acct-1",
        RegisteredDevice: { Moid: "reg-fi-pair-1" },
        MacAddress: "00:25:b5:0a:00:02",
        OperState: "up",
        Vethernet: {
          PinnedInterface: { Moid: "epp-a-1-10", SlotId: 1, PortId: 10 },
          NetworkElement: { SwitchId: "A" },
        },
      },
      {
        _time: WITHIN,
        sourcetype: "cisco:intersight:networkobjects",
        source: "etherPhysicalPort",
        Moid: "epp-a-1-10",
        AccountMoid: "acct-1",
        RegisteredDevice: { Moid: "reg-fi-pair-1" },
        SwitchId: "A",
        SlotId: 1,
        PortId: 10,
        OperState: "up",
      },
    ];
    const out = attachIntersightFiHops(hops, rows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].intersight?.redundancy).toBe("partial");
    expect(out[1].intersight?.coverage).toBe("partial");
    expect(out[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(out[1].intersight?.reason).toMatch(/vmnic2, vmnic4/);
  });

  it("2f. requires a known vSwitch host before using host-wide inventory vmnics", () => {
    const hops = makeDualVdsAndFiHops().map((h) =>
      h.kind === "virtual_switch"
        ? { ...h, detail: "VDS · inferred portgroup" }
        : h,
    );
    const out = attachIntersightFiHops(hops, makeDualFabricRows(), {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].intersight?.coverage).toBe("not_covered");
    expect(out[1].intersight?.redundancy).toBe("not_covered");
    expect(extractIntersightRedundancyFlags(out)).toEqual([]);
  });

  it("2g. resolves repeated adapterHostEthInterface polls to the newest row, not the last row", () => {
    const hops = makeDualVdsAndFiHops();
    const base = makeDualFabricRows();
    const olderB = base.find((r) => "Moid" in r && r.Moid === "ahei-002")!;
    // Splunk returns newest first: the newer poll (vNIC down) precedes the older one.
    const rows = [
      { ...olderB, _time: WITHIN + 60, OperState: "down" },
      ...base,
    ];
    const out = attachIntersightFiHops(hops, rows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].intersight?.redundancy).toBe("single_fabric");
    expect(out[1].intersight?.singleFabricFlag?.presentFabric).toBe("A");
  });

  it("2d. emits partial (never single_fabric outage) when a host vmnic lacks Intersight hostEth or port telemetry", () => {
    const hops = makeDualVdsAndFiHops();

    // Case 1: vmnic3 lacks adapterHostEthInterface
    const missingHostEthRows = makeDualFabricRows().filter(
      (r) => !("Moid" in r && r.Moid === "ahei-002"),
    );
    const outMissingHostEth = attachIntersightFiHops(hops, missingHostEthRows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(outMissingHostEth[1].intersight?.coverage).toBe("partial");
    expect(outMissingHostEth[1].intersight?.redundancy).toBe("partial");
    expect(outMissingHostEth[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(outMissingHostEth[1].intersight?.reason).toContain("vmnic3");
    expect(extractIntersightRedundancyFlags(outMissingHostEth)).toEqual([]);

    // Case 2: vmnic3 has adapterHostEthInterface (up) but lacks etherPhysicalPort and etherPortChannel
    const missingPortRows = makeDualFabricRows().filter(
      (r) =>
        !("Moid" in r && (r.Moid === "epp-b-1-9" || r.Moid === "epc-b-102")),
    );
    const outMissingPort = attachIntersightFiHops(hops, missingPortRows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(outMissingPort[1].intersight?.coverage).toBe("partial");
    expect(outMissingPort[1].intersight?.redundancy).toBe("partial");
    expect(outMissingPort[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(outMissingPort[1].intersight?.reason).toContain("vmnic3");

    // Case 3: vswitch.out lists vmnic3, but ESXi inventory omitted vmnic3
    const missingInventoryRows = makeDualFabricRows().filter(
      (r) => !("vmnic" in r && r.vmnic === "vmnic3"),
    );
    const outMissingInv = attachIntersightFiHops(hops, missingInventoryRows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(outMissingInv[1].intersight?.coverage).toBe("partial");
    expect(outMissingInv[1].intersight?.redundancy).toBe("partial");
    expect(outMissingInv[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(outMissingInv[1].intersight?.reason).toContain("vmnic3");
  });

  it("2b. treats down FI-B port as single-fabric A only and emits single-fabric flag", () => {
    const hops = makeDualVdsAndFiHops();
    const rows = makeDualFabricRows().map((r) =>
      "Moid" in r && (r.Moid === "epp-b-1-9" || r.Moid === "epc-b-102")
        ? { ...r, OperState: "down" }
        : r,
    );

    const out = attachIntersightFiHops(hops, rows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].evidence).toBe("inferred");
    expect(out[1].intersight?.redundancy).toBe("single_fabric");
    expect(out[1].intersight?.singleFabricFlag?.presentFabric).toBe("A");
    expect(out[1].intersight?.singleFabricFlag?.missingFabric).toBe("B");
  });

  it("3. fails closed on ambiguous MAC (same MAC maps to multiple FI ports) without attaching observed hop", () => {
    const hops = makeDualVdsAndFiHops();
    const rows = [
      ...makeDualFabricRows(),
      {
        _time: WITHIN + 10,
        sourcetype: "cisco:intersight:networkobjects",
        source: "adapterHostEthInterface",
        ObjectType: "adapter.HostEthInterface",
        Moid: "ahei-999-duplicate",
        AccountMoid: "acct-1",
        RegisteredDevice: { Moid: "reg-fi-pair-1" },
        Name: "vnic-esx03-dup",
        MacAddress: "00:25:b5:0a:00:01",
        OperState: "up",
        Vethernet: {
          OperState: "up",
          PinnedInterfaceDn: "sys/switch-B/slot-1/switch-ether/port-14",
          PinnedInterface: { Moid: "epp-b-1-14", SlotId: 1, PortId: 14 },
          NetworkElement: { SwitchId: "B" },
          BoundInterface: { PortChannelId: 102 },
        },
      },
    ];

    const out = attachIntersightFiHops(hops, rows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    const fiHop = out[1];
    expect(fiHop.evidence).toBe("inferred");
    expect(fiHop.sources).not.toContain("Cisco Intersight");
    expect(fiHop.intersight?.coverage).toBe("ambiguous_mac");
    expect(fiHop.intersight?.redundancy).toBe("not_covered");
    expect(fiHop.intersight?.pins).toEqual([]);
  });

  it("4. marks missing telemetry as not_covered and leaves hops unchanged without inventing hops", () => {
    const hops = makeDualVdsAndFiHops();
    const out = attachIntersightFiHops(hops, [], {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out).toHaveLength(hops.length);
    expect(out[0]).toEqual(hops[0]);
    expect(out[1].evidence).toBe("inferred");
    expect(out[1].sources).toEqual([]);
    expect(out[1].seen).toEqual([]);
    expect(out[1].intersight?.coverage).toBe("not_covered");
    expect(out[1].intersight?.redundancy).toBe("not_covered");
    expect(out[2]).toEqual(hops[2]);

    // Never invent a hop when hops is empty
    expect(
      attachIntersightFiHops([], makeDualFabricRows(), {
        scope: SCOPE,
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toEqual([]);
  });

  it("handles flat dotted spath output from Splunk searches and ignores forbidden/out-of-scope rows", () => {
    const hops = makeDualVdsAndFiHops();
    const rows = [
      {
        _time: WITHIN,
        sourcetype: "vmware:inv:hostsystem",
        hypervisor_name: "esx-03",
        changeSet: {
          config: {
            network: {
              pnic: {
                PhysicalNic: [
                  { device: "vmnic2", mac: "00:25:B5:0A:00:01" },
                  { device: "vmnic3", mac: "00:25:B5:0B:00:01" },
                ],
              },
            },
          },
        },
      },
      {
        _time: WITHIN,
        sourcetype: "cisco:intersight:networkObjects",
        source: "adapterHostEthInterface",
        Moid: "ahei-flat-a",
        MacAddress: "00:25:B5:0A:00:01",
        OperState: "up",
        "Vethernet.NetworkElement.SwitchId": "A",
        "Vethernet.PinnedInterface.Moid": "epp-flat-a",
        "Vethernet.PinnedInterface.SlotId": "1",
        "Vethernet.PinnedInterface.PortId": "5",
        "Vethernet.BoundInterface.PortChannelId": "201",
      },
      {
        _time: WITHIN,
        sourcetype: "cisco:intersight:networkObjects",
        source: "etherPhysicalPort",
        Moid: "epp-flat-a",
        SwitchId: "A",
        SlotId: "1",
        PortId: "5",
        PortChannelId: "201",
        OperState: "up",
      },
      // Forbidden sourcetype and wrong-scope row must be ignored
      {
        _time: WITHIN,
        sourcetype: INTERSIGHT_FORBIDDEN_SOURCETYPE,
        source: "fabricSwitchProfile",
        Moid: "bad-st",
        Name: "wrong-st",
        SwitchId: "B",
      },
      {
        _time: WITHIN,
        scope: "dc2:other",
        sourcetype: "cisco:intersight:networkobjects",
        source: "adapterHostEthInterface",
        Moid: "wrong-scope-b",
        MacAddress: "00:25:B5:0B:00:01",
        OperState: "up",
        "Vethernet.NetworkElement.SwitchId": "B",
        "Vethernet.PinnedInterface.SlotId": "1",
        "Vethernet.PinnedInterface.PortId": "5",
      },
    ];

    const out = attachIntersightFiHops(hops, rows, {
      scope: SCOPE,
      earliest: EARLIEST,
      latest: LATEST,
    });

    expect(out[1].evidence).toBe("inferred");
    expect(out[1].intersight?.coverage).toBe("partial");
    expect(out[1].intersight?.redundancy).toBe("partial");
    expect(out[1].intersight?.singleFabricFlag).toBeUndefined();
    expect(out[1].intersight?.reason).toContain("vmnic3");
    expect(out[1].intersight?.fabrics).toEqual(["A"]);
  });
});

describe("buildIntersightPinSearch", () => {
  it("5. never selects _raw or sensitive fields and places | head (maxRows+1) before | sort and | table", () => {
    const spl = buildIntersightPinSearch({
      index: "intersight_prod",
      hostMacs: ["00:25:B5:0A:00:01", "0025.b50b.0001"],
      earliest: EARLIEST,
      latest: LATEST,
      maxRows: 250,
    });

    const forbidden = [
      "_raw",
      "password",
      "secret",
      "token",
      "cookie",
      "credential",
      "ClaimedByUserName",
      "Owners",
      "http_url",
      "src_user",
      "dest_user",
      "community",
      "varbind",
    ];
    for (const term of forbidden) {
      expect(spl.toLowerCase()).not.toContain(term.toLowerCase());
    }

    const headIdx = spl.indexOf("| head 251");
    const sortIdx = spl.indexOf("| sort 0 - _time");
    const tableIdx = spl.indexOf("| table ");
    expect(headIdx).toBeGreaterThan(-1);
    expect(sortIdx).toBeGreaterThan(headIdx);
    expect(tableIdx).toBeGreaterThan(sortIdx);
    expect(spl).toContain('"00:25:b5:0a:00:01"');
    expect(spl).toContain('"00:25:b5:0b:00:01"');
  });

  it("6. queries cisco:intersight:networkobjects and cisco:intersight:profiles and NEVER cisco:intersight:fabric", () => {
    const spl = buildIntersightPinSearch({
      index: "intersight_prod",
      hostMacs: ["00:25:b5:0a:00:01"],
      earliest: EARLIEST,
      latest: LATEST,
      maxRows: 100,
    });

    expect(spl).toContain("cisco:intersight:networkobjects");
    expect(spl).toContain("cisco:intersight:networkObjects");
    expect(spl).toContain("cisco:intersight:profiles");
    expect(spl).toContain("adapterHostEthInterface");
    expect(spl).toContain("etherPhysicalPort");
    expect(spl).toContain("etherPortChannel");
    expect(spl).toContain("fabricSwitchProfile");
    expect(spl).toContain("fabricSwitchClusterProfile");
    expect(spl).not.toContain(INTERSIGHT_FORBIDDEN_SOURCETYPE);
  });

  it("fails closed when index is unconfigured_optional or contains unsafe characters", () => {
    expect(() =>
      buildIntersightPinSearch({
        index: "unconfigured_optional",
        hostMacs: ["00:25:b5:0a:00:01"],
        earliest: EARLIEST,
        latest: LATEST,
        maxRows: 50,
      }),
    ).toThrow();

    expect(() =>
      buildIntersightPinSearch({
        index: "intersight | delete",
        hostMacs: ["00:25:b5:0a:00:01"],
        earliest: EARLIEST,
        latest: LATEST,
        maxRows: 50,
      }),
    ).toThrow();
  });
});
