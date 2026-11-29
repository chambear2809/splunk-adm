import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
import { parseProtocolProfiles } from "../../inputs";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  FORBIDDEN_SENSITIVE_FIELDS,
  assertNoForbiddenFieldsInSpl,
  isFieldAllowedForLens,
} from "../../shared/fields";
import {
  MAX_TREND_BUCKETS,
  MAX_TREND_ENTITIES,
} from "../../shared/metricsRunner";
import {
  ENTITY_SENSOR_SCALE_TABLE,
  buildOpticsAristaDomSearch,
  buildOpticsCatalystSearch,
  buildOpticsHardwareAnalysis,
  buildOpticsMerakiSearch,
  buildOpticsRawEventsUrl,
  buildOpticsSc4snmpChassisSummarySpl,
  buildOpticsSc4snmpSummarySpl,
  buildOpticsSc4snmpTrendSpl,
  convertEntPhySensorReading,
  investigateOpticsHardware,
  makeOpticsHardwareRowId,
  normalizeAristaDomRow,
  normalizeCatalystHealthRow,
  normalizeMerakiOpticsRows,
  normalizeSc4snmpOpticsRow,
  resolveOpticsHardwareThresholds,
  resolveOpticsSourcesForProfile,
  summarizeOpticsHardware,
  validateOpticsHardwareExtra,
  type NormalizedOpticsHardwareEvent,
} from "./adapter";

const EARLIEST = 1732752000;
const NOW = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "optics-dc1",
    source: "protocol_optics_hardware",
    lens: "optics_hardware",
    scope: "prod:dc1",
    index: "netmetrics",
    observer: "sc4snmp-01",
    validFrom: EARLIEST - 3600,
    validUntil: NOW + 3600,
    ...overrides,
  };
}

function makeConfig(
  profiles: BaseProtocolProfile[],
  fingerprint = "fp-optics-initial",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "optics_hardware",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

function readFixtureRows(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("validateOpticsHardwareExtra (fail-closed profile validation)", () => {
  it("accepts valid sourceKind and integer thresholds and integrates with parseProtocolProfiles", () => {
    expect(validateOpticsHardwareExtra(undefined)).toBeUndefined();
    expect(
      validateOpticsHardwareExtra({
        sourceKind: "sc4snmp_metrics",
        rxWarnDbm: -14,
        txWarnDbm: -11,
        tempWarnC: 68,
        cpuWarnPct: 80,
        memWarnPct: 90,
      }),
    ).toEqual({
      sourceKind: "sc4snmp_metrics",
      rxWarnDbm: -14,
      txWarnDbm: -11,
      tempWarnC: 68,
      cpuWarnPct: 80,
      memWarnPct: 90,
    });

    const parsed = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "optics-dc1",
            source: "protocol_optics_hardware",
            lens: "optics_hardware",
            scope: "prod:dc1",
            index: "netmetrics",
            observer: "sc4snmp-01",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: {
              sourceKind: "meraki_optics",
              rxWarnDbm: -15,
              cpuWarnPct: 88,
            },
          },
        ],
      },
      { optics_hardware: validateOpticsHardwareExtra },
    );
    expect(resolveOpticsHardwareThresholds(parsed[0])).toEqual({
      sourceKind: "meraki_optics",
      rxWarnDbm: -15,
      txWarnDbm: -10,
      tempWarnC: 70,
      cpuWarnPct: 88,
      memWarnPct: 85,
    });
  });

  it("rejects unknown keys, non-integers, and out-of-range thresholds", () => {
    expect(() => validateOpticsHardwareExtra({ unknownKey: 1 })).toThrow(
      /Unsupported optics_hardware/,
    );
    expect(() =>
      validateOpticsHardwareExtra({ sourceKind: "snmp_v2" }),
    ).toThrow(/sourceKind/);
    expect(() => validateOpticsHardwareExtra({ rxWarnDbm: -12.5 })).toThrow(
      /rxWarnDbm/,
    );
    expect(() => validateOpticsHardwareExtra({ rxWarnDbm: -41 })).toThrow(
      /rxWarnDbm/,
    );
    expect(() => validateOpticsHardwareExtra({ rxWarnDbm: 11 })).toThrow(
      /rxWarnDbm/,
    );
    expect(() => validateOpticsHardwareExtra({ txWarnDbm: -41 })).toThrow(
      /txWarnDbm/,
    );
    expect(() => validateOpticsHardwareExtra({ tempWarnC: 0 })).toThrow(
      /tempWarnC/,
    );
    expect(() => validateOpticsHardwareExtra({ tempWarnC: 121 })).toThrow(
      /tempWarnC/,
    );
    expect(() => validateOpticsHardwareExtra({ cpuWarnPct: 85.2 })).toThrow(
      /cpuWarnPct/,
    );
    expect(() => validateOpticsHardwareExtra({ cpuWarnPct: 101 })).toThrow(
      /cpuWarnPct/,
    );
    expect(() => validateOpticsHardwareExtra({ memWarnPct: 0 })).toThrow(
      /memWarnPct/,
    );
    expect(() =>
      validateOpticsHardwareExtra(
        "invalid" as unknown as Record<string, unknown>,
      ),
    ).toThrow(/object/);
    expect(() =>
      validateOpticsHardwareExtra(["bad"] as unknown as Record<
        string,
        unknown
      >),
    ).toThrow(/object/);
  });
});

describe("SC4SNMP bounded | mstats SPL builders & security", () => {
  it("omits span= on summary, quotes hyphenated metrics, ranks before head, and allows only allowlisted aliases/dims", () => {
    const sensorSpl = buildOpticsSc4snmpSummarySpl({
      index: "adm_metrics",
      earliest: EARLIEST,
      latest: NOW,
      filter: { device: "leaf1.dc1.example", iface: "Ethernet1/49" },
      maxRows: 256,
    });
    expect(sensorSpl).toContain("| mstats ");
    expect(sensorSpl).not.toContain("span=");
    expect(sensorSpl).toContain(
      '"sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue"',
    );
    expect(sensorSpl).toContain(
      '"sc4snmp.ENTITY-SENSOR-MIB.entPhySensorScale"',
    );
    expect(sensorSpl).toContain(
      '"sc4snmp.ENTITY-SENSOR-MIB.entPhySensorPrecision"',
    );
    expect(sensorSpl).not.toContain("*");
    expect(sensorSpl).toContain("| sort 0 + entPhySensorValue | head 257");
    expect(sensorSpl.indexOf("| sort 0 + entPhySensorValue")).toBeLessThan(
      sensorSpl.indexOf("| head 257"),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", sensorSpl),
    ).not.toThrow();

    const chassisSpl = buildOpticsSc4snmpChassisSummarySpl({
      index: "adm_metrics",
      earliest: EARLIEST,
      latest: NOW,
      maxRows: 256,
    });
    expect(chassisSpl).not.toContain("span=");
    expect(chassisSpl).toContain(
      'latest("sc4snmp.CISCO-ENVMON-MIB.ciscoEnvMonSupplyState") AS psu_status',
    );
    expect(chassisSpl).toContain(
      'avg("sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad") AS cpu_pct',
    );
    expect(chassisSpl).toContain(
      'latest("sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed") AS hr_storage_used',
    );
    expect(chassisSpl).toContain(
      'latest("sc4snmp.HOST-RESOURCES-MIB.hrStorageSize") AS hr_storage_size',
    );
    expect(chassisSpl).toContain("| sort 0 - cpu_pct | head 257");
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", chassisSpl),
    ).not.toThrow();

    // Verify every alias and BY dimension is in LENS_FIELD_ALLOWLISTS.optics_hardware
    const byMatch = sensorSpl.match(/\bBY\s+([^|]+)$|\bBY\s+([^|]+)\s*\|/);
    const dims = (byMatch?.[1] || byMatch?.[2] || "")
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    expect(dims.length).toBeGreaterThan(0);
    for (const dim of dims) {
      expect(isFieldAllowedForLens("optics_hardware", dim)).toBe(true);
    }
    for (const aliasMatch of sensorSpl.matchAll(/\bAS\s+([A-Za-z0-9_]+)/g)) {
      expect(isFieldAllowedForLens("optics_hardware", aliasMatch[1])).toBe(
        true,
      );
    }

    for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
      expect(sensorSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
      expect(chassisSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
    }
  });

  it("bounds trend queries to <= 8 entities and <= 32 buckets with span=", () => {
    const manyHosts = Array.from({ length: 12 }, (_, i) => `leaf-${i}.dc1`);
    const trendSpl = buildOpticsSc4snmpTrendSpl({
      index: "adm_metrics",
      entityValues: manyHosts,
      earliest: EARLIEST,
      latest: EARLIEST + 7 * 86400,
      maxRows: 256,
    });
    expect(trendSpl).toMatch(/span=\d+s/);
    expect(trendSpl).toContain("| sort 0 - _time | head 257");
    const hostFilters = trendSpl.match(/host="leaf-\d+\.dc1"/g) ?? [];
    expect(hostFilters.length).toBeLessThanOrEqual(MAX_TREND_ENTITIES);

    const spanMatch = trendSpl.match(/span=(\d+)s/);
    const spanSec = Number(spanMatch?.[1] ?? 0);
    expect(spanSec).toBeGreaterThan(0);
    expect(Math.ceil((7 * 86400) / spanSec)).toBeLessThanOrEqual(
      MAX_TREND_BUCKETS,
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", trendSpl),
    ).not.toThrow();
  });
});

describe("RFC 3433 entPhySensorScale exponent conversion", () => {
  it("covers all RFC 3433 scales 1..17 and converts units, milli, watts, and temperature accurately", () => {
    expect(ENTITY_SENSOR_SCALE_TABLE[1]).toEqual({
      name: "yocto",
      exponent: -24,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[8]).toEqual({
      name: "milli",
      exponent: -3,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[9]).toEqual({
      name: "units",
      exponent: 0,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[13]).toEqual({
      name: "tera",
      exponent: 12,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[14]).toEqual({
      name: "exa",
      exponent: 18,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[15]).toEqual({
      name: "peta",
      exponent: 15,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[16]).toEqual({
      name: "zetta",
      exponent: 21,
    });
    expect(ENTITY_SENSOR_SCALE_TABLE[17]).toEqual({
      name: "yotta",
      exponent: 24,
    });

    const exaByCode = convertEntPhySensorReading({
      rawValue: 2,
      scale: 14,
      precision: 0,
      sensorType: 14,
    });
    expect(exaByCode.scaleName).toBe("exa");
    expect(exaByCode.scaleExponent).toBe(18);
    expect(exaByCode.scaledValue).toBe(2e18);

    const petaByName = convertEntPhySensorReading({
      rawValue: 3,
      scale: "peta",
      precision: 0,
      sensorType: 14,
    });
    expect(petaByName.scaleCode).toBe(15);
    expect(petaByName.scaleExponent).toBe(15);
    expect(petaByName.scaledValue).toBe(3e15);

    // units (9), precision 1, raw -184 => -18.4 dBm
    const unitsDbm = convertEntPhySensorReading({
      rawValue: -184,
      scale: 9,
      precision: 1,
      sensorType: 14, // dBm
    });
    expect(unitsDbm.covered).toBe(true);
    expect(unitsDbm.unit).toBe("dBm");
    expect(unitsDbm.dbm).toBeCloseTo(-18.4, 5);
    expect(unitsDbm.scaleName).toBe("units");
    expect(unitsDbm.scaleExponent).toBe(0);

    // milli (8), precision 0, raw -3800 => -3.8 dBm
    const milliDbm = convertEntPhySensorReading({
      rawValue: -3800,
      scale: 8,
      precision: 0,
      sensorType: 14,
    });
    expect(milliDbm.covered).toBe(true);
    expect(milliDbm.dbm).toBeCloseTo(-3.8, 5);
    expect(milliDbm.scaleName).toBe("milli");
    expect(milliDbm.scaleExponent).toBe(-3);

    // milli (8) watts (6), precision 1, raw 10 => 1 mW => 0.0 dBm
    const wattsToDbm = convertEntPhySensorReading({
      rawValue: 10,
      scale: 8,
      precision: 1,
      sensorType: 6, // watts
    });
    expect(wattsToDbm.covered).toBe(true);
    expect(wattsToDbm.dbm).toBeCloseTo(0, 5);

    // celsius (8), units (9), precision 1, raw 425 => 42.5 °C
    const temp = convertEntPhySensorReading({
      rawValue: 425,
      scale: 9,
      precision: 1,
      sensorType: 8,
    });
    expect(temp.covered).toBe(true);
    expect(temp.tempC).toBeCloseTo(42.5, 5);
  });

  it("marks reading Not covered when scale or precision is missing (never synthetic 0 dBm or 0°C)", () => {
    const missingScale = convertEntPhySensorReading({
      rawValue: -25,
      scale: undefined,
      precision: 1,
      sensorType: 14,
    });
    expect(missingScale.covered).toBe(false);
    expect(missingScale.dbm).toBeUndefined();
    expect(missingScale.tempC).toBeUndefined();

    const missingPrecision = convertEntPhySensorReading({
      rawValue: -25,
      scale: 9,
      precision: undefined,
      sensorType: 14,
    });
    expect(missingPrecision.covered).toBe(false);
    expect(missingPrecision.dbm).toBeUndefined();

    // Verify normalizeSc4snmpOpticsRow + buildOpticsHardwareAnalysis yield not_covered
    const rows = readFixtureRows(
      "fixtures/protocols/optics_hardware/sc4snmp_optics.ndjson",
    );
    const thresholds = resolveOpticsHardwareThresholds(makeProfile());
    const events = rows
      .map((r) => normalizeSc4snmpOpticsRow(r, thresholds))
      .filter((e): e is NormalizedOpticsHardwareEvent => Boolean(e))
      .map((event) => ({ event, indexName: "netmetrics" }));

    const missingRowEvent = events.find(
      (e) => e.event.device === "leaf2.dc1.example",
    );
    expect(missingRowEvent).toBeDefined();
    expect(missingRowEvent!.event.hasOpticalCoverage).toBe(false);
    expect(missingRowEvent!.event.domTxPowerDbm).toBeUndefined();
    expect(missingRowEvent!.event.domRxPowerDbm).toBeUndefined();

    const analysis = buildOpticsHardwareAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const leaf2Row = analysis.rows.find(
      (r) => r.device === "leaf2.dc1.example",
    );
    expect(leaf2Row?.status).toBe("not_covered");
    expect(leaf2Row?.domTxPowerDbm).toBeUndefined();

    // Non-faulted SC4SNMP optical row without vendor DOM threshold MIBs => not_covered, never ok
    const leaf1HealthyOptic = analysis.rows.find(
      (r) =>
        r.device === "leaf1.dc1.example" && r.interfaceName === "Ethernet1/48",
    );
    expect(leaf1HealthyOptic?.domRxPowerDbm).toBeCloseTo(-3.8, 2);
    expect(leaf1HealthyOptic?.hasThresholdCoverage).toBe(false);
    expect(leaf1HealthyOptic?.status).toBe("not_covered");
  });

  it("treats <= 0 W on Rx/Tx optical sensors as Loss of Signal (LOS) and flags attention", () => {
    const zeroWattsRx = convertEntPhySensorReading({
      rawValue: 0,
      scale: 8,
      precision: 1,
      sensorType: 6,
    });
    expect(zeroWattsRx.covered).toBe(true);
    expect(zeroWattsRx.unit).toBe("W");
    expect(zeroWattsRx.dbm).toBeUndefined();
    expect(zeroWattsRx.los).toBe(true);

    const negWattsTx = convertEntPhySensorReading({
      rawValue: -2,
      scale: 8,
      precision: 1,
      sensorType: 6,
    });
    expect(negWattsTx.los).toBe(true);

    const thresholds = resolveOpticsHardwareThresholds(makeProfile());
    const rxLosEv = normalizeSc4snmpOpticsRow(
      {
        _time: EARLIEST + 60,
        host: "leaf3.dc1.example",
        sourcetype: "sc4snmp:metric",
        entPhysicalName: "Ethernet1/1 Rx Power",
        ifName: "Ethernet1/1",
        entPhySensorValue: 0,
        entPhySensorType: 6,
        entPhySensorScale: 8,
        entPhySensorPrecision: 1,
        entPhySensorOperStatus: 1,
      },
      thresholds,
    );
    expect(rxLosEv).toBeDefined();
    expect(rxLosEv!.hasOpticalCoverage).toBe(true);
    expect(rxLosEv!.lossOfSignal).toBe(true);
    expect(rxLosEv!.flagged).toBe(true);

    const txLosEv = normalizeSc4snmpOpticsRow(
      {
        _time: EARLIEST + 70,
        host: "leaf3.dc1.example",
        sourcetype: "sc4snmp:metric",
        entPhysicalName: "Ethernet1/2 Tx Power",
        ifName: "Ethernet1/2",
        entPhySensorValue: 0,
        entPhySensorType: 6,
        entPhySensorScale: 8,
        entPhySensorPrecision: 1,
        entPhySensorOperStatus: 1,
      },
      thresholds,
    );
    expect(txLosEv?.lossOfSignal).toBe(true);
    expect(txLosEv?.flagged).toBe(true);
    expect(txLosEv?.reasons.some((r) => r.includes("Tx power"))).toBe(true);

    const analysis = buildOpticsHardwareAnalysis({
      events: [
        { event: rxLosEv!, indexName: "netmetrics" },
        { event: txLosEv!, indexName: "netmetrics" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.verdictStatus).toBe("attention");
    expect(analysis.rows).toHaveLength(2);
    expect(analysis.rows.every((r) => r.status === "attention")).toBe(true);
    expect(analysis.rows.every((r) => r.lossOfSignal)).toBe(true);
    expect(analysis.kpis.find((k) => k.id === "degraded-optics")?.value).toBe(
      "2",
    );
  });
});

describe("Arista 1918 UNQUALIFIED path", () => {
  it("projects only allowlisted fields, does not invent fields, and marks missing thresholds as Not covered", () => {
    const spl = buildOpticsAristaDomSearch({
      index: "arista_net",
      filter: { device: "arista-leaf-01" },
      maxRows: 256,
    });
    expect(spl).toContain('sourcetype="arista:eos:optics"');
    expect(spl).toContain("| head 257");
    expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
    expect(spl).not.toContain("lanz");
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", spl),
    ).not.toThrow();

    const rows = readFixtureRows(
      "fixtures/protocols/optics_hardware/arista_dom_unverified.ndjson",
    );
    const thresholds = resolveOpticsHardwareThresholds(
      makeProfile({ extra: { sourceKind: "arista_dom" } }),
    );
    const events = rows
      .map((r) => normalizeAristaDomRow(r, thresholds))
      .filter((e): e is NormalizedOpticsHardwareEvent => Boolean(e))
      .map((event) => ({ event, indexName: "arista_net" }));

    expect(events).toHaveLength(2);
    expect(events[0].event.unqualified).toBe(true);
    expect(events[0].event.hasThresholdCoverage).toBe(false);

    const analysis = buildOpticsHardwareAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
      unqualifiedOnly: true,
    });
    const healthyOptic = analysis.rows.find(
      (r) => r.device === "arista-leaf-01",
    );
    expect(healthyOptic?.status).toBe("not_covered");
    expect(analysis.verdict.toLowerCase()).toContain("unqualified");
  });

  it("excludes unqualified Arista DOM from auto and treats mixed unqualified kinds as not_covered", () => {
    const autoKinds = resolveOpticsSourcesForProfile(
      resolveOpticsHardwareThresholds(makeProfile()),
    );
    expect(autoKinds).toEqual([
      "sc4snmp_metrics",
      "meraki_optics",
      "catalyst_health",
    ]);
    expect(autoKinds).not.toContain("arista_dom");

    const mixed = buildOpticsHardwareAnalysis({
      events: [],
      thresholds: resolveOpticsHardwareThresholds(
        makeProfile({ extra: { sourceKind: "arista_dom" } }),
      ),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-arista",
          state: "complete",
        },
        {
          source: "protocol_optics_hardware",
          profile: "optics-gnmi",
          state: "complete",
        },
      ],
      capped: false,
      unqualifiedOnly: true,
    });
    expect(mixed.verdictStatus).toBe("not_covered");
  });

  it("never claims none_observed when an arista_dom unqualified search returns 0 rows", () => {
    const thresholds = resolveOpticsHardwareThresholds(
      makeProfile({ extra: { sourceKind: "arista_dom" } }),
    );
    const analysis = buildOpticsHardwareAnalysis({
      events: [],
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
      unqualifiedOnly: true,
    });
    expect(analysis.verdictStatus).toBe("not_covered");
    expect(analysis.coverageStatus).toBe("not_covered");
  });
});

describe("Meraki & Catalyst search builders and normalization", () => {
  it("builds Meraki JSON search with head-before-table and strictly excludes wireless packet_loss and http_url", () => {
    const spl = buildOpticsMerakiSearch({
      index: "meraki_idx",
      filter: { device: "ms390-core-01" },
      maxRows: 128,
    });
    expect(spl).toContain(
      'sourcetype="meraki:portstransceiversreadingshistorybyswitch"',
    );
    expect(spl).toContain('sourcetype="meraki:powermodulesstatusesbydevice"');
    expect(spl).not.toContain("meraki:wirelessdevicespacketlossbydevice");
    expect(spl).not.toContain("packet_loss");
    expect(spl).not.toContain("http_url");
    expect(spl).toContain("| head 129");
    expect(spl.indexOf("| head 129")).toBeLessThan(spl.indexOf("| table "));
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", spl),
    ).not.toThrow();

    const rows = readFixtureRows(
      "fixtures/protocols/optics_hardware/meraki_optics.ndjson",
    );
    const thresholds = resolveOpticsHardwareThresholds(
      makeProfile({ extra: { sourceKind: "meraki_optics" } }),
    );
    const events = rows
      .flatMap((r) => normalizeMerakiOpticsRows(r, thresholds))
      .map((event) => ({ event, indexName: "meraki_idx" }));

    expect(events.length).toBeGreaterThanOrEqual(4);
    const port50 = events.find((e) => e.event.subsystem === "50");
    expect(port50?.event.hasThresholdCoverage).toBe(true);
    expect(port50?.event.domRxPowerDbm).toBeCloseTo(-2.8, 2);

    const analysis = buildOpticsHardwareAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const psu2 = analysis.rows.find((r) => r.subsystem === "PSU-2");
    expect(psu2?.status).toBe("attention");
    expect(psu2?.psuRedundancyCue).toContain("PSU redundancy lost");
    expect(analysis.rows.every((r) => ITEM_ID_RE.test(r.id))).toBe(true);
    expect(analysis.rows.every((r) => !r.id.includes("->"))).toBe(true);
  });

  it("builds Catalyst devicehealth/issue search and keeps optical dBm Not covered on Catalyst-only rows", () => {
    const spl = buildOpticsCatalystSearch({
      index: "catalyst_idx",
      maxRows: 256,
    });
    expect(spl).toContain('sourcetype="cisco:dnac:devicehealth"');
    expect(spl).toContain('sourcetype="cisco:dnac:issue"');
    expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
    expect(() =>
      assertNoForbiddenFieldsInSpl("optics_hardware", spl),
    ).not.toThrow();

    const rows = readFixtureRows(
      "fixtures/protocols/optics_hardware/catalyst_health.ndjson",
    );
    const thresholds = resolveOpticsHardwareThresholds(
      makeProfile({ extra: { sourceKind: "catalyst_health" } }),
    );
    const events = rows
      .map((r) => normalizeCatalystHealthRow(r, thresholds))
      .filter((e): e is NormalizedOpticsHardwareEvent => Boolean(e))
      .map((event) => ({ event, indexName: "catalyst_idx" }));

    const analysis = buildOpticsHardwareAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const core = analysis.rows.find((r) => r.device === "cat9500-core-01");
    expect(core?.status).toBe("attention");
    expect(core?.cpuPct).toBeCloseTo(88.5, 1);
    expect(core?.domRxPowerDbm).toBeUndefined();
    expect(core?.hasOpticalCoverage).toBe(false);
  });
});

describe("blocked search handling, stale config recheck, sorting, and ITEM_ID safety", () => {
  it("reports unknown (never none_observed) when search is blocked at 0 rows and partial when > 0 rows", async () => {
    const clientBlocked: SearchClient = {
      search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()),
    };
    const res0 = await investigateOpticsHardware(
      clientBlocked,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "meraki_optics" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res0.verdictStatus).toBe("unknown");
    expect(res0.coverageStatus).toBe("unknown");
    expect(res0.bannerState).toBe("blocked");

    const summary0 = await summarizeOpticsHardware(
      clientBlocked,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "meraki_optics" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary0.status).toBe("unknown");

    // Partial when one source succeeds with >0 rows and another is blocked
    const merakiRows = readFixtureRows(
      "fixtures/protocols/optics_hardware/meraki_optics.ndjson",
    );
    const clientPartial: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        if (req.search.includes("eventcount")) {
          return { rows: [{ count: 1 }], warnings: [], errors: [] };
        }
        if (req.search.includes("meraki:")) {
          return { rows: merakiRows, warnings: [], errors: [] };
        }
        throw new SearchAccessDeniedError();
      }),
    };
    const resPartial = await investigateOpticsHardware(
      clientPartial,
      makeRequest(),
      makeConfig([
        makeProfile({ id: "p-meraki", extra: { sourceKind: "meraki_optics" } }),
        makeProfile({ id: "p-cat", extra: { sourceKind: "catalyst_health" } }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(resPartial.rows.length).toBeGreaterThan(0);
    expect(resPartial.bannerState).toBe("partial");
    expect(resPartial.bannerReason).toContain("denied");
  });

  it("detects stale configuration via protocolConfigClient.readProtocolProfileDocument", async () => {
    const readSpy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ id: "optics-dc1-rotated" })],
      });

    try {
      const client: SearchClient = {
        search: vi
          .fn()
          .mockResolvedValue({ rows: [], warnings: [], errors: [] }),
      };
      const result = await investigateOpticsHardware(
        client,
        makeRequest(),
        makeConfig([makeProfile()], "fp-optics-initial"),
        new AbortController().signal,
      );
      expect(readSpy).toHaveBeenCalledTimes(1);
      expect(result.bannerState).toBe("stale_config");
      expect(result.coverageStatus).toBe("unknown");
      expect(result.rows).toEqual([]);
    } finally {
      readSpy.mockRestore();
    }
  });

  it("enforces ITEM_ID regex on all row IDs, sorts degraded optics -> PSU -> CPU -> healthy, and validates raw-events URL quoting", () => {
    const id = makeOpticsHardwareRowId(
      "sc4snmp_metrics",
      "leaf1.dc1",
      "Ethernet 1/49 -> QSFP",
    );
    expect(id).toMatch(ITEM_ID_RE);
    expect(id).toContain("__");
    expect(id).not.toContain("->");

    const thresholds = resolveOpticsHardwareThresholds(makeProfile());
    const scRows = readFixtureRows(
      "fixtures/protocols/optics_hardware/sc4snmp_optics.ndjson",
    );
    const events = scRows
      .map((r) => normalizeSc4snmpOpticsRow(r, thresholds))
      .filter((e): e is NormalizedOpticsHardwareEvent => Boolean(e))
      .map((event) => ({ event, indexName: "netmetrics" }));

    const analysis = buildOpticsHardwareAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const attentionSubs = analysis.rows
      .filter((r) => r.attention)
      .map((r) => r.subsystem);
    expect(attentionSubs).toEqual([
      "Ethernet1/49 Rx Power",
      "PowerSupply-1",
      "Chassis",
    ]);

    for (const r of analysis.rows) {
      expect(r.id).toMatch(ITEM_ID_RE);
      expect(r.id).not.toContain("->");
    }

    const url = buildOpticsRawEventsUrl({
      index: "netmetrics",
      sourceKind: "sc4snmp_metrics",
      sourcetypes: ["sc4snmp:metric"],
      device: "leaf1.dc1.example",
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(url).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(() =>
      buildOpticsRawEventsUrl({
        index: "netmetrics",
        sourceKind: "meraki_optics",
        sourcetypes: [],
        device: 'bad"host',
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });

  it("fails closed as not_covered for unqualified gnmi_dom without invented searches", async () => {
    const search = vi.fn();
    const res = await investigateOpticsHardware(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "otel_metrics",
          extra: { sourceKind: "gnmi_dom" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(res.verdictStatus).toBe("not_covered");
  });

  it("prevents OK verdict in mixed-profile scope when unqualified gnmi_dom is paired with healthy SC4SNMP", async () => {
    const client: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        if (req.search.includes("ciscoEnvMonSupplyState")) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "leaf1.dc1.example",
                entPhysicalName: "PowerSupply-1",
                psu_status: 1,
                cpu_pct: 22,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const mixedCfg = makeConfig([
      makeProfile({
        id: "optics-sc4snmp",
        extra: { sourceKind: "sc4snmp_metrics" },
      }),
      makeProfile({
        id: "optics-gnmi",
        index: "otel_metrics",
        extra: { sourceKind: "gnmi_dom" },
      }),
    ]);

    const res = await investigateOpticsHardware(
      client,
      makeRequest(),
      mixedCfg,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].status).toBe("ok");
    expect(res.verdictStatus).not.toBe("ok");
    expect(res.verdictStatus).toBe("attention");
    expect(res.bannerState).toBe("partial");
    expect(
      res.outcomes.some(
        (o) => o.profile === "optics-gnmi" && o.state !== "complete",
      ),
    ).toBe(true);

    const summary = await summarizeOpticsHardware(
      client,
      makeRequest(),
      mixedCfg,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary.status).not.toBe("ok");
  });

  it("never reports OK when healthy rows exist alongside a blocked or unavailable source", async () => {
    const healthyChassisRow = {
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      entPhysicalName: "PowerSupply-1",
      psu_status: 1,
      cpu_pct: 18,
    };

    for (const mode of ["blocked", "unavailable"] as const) {
      const client: SearchClient = {
        search: vi.fn().mockImplementation(async (req: { search: string }) => {
          if (req.search.includes("ciscoEnvMonSupplyState")) {
            return { rows: [healthyChassisRow], warnings: [], errors: [] };
          }
          if (req.search.includes("meraki:")) {
            if (mode === "blocked") throw new SearchAccessDeniedError();
            throw new Error("Meraki search timeout");
          }
          return { rows: [], warnings: [], errors: [] };
        }),
      };

      const cfg = makeConfig([
        makeProfile({
          id: "p-sc4snmp",
          extra: { sourceKind: "sc4snmp_metrics" },
        }),
        makeProfile({
          id: "p-meraki",
          index: "meraki_idx",
          extra: { sourceKind: "meraki_optics" },
        }),
      ]);

      const res = await investigateOpticsHardware(
        client,
        makeRequest(),
        cfg,
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(res.rows.length).toBeGreaterThan(0);
      expect(res.rows.every((r) => r.status === "ok")).toBe(true);
      expect(res.verdictStatus).not.toBe("ok");
      expect(res.verdictStatus).toBe("attention");
      expect(res.bannerState).toBe("partial");

      const summary = await summarizeOpticsHardware(
        client,
        makeRequest(),
        cfg,
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(summary.status).not.toBe("ok");
    }
  });
});

describe("reviewer regression fixes (trend cap, dual-rank, memory fail-closed, Meraki mvfind, Catalyst PoE/resolved, drill-in, lower-bound)", () => {
  it("does not mark summary capped or block OK verdict when only SC4SNMP trend exceeds 256 rows (H1)", async () => {
    const trendRows = Array.from({ length: 257 }, (_, i) => ({
      _time: EARLIEST + (i % 30) * 20,
      host: "leaf1.dc1.example",
      entPhysicalName: `PowerSupply-${(i % 10) + 1}`,
      psu_status: 1,
      cpu_pct: 22,
    }));
    const client: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        if (req.search.includes("span=")) {
          return { rows: trendRows, warnings: [], errors: [] };
        }
        if (req.search.includes("ciscoEnvMonSupplyState")) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "leaf1.dc1.example",
                entPhysicalName: "PowerSupply-1",
                psu_status: 1,
                cpu_pct: 22,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const cfg = makeConfig([
      makeProfile({ id: "p-sc4", extra: { sourceKind: "sc4snmp_metrics" } }),
    ]);

    const res = await investigateOpticsHardware(
      client,
      makeRequest(),
      cfg,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.capped).toBe(false);
    expect(res.trendCapped).toBe(true);
    expect(res.verdictStatus).toBe("ok");
    expect(res.bannerState).toBeUndefined();
    const cpuKpi = res.kpis.find((k) => k.id === "cpu-hot");
    expect(cpuKpi?.hint).toContain("sparkline trend truncated");
  });

  it("prioritizes negative Rx power / LOS with asc sort and runs bounded desc follow-up when capped (H2)", async () => {
    const seenSpls: string[] = [];
    const ascCapRows = Array.from({ length: 257 }, (_, i) => ({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      entPhysicalName: `Eth1/${i + 1}`,
      ifName: `Ethernet1/${i + 1}`,
      ifIndex: String(i + 1),
      entPhySensorValue: i === 0 ? -240 : -50 + i,
      entPhySensorType: 14,
      entPhySensorScale: 9,
      entPhySensorPrecision: 1,
      entPhySensorOperStatus: 1,
    }));
    const highTempRow = {
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      entPhysicalName: "TempSensor-1",
      ifName: "Chassis",
      ifIndex: "999",
      entPhySensorValue: 820,
      entPhySensorType: 8,
      entPhySensorScale: 9,
      entPhySensorPrecision: 1,
      entPhySensorOperStatus: 1,
    };

    const client: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        seenSpls.push(req.search);
        if (
          req.search.includes("ENTITY-SENSOR-MIB") &&
          req.search.includes("sort 0 + entPhySensorValue")
        ) {
          return { rows: ascCapRows, warnings: [], errors: [] };
        }
        if (
          req.search.includes("ENTITY-SENSOR-MIB") &&
          req.search.includes("sort 0 - entPhySensorValue")
        ) {
          return { rows: [highTempRow], warnings: [], errors: [] };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const cfg = makeConfig([
      makeProfile({ id: "p-sc4", extra: { sourceKind: "sc4snmp_metrics" } }),
    ]);

    const res = await investigateOpticsHardware(
      client,
      makeRequest(),
      cfg,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.capped).toBe(true);
    expect(seenSpls.some((s) => s.includes("sort 0 + entPhySensorValue"))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes("sort 0 - entPhySensorValue"))).toBe(
      true,
    );
    expect(
      res.rows.some(
        (r) => r.domRxPowerDbm !== undefined && r.domRxPowerDbm <= -24,
      ),
    ).toBe(true);
    expect(
      res.rows.some((r) => r.domTempC !== undefined && r.domTempC >= 82),
    ).toBe(true);
    // Capped KPI counts show >= lower-bound label (M18)
    const degradedKpi = res.kpis.find((k) => k.id === "degraded-optics");
    expect(degradedKpi?.value.startsWith("≥ ")).toBe(true);
    expect(degradedKpi?.hint).toContain("lower bound; sample capped");
  });

  it("includes CISCO-ENTITY-SENSOR-MIB and interface/entity filters in SC4SNMP drill-in URL (M12)", () => {
    const url = buildOpticsRawEventsUrl({
      index: "adm_metrics",
      sourceKind: "sc4snmp_metrics",
      sourcetypes: ["sc4snmp:metric"],
      device: "leaf1.dc1.example",
      interfaceName: "Ethernet1/49",
      entPhysicalName: "Ethernet1/49_Rx",
      earliest: EARLIEST,
      latest: NOW,
    });
    const q = new URL(url, "https://splunk.local").searchParams.get("q") ?? "";
    expect(q).toContain("ENTITY-SENSOR-MIB.entPhySensorValue");
    expect(q).toContain("CISCO-ENTITY-SENSOR-MIB.entSensorValue");
    expect(q).toContain('ifName="Ethernet1/49"');
    expect(q).toContain('entPhysicalName="Ethernet1/49_Rx"');

    // Spaces in entPhysicalName are safely omitted without breaking literal() on ifName
    const spacedUrl = buildOpticsRawEventsUrl({
      index: "adm_metrics",
      sourceKind: "sc4snmp_metrics",
      sourcetypes: ["sc4snmp:metric"],
      device: "leaf1.dc1.example",
      interfaceName: "Ethernet1/49",
      entPhysicalName: "Ethernet1/49 Rx Power",
      earliest: EARLIEST,
      latest: NOW,
    });
    const qSpaced =
      new URL(spacedUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(qSpaced).toContain('ifName="Ethernet1/49"');
    expect(qSpaced).not.toContain("Rx Power");
  });

  it("fails closed on SC4SNMP memory when hrStorageDescr and hrStorageType are absent (M15)", () => {
    const ungrounded = normalizeSc4snmpOpticsRow({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      psu_status: 1,
      hr_storage_used: 950,
      hr_storage_size: 1000,
    });
    expect(ungrounded?.memPct).toBeUndefined();
    expect(ungrounded?.storageTypeUnknown).toBe(true);

    // Net-SNMP pseudo-pools must NOT be treated as physical RAM even when hrStorageDescr contains "memory".
    for (const [descr, type] of [
      ["Virtual memory", "hrStorageVirtualMemory"],
      ["Cached memory", "hrStorageOther"],
      ["Memory buffers", "hrStorageOther"],
      ["Shared memory", "HOST-RESOURCES-TYPES::hrStorageOther"],
    ]) {
      const nonRam = normalizeSc4snmpOpticsRow({
        _time: EARLIEST + 60,
        host: "leaf1.dc1.example",
        psu_status: 1,
        hrStorageDescr: descr,
        hrStorageType: type,
        hr_storage_used: 950,
        hr_storage_size: 1000,
      });
      expect(nonRam?.memPct).toBeUndefined();
      expect(nonRam?.storageTypeUnknown).toBeUndefined();
    }

    // Even without hrStorageDescr, hrStorageRam OID (.1.3.6.1.2.1.25.2.1.2) is accepted.
    const ramOidRow = normalizeSc4snmpOpticsRow({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      psu_status: 1,
      hrStorageType: ".1.3.6.1.2.1.25.2.1.2",
      hr_storage_used: 800,
      hr_storage_size: 1000,
    });
    expect(ramOidRow?.memPct).toBeCloseTo(80.0, 1);

    // Without hrStorageType, hrStorageDescr="Physical memory" fails closed to unknown (no memPct).
    const descrOnlyRow = normalizeSc4snmpOpticsRow({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      psu_status: 1,
      hrStorageDescr: "Physical memory",
      hr_storage_used: 950,
      hr_storage_size: 1000,
    });
    expect(descrOnlyRow?.memPct).toBeUndefined();
    expect(descrOnlyRow?.storageTypeUnknown).toBe(true);
    const descrOnlyAnalysis = buildOpticsHardwareAnalysis({
      events: [{ event: descrOnlyRow!, indexName: "netmetrics" }],
      thresholds: resolveOpticsHardwareThresholds(makeProfile()),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(descrOnlyAnalysis.rows[0]?.status).toBe("unknown");

    const ramRow = normalizeSc4snmpOpticsRow({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      psu_status: 1,
      hrStorageDescr: "Physical memory",
      hrStorageType: "hrStorageRam",
      hr_storage_used: 750,
      hr_storage_size: 1000,
    });
    expect(ramRow?.memPct).toBeCloseTo(75.0, 1);
  });

  it("maps healthy KPI tiles and matrix cells from ok to unknown when sample is capped or partial", () => {
    const healthyOptic = normalizeMerakiOpticsRows({
      _time: EARLIEST + 60,
      host: "ms390-core-01",
      sourcetype: "meraki:portstransceiversreadingshistorybyswitch",
      ifName: "50",
      readings: [
        {
          metric: "rxPower",
          value: -2.5,
          thresholds: {
            warning: { lower: -10, upper: 2 },
            critical: { lower: -15, upper: 5 },
          },
        },
      ],
    })[0];
    const healthyChassis = normalizeSc4snmpOpticsRow({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      psu_status: 1,
      cpu_pct: 20,
    })!;
    const analysis = buildOpticsHardwareAnalysis({
      events: [
        { event: healthyOptic, indexName: "meraki_idx" },
        { event: healthyChassis, indexName: "netmetrics" },
      ],
      thresholds: resolveOpticsHardwareThresholds(
        makeProfile({ extra: { sourceKind: "meraki_optics" } }),
      ),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    for (const id of [
      "degraded-optics",
      "psu-faults",
      "cpu-hot",
      "not-covered-sensors",
    ]) {
      expect(analysis.kpis.find((k) => k.id === id)?.status).toBe("unknown");
    }
    expect(analysis.matrixCells[0]?.status).toBe("unknown");
    expect(analysis.matrixCells[0]?.value).toBe("Unknown");
  });

  it("rethrows when the SC4SNMP desc follow-up search is aborted", async () => {
    const abortController = new AbortController();
    const cappedSensorRows = Array.from({ length: 257 }, (_, i) => ({
      _time: EARLIEST + 60,
      host: "leaf1.dc1.example",
      entPhysicalIndex: String(1000 + i),
      entPhySensorValue: -200,
      entPhySensorType: 8,
      entPhySensorScale: 9,
      entPhySensorPrecision: 1,
      entPhySensorOperStatus: 1,
    }));
    const client: SearchClient = {
      search: vi.fn(async (req: { search: string }) => {
        if (
          req.search.includes("ENTITY-SENSOR-MIB.entPhySensorValue") &&
          req.search.includes("| sort 0 - entPhySensorValue")
        ) {
          abortController.abort();
          throw new Error("Search cancelled.");
        }
        if (req.search.includes("ENTITY-SENSOR-MIB.entPhySensorValue")) {
          return {
            rows: cappedSensorRows,
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    await expect(
      investigateOpticsHardware(
        client,
        makeRequest(),
        makeConfig([
          makeProfile({
            id: "optics-sc4snmp",
            index: "adm_metrics",
            extra: { sourceKind: "sc4snmp_metrics" },
          }),
        ]),
        abortController.signal,
        { skipConfigRecheck: true },
      ),
    ).rejects.toThrow(/cancelled/i);
  });

  it("extracts Meraki DOM scalar values from readings{} arrays in SPL without invented readings.rxPower (M17)", () => {
    const spl = buildOpticsMerakiSearch({
      index: "meraki_idx",
      maxRows: 128,
    });
    expect(spl).not.toContain("readings.rxPower");
    expect(spl).toContain("mvfind('readings{}.metric'");
    expect(spl).toContain("mvindex('readings{}.value'");

    // Projected Meraki DOM row without threshold fields remains not_covered when not breaching warn threshold
    const projectedHealthy = normalizeMerakiOpticsRows({
      _time: EARLIEST + 60,
      host: "ms390-core-01",
      sourcetype: "meraki:portstransceiversreadingshistorybyswitch",
      ifName: "50",
      dom_rx_power: -2.8,
      dom_tx_power: -2.1,
    });
    const analysis = buildOpticsHardwareAnalysis({
      events: projectedHealthy.map((event) => ({
        event,
        indexName: "meraki_idx",
      })),
      thresholds: resolveOpticsHardwareThresholds(
        makeProfile({ extra: { sourceKind: "meraki_optics" } }),
      ),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_optics_hardware",
          profile: "optics-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.rows[0].status).toBe("not_covered");
  });

  it("excludes Catalyst PoE and resolved issues from PSU fault classification (L20)", () => {
    const spl = buildOpticsCatalystSearch({
      index: "catalyst_idx",
      maxRows: 128,
    });
    expect(spl).toContain('!="RESOLVED"');
    expect(spl).toContain("poe");

    const resolvedIssue = normalizeCatalystHealthRow({
      _time: EARLIEST + 60,
      sourcetype: "cisco:dnac:issue",
      DeviceName: "cat9300-edge-01",
      IssueStatus: "RESOLVED",
      IssueSpecificName: "PSU 1 power supply failed",
    });
    expect(resolvedIssue).toBeUndefined();

    const poeIssue = normalizeCatalystHealthRow({
      _time: EARLIEST + 60,
      sourcetype: "cisco:dnac:issue",
      DeviceName: "cat9300-edge-01",
      IssueStatus: "ACTIVE",
      IssueSpecificName: "PoE power budget exceeded",
      IssueSpecificDescription:
        "Inline power supply budget reached on Gi1/0/12",
      IssueSpecificSeverity: "2",
    });
    expect(poeIssue).toBeDefined();
    expect(poeIssue?.psuFault).not.toBe(true);

    const realPsuIssue = normalizeCatalystHealthRow({
      _time: EARLIEST + 60,
      sourcetype: "cisco:dnac:issue",
      DeviceName: "cat9300-edge-01",
      IssueStatus: "ACTIVE",
      IssueSpecificName: "Power supply failure in slot 2",
      IssueSpecificSeverity: "1",
    });
    expect(realPsuIssue?.psuFault).toBe(true);
    expect(realPsuIssue?.flagged).toBe(true);
  });
});
