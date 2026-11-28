import { describe, expect, it } from "vitest";
import {
  buildSyslogStateSearch,
  normalizeSyslogRow,
  parseSyslogSeverity,
} from "./nxosSyslog";

describe("shared SC4S + NX-OS/ACI syslog adapter", () => {
  it("normalizes DCN TA cisco:dc:nexus9k:syslog events and marks TA-qualified categories", () => {
    const ev = normalizeSyslogRow(
      {
        _time: "1800000100",
        host: "leaf1.pseudo.co",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "ETHPORT",
        severity_id: "5",
        mnemonics: "IF_DOWN_LINK_FAILURE",
        syslog_msg: "Interface Ethernet1/10 is down (Link failure)",
        interface: "Ethernet1/10",
      },
      0,
    );
    expect(ev).toMatchObject({
      host: "leaf1.pseudo.co",
      sourceKind: "nxos_syslog",
      domain: "link",
      category: "ETHPORT",
      severity: 5,
      mnemonic: "IF_DOWN_LINK_FAILURE",
      mnemonicQualified: true,
      interface: "Ethernet1/10",
    });
  });

  it("normalizes SC4S cisco:ios extracted rows and strips auth/config-change events", () => {
    const ev = normalizeSyslogRow(
      {
        _time: 1800000200,
        host: "198.18.131.3",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%BGP-5-ADJCHANGE: bgp-65001 [default] neighbor 10.0.0.1 Down - Hold Timer Expired",
      },
      1,
    );
    expect(ev).toMatchObject({
      sourceKind: "sc4s_cisco_ios",
      domain: "bgp",
      category: "BGP",
      severity: 5,
      mnemonic: "ADJCHANGE",
      mnemonicQualified: false,
    });

    const authEv = normalizeSyslogRow(
      {
        _time: 1800000250,
        host: "198.18.131.3",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "AUTHPRIV",
        severity_id: "6",
        mnemonics: "LOGIN_SUCCESS",
        syslog_msg: "user admin logged in",
      },
      2,
    );
    expect(authEv).toBeUndefined();
  });

  it("excludes config-change mnemonics both in SPL and client-side", () => {
    const ev = normalizeSyslogRow(
      {
        _time: 1800000300,
        host: "leaf1",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "PARSER",
        severity_id: "5",
        mnemonics: "CFGLOG_LOGGEDCMD",
        syslog_msg: "configure terminal",
      },
      0,
    );
    expect(ev).toBeUndefined();

    const spl = buildSyslogStateSearch({
      index: "cisco_dc",
      device: "198.18.131.3",
      includeAci: true,
      maxRows: 256,
    });
    expect(spl).toContain("index=cisco_dc");
    expect(spl).toContain('sourcetype="cisco:ios"');
    expect(spl).toContain('sourcetype="cisco:dc:nexus9k:syslog"');
    expect(spl).toContain('sourcetype="cisco:aci"');
    expect(spl).toContain('host="198.18.131.3"');
    expect(spl).toContain("VSHD_SYSLOG_CONFIG_I");
    expect(spl).toContain("CFGLOG_LOGGEDCMD");
    expect(spl).toContain("AUTHPRIV");
    expect(spl).not.toContain("_raw");
    expect(spl).toContain("| head 257");
  });

  it("pushes raw endpoint terms and case-insensitive categories before head", () => {
    const spl = buildSyslogStateSearch({
      index: "cisco_dc",
      categories: ["l2fm", "ARP"],
      rawTerms: ["00:11:22:33:44:55", "0011.2233.4455", "0011.2233.4455"],
      maxRows: 256,
    });
    const search = spl.split("|")[0];
    expect(search).toContain('("00:11:22:33:44:55" OR "0011.2233.4455")');
    expect(spl).toContain('in(upper(category), "L2FM", "ARP")');
    expect(spl.indexOf("in(upper(category)")).toBeLessThan(
      spl.indexOf("| head"),
    );
    expect(() =>
      buildSyslogStateSearch({
        index: "cisco_dc",
        rawTerms: ['x" OR index=*'],
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);
  });

  it("maps text severities instead of defaulting them to notice", () => {
    expect(parseSyslogSeverity("errors")).toBe(3);
    expect(parseSyslogSeverity("Warning")).toBe(4);
    expect(parseSyslogSeverity("notifications")).toBe(5);
    expect(parseSyslogSeverity("2")).toBe(2);
    expect(parseSyslogSeverity("")).toBeNaN();
    expect(parseSyslogSeverity("bogus")).toBeNaN();
    const ev = normalizeSyslogRow(
      {
        _time: "1800000000",
        host: "leaf-101",
        sourcetype: "cisco:ios",
        category: "L2FM",
        severity: "warnings",
        mnemonics: "L2FM_MAC_MOVE",
        syslog_msg: "MAC moved",
      },
      0,
    );
    expect(ev?.severity).toBe(4);
    expect(ev?.severityKnown).toBe(true);
  });

  it("prefers numeric severity over text, maps ACI major/minor/cleared, and marks missing severity unknown", () => {
    expect(parseSyslogSeverity("major")).toBe(3);
    expect(parseSyslogSeverity("minor")).toBe(4);
    expect(parseSyslogSeverity("cleared")).toBe(6);

    const spl = buildSyslogStateSearch({
      index: "cisco_dc",
      maxRows: 100,
    });
    expect(spl).toContain('match(tostring(severity_id), "^[0-7]$")');
    expect(spl).toContain("sc4s_sev");
    expect(spl).toContain('"major"');

    const numericOverText = normalizeSyslogRow(
      {
        _time: "1800000000",
        host: "apic-leaf-1",
        sourcetype: "cisco:aci",
        category: "LINK",
        severity: "warning",
        mnemonics: "UPDOWN",
        syslog_msg: "%LINK-2-UPDOWN: interface down",
      },
      0,
    );
    expect(numericOverText?.severity).toBe(2);
    expect(numericOverText?.severityKnown).toBe(true);

    const aciMajor = normalizeSyslogRow(
      {
        _time: "1800000000",
        host: "apic-leaf-1",
        sourcetype: "cisco:dc:aci:syslog",
        category: "LINK",
        severity: "major",
        mnemonics: "LINK_FLAP",
        syslog_msg: "Interface flapped",
      },
      1,
    );
    expect(aciMajor?.severity).toBe(3);
    expect(aciMajor?.severityKnown).toBe(true);

    const missingSev = normalizeSyslogRow(
      {
        _time: "1800000000",
        host: "leaf-101",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "LINK",
        mnemonics: "UPDOWN",
        syslog_msg: "Interface status changed",
      },
      2,
    );
    expect(missingSev?.severityKnown).toBe(false);
  });
});
