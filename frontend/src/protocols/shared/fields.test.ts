import { describe, expect, it } from "vitest";
import {
  LENS_ROW_EXPANSION_ONLY_FIELDS,
  ROW_EXPANSION_ONLY_FIELDS,
  assertNoForbiddenFieldsInSpl,
  buildAllowedFieldsClause,
  isFieldAllowedForLens,
} from "./fields";

describe("protocol field allowlists and sensitive-field guards", () => {
  it("builds a clean table projection clause that drops _raw server-side", () => {
    expect(
      buildAllowedFieldsClause("tcp_tls", [
        "_time",
        "src_ip",
        "dest_ip",
        "client_rtt",
        "server_rtt",
      ]),
    ).toBe("| table _time src_ip dest_ip client_rtt server_rtt");
  });

  it("rejects globally forbidden sensitive fields on every lens", () => {
    for (const bad of [
      "cookie",
      "form_data",
      "uri_query",
      "sql_statement",
      "bind_variable_value",
      "content",
      "community",
      "value_raw",
      "varbind_list",
      "login",
      "gen_ai.input.messages",
      "gen_ai.output.messages",
      "gen_ai.system_instructions",
    ]) {
      expect(isFieldAllowedForLens("app_transactions", bad)).toBe(false);
      expect(isFieldAllowedForLens("mgmt_plane", bad)).toBe(false);
      expect(isFieldAllowedForLens("enterprise_l7", bad)).toBe(false);
      expect(() =>
        assertNoForbiddenFieldsInSpl(
          "mgmt_plane",
          `search index=main | fields src_ip ${bad}`,
        ),
      ).toThrow(/forbidden sensitive field/i);
    }
  });

  it("allows DNS `query` on dns_ops but forbids SQL `query` on app_transactions", () => {
    expect(isFieldAllowedForLens("dns_ops", "query")).toBe(true);
    expect(isFieldAllowedForLens("app_transactions", "query")).toBe(false);
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "app_transactions",
        "search index=stream sourcetype=stream:mysql | fields src_ip query",
      ),
    ).toThrow(/SQL query text/i);
  });

  it("gates row-expansion-only fields unless explicitly requested", () => {
    expect(isFieldAllowedForLens("enterprise_l7", "calling_station_id")).toBe(
      false,
    );
    expect(
      isFieldAllowedForLens("enterprise_l7", "calling_station_id", {
        includeRowExpansion: true,
      }),
    ).toBe(true);
    expect(isFieldAllowedForLens("network_access", "user_name")).toBe(false);
    expect(
      isFieldAllowedForLens("network_access", "user_name", {
        includeRowExpansion: true,
      }),
    ).toBe(true);
    expect(isFieldAllowedForLens("l2_control", "src_mac")).toBe(true);
    expect(isFieldAllowedForLens("network_access", "src_mac")).toBe(false);
    expect(isFieldAllowedForLens("remote_sase", "src_ip")).toBe(false);
    expect(isFieldAllowedForLens("remote_sase", "private_ip")).toBe(false);
    expect(
      isFieldAllowedForLens("remote_sase", "src_ip", {
        includeRowExpansion: true,
      }),
    ).toBe(true);
    expect(isFieldAllowedForLens("optics_hardware", "entPhysicalIndex")).toBe(
      true,
    );
    expect(isFieldAllowedForLens("remote_sase", "adm_rapid_reconnect")).toBe(
      true,
    );
    expect(isFieldAllowedForLens("remote_sase", "adm_session_key")).toBe(false);
  });

  it("does not false-positive on forbidden words inside quoted filter literals", () => {
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "tcp_tls",
        'search index=netflow sourcetype="stream:tcp" host="content-sw01" | head 10 | table _time src_ip dest_ip',
      ),
    ).not.toThrow();
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "tcp_tls",
        'search index=netflow | rename "_raw" AS ssl_subject | table ssl_subject',
      ),
    ).toThrow(/forbidden sensitive field/i);
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "tcp_tls",
        'search index=netflow | table "payload"',
      ),
    ).toThrow(/forbidden sensitive field/i);
  });

  it("blocks sFlow user fields without colliding with lb_health F5 rex patterns", () => {
    expect(isFieldAllowedForLens("tcp_tls", "src_user")).toBe(false);
    expect(isFieldAllowedForLens("tcp_tls", "dest_user")).toBe(false);
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "tcp_tls",
        "search index=netflow | table _time src_ip src_user",
      ),
    ).toThrow(/forbidden sensitive field/i);
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "lb_health",
        'search index=lb | rex "http_url=[^,\\"]{0,8192}" | head 10 | table _time host',
      ),
    ).not.toThrow();
    expect(() =>
      assertNoForbiddenFieldsInSpl(
        "interface_health",
        '| mstats avg(m) AS in_errors WHERE index=netmetrics AND host IN ("content-sw01", "login-gw1") BY host | head 10',
      ),
    ).not.toThrow();
  });

  it("keeps all row-expansion-only field entries strictly lowercase", () => {
    for (const f of ROW_EXPANSION_ONLY_FIELDS) {
      expect(f).toBe(f.toLowerCase());
    }
    for (const set of Object.values(LENS_ROW_EXPANSION_ONLY_FIELDS)) {
      for (const f of set ?? []) {
        expect(f).toBe(f.toLowerCase());
      }
    }
  });
});
