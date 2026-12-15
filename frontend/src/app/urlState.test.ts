import { describe, expect, it, vi } from "vitest";
import {
  pageFromPath,
  pageURL,
  parseUrlState,
  recoverUrlState,
  SECTION_OF,
  stateParams,
  writeUrlState,
} from "./urlState";
describe("Atlas deep links", () => {
  it("registers Cases as its own navigation section", () => {
    expect(pageFromPath("/en-US/app/splunk_adm/cases")).toBe("cases");
    expect(SECTION_OF.cases).toBe("cases");
  });

  it("registers Agents as its own navigation section", () => {
    expect(pageFromPath("/en-US/app/splunk_adm/agents")).toBe("agents");
    expect(SECTION_OF.agents).toBe("agents");
  });

  it("round trips filter facets and focus", () => {
    const state = parseUrlState(
      new URLSearchParams(
        "service=payments&environment=prod&cluster=cluster-a&namespace=shop&mode=live&facet_identity=unknown&facet_blocked=1&focus_id=leaf-201&focus_hops=2&focus_dir=callers",
      ),
    );
    expect(state.facets).toEqual({ identity: "unknown", blocked: true });
    expect(state.focus).toEqual({
      id: "leaf-201",
      hops: 2,
      direction: "callers",
    });
    expect(parseUrlState(stateParams(state))).toEqual(state);
  });

  it("round trips the complete map state", () => {
    const state = parseUrlState(
      new URLSearchParams(
        "service=payments&environment=prod&cluster=cluster-a&namespace=shop&earliest=1770000000&latest=1770003600&mode=live&tab=services&q=checkout",
      ),
    );
    expect(parseUrlState(stateParams(state))).toEqual(state);
  });
  it("round trips an explicit VM map scope without Kubernetes identity", () => {
    const state = parseUrlState(
      new URLSearchParams(
        "mode=live&service=invoice&environment=validation&vm_scope=validation-invoice-hs2&earliest=1795283857&latest=1795284000&tab=services",
      ),
    );
    expect(state.args).toEqual({
      service: "invoice",
      environment: "validation",
      cluster: "",
      namespace: "",
      vmScope: "validation-invoice-hs2",
    });
    expect(parseUrlState(stateParams(state))).toEqual(state);
  });
  it.each([
    "service=foo%22%29%7Cdelete",
    "namespace=bad%0Aname",
    "earliest=-1h%7Cdelete",
    "earliest=-xx%2B1h",
    "earliest=-%7C%7C%2B1h",
    "latest=now%60",
    "earliest=20&latest=10",
    "mode=other",
    "tab=other",
    "q=%00",
    "scenario=other",
    "mode=live&service=invoice&environment=validation&vm_scope=validation-invoice-hs2&earliest=100&latest=401",
  ])("rejects unsafe or invalid state %s", (query) => {
    expect(() => parseUrlState(new URLSearchParams(query))).toThrow();
  });
  it("retains safe relative bounds until the signed-in timezone is known", () => {
    const state = parseUrlState(
      new URLSearchParams("earliest=1791943200&latest=@d&mode=live"),
    );
    expect(parseUrlState(stateParams(state))).toEqual(state);
  });
  it("defaults to live inside Splunk and demo outside", () => {
    expect(parseUrlState(new URLSearchParams(), true).mode).toBe("live");
    expect(parseUrlState(new URLSearchParams()).mode).toBe("demo");
  });
  it.each(["catalyst-aci", "meraki-nxos"])(
    "round trips the %s synthetic networking demo",
    (scenario) => {
      const state = parseUrlState(
        new URLSearchParams(`mode=demo&scenario=${scenario}`),
      );
      expect(parseUrlState(stateParams(state)).scenario).toBe(scenario);
    },
  );
  it("allows only implemented views including legacy redirect", () => {
    expect(pageFromPath("/en-US/app/splunk_adm/applications")).toBe(
      "applications",
    );
    expect(pageFromPath("/splunk/en-US/app/splunk_adm/map")).toBe("map");
    expect(pageFromPath("/app/splunk_adm/dependency_map")).toBe(
      "dependency_map",
    );
    expect(() => pageFromPath("/en-US/app/other/map")).toThrow();
    expect(() => pageFromPath("/en-US/app/splunk_adm/unknown")).toThrow();
  });
  it("preserves localized host paths and safely encodes query strings", () => {
    expect(
      pageURL(
        "map",
        new URLSearchParams({ q: "a&b" }),
        "/en-US/app/splunk_adm/applications",
      ),
    ).toBe("/en-US/app/splunk_adm/map?q=a%26b");
  });
});

it("leaves missing live scope empty instead of selecting the demo", () => {
  for (const params of [
    new URLSearchParams(),
    new URLSearchParams("mode=live"),
  ]) {
    expect(parseUrlState(params, true).args).toEqual({
      environment: "",
      cluster: "",
      namespace: "",
      service: "",
    });
  }
  expect(parseUrlState(new URLSearchParams()).args.service).toBe("frontend");
});

it("recovers invalid deep links while preserving valid scope and strict stored-state validation", () => {
  const { state, notice } = recoverUrlState(
    new URLSearchParams(
      "mode=live&service=api&namespace=bad%7Cdelete&earliest=20&latest=10&tab=no&q=%00",
    ),
    true,
  );
  expect(state.args.service).toBe("api");
  expect(state.args.namespace).toBe("");
  expect(state.earliest).toBe("-15m");
  expect(state.latest).toBe("now");
  expect(state.tab).toBe("network");
  expect(state.query).toBe("");
  expect(notice).toContain("link parameters");
  expect(() =>
    parseUrlState(new URLSearchParams("namespace=bad%7Cdelete")),
  ).toThrow();
  expect(recoverUrlState(new URLSearchParams()).notice).toBeUndefined();
});

it("retains query strings in browsers without URLSearchParams.size", () => {
  const descriptor = Object.getOwnPropertyDescriptor(
    URLSearchParams.prototype,
    "size",
  );
  Reflect.deleteProperty(URLSearchParams.prototype, "size");
  try {
    expect(
      pageURL(
        "map",
        new URLSearchParams("namespace=shop"),
        "/app/splunk_adm/map",
      ),
    ).toBe("/app/splunk_adm/map?namespace=shop");
    expect(pageURL("map", new URLSearchParams(), "/app/splunk_adm/map")).toBe(
      "/app/splunk_adm/map",
    );
  } finally {
    if (descriptor)
      Object.defineProperty(URLSearchParams.prototype, "size", descriptor);
  }
});

it("round trips a pinned Controller application and traffic window", () => {
  const state = parseUrlState(
    new URLSearchParams(
      "mode=live&earliest=100&latest=200&appd_app=23&appd_snapshot=snapshot-1&appd_at=150&appd_authority=controller-a&appd_scope=cv-lab",
    ),
  );
  expect(parseUrlState(stateParams(state))).toEqual(state);
  expect(state.args).toEqual({
    service: "",
    environment: "",
    cluster: "",
    namespace: "",
  });
  expect(() =>
    parseUrlState(new URLSearchParams("mode=live&appd_app=23")),
  ).toThrow();
  expect(
    recoverUrlState(new URLSearchParams("mode=live&appd_app=23")).state.appd,
  ).toBeUndefined();
});

describe("Explore, Admin, trace and device links", () => {
  it("resolves section aliases to the Splunk view that renders them", () => {
    expect(pageFromPath("/en-US/app/splunk_adm/explore")).toBe("applications");
    expect(pageFromPath("/en-US/app/splunk_adm/admin")).toBe("setup");
    expect(pageFromPath("/en-US/app/splunk_adm/device")).toBe("device");
    expect(SECTION_OF.endpoints).toBe("explore");
    expect(SECTION_OF.data_health).toBe("admin");
  });

  it("round trips a trace request and a device lookup", () => {
    const state = parseUrlState(
      new URLSearchParams(
        "trace_src=10.42.0.15&trace_dst=orders-db-01&trace_scope=tenant-a%2Fprod&id=pod-1/node-103",
      ),
    );
    expect(state.trace).toEqual({
      src: "10.42.0.15",
      dst: "orders-db-01",
      scope: "tenant-a/prod",
    });
    expect(state.device).toBe("pod-1/node-103");
    const params = stateParams(state);
    expect(params.get("trace_src")).toBe("10.42.0.15");
    expect(params.get("trace_dst")).toBe("orders-db-01");
    expect(params.get("trace_scope")).toBe("tenant-a/prod");
    expect(params.get("id")).toBe("pod-1/node-103");
    expect(
      pageURL(
        "device",
        new URLSearchParams({ id: "leaf-101" }),
        "/en-US/app/splunk_adm/applications",
      ),
    ).toBe("/en-US/app/splunk_adm/device?id=leaf-101");
  });

  it("rejects half or unsafe trace and device parameters", () => {
    expect(() =>
      parseUrlState(new URLSearchParams("trace_src=10.0.0.1")),
    ).toThrow("Invalid trace endpoints.");
    expect(() =>
      parseUrlState(new URLSearchParams("trace_src=a&trace_dst=%7Cdelete")),
    ).toThrow("Invalid trace endpoints.");
    expect(() =>
      parseUrlState(
        new URLSearchParams("trace_src=a&trace_dst=b&trace_scope=unmapped%3Ax"),
      ),
    ).toThrow("Invalid trace scope.");
    expect(
      parseUrlState(new URLSearchParams("id=%22x%22")).device,
    ).toBeUndefined();
    const { state, notice } = recoverUrlState(
      new URLSearchParams("trace_src=a&trace_dst=b c&id=leaf-1"),
    );
    expect(state.trace).toBeUndefined();
    expect(state.device).toBe("leaf-1");
    expect(notice).toContain("trace_src");
    const recoveredScope = recoverUrlState(
      new URLSearchParams("trace_scope=unmapped%3Ax"),
    );
    expect(recoveredScope.state.trace).toBeUndefined();
    expect(recoveredScope.notice).toContain("trace_scope");
  });

  it("clears stale id query parameter when writeUrlState writes state without device", () => {
    const replaceState = vi.fn();
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    vi.stubGlobal("location", {
      pathname: "/en-US/app/splunk_adm/device",
      search: "?id=leaf-101&custom=keep",
      hash: "",
    });
    vi.stubGlobal("history", { replaceState });
    try {
      const state = parseUrlState(new URLSearchParams("mode=live"), true);
      expect(state.device).toBeUndefined();
      writeUrlState(state);
      expect(replaceState).toHaveBeenCalledTimes(1);
      const writtenUrl = replaceState.mock.calls[0]?.[2] as string;
      const writtenParams = new URLSearchParams(writtenUrl.split("?")[1] ?? "");
      expect(writtenParams.has("id")).toBe(false);
      expect(writtenParams.get("custom")).toBe("keep");

      writeUrlState({ ...state, device: "leaf-202" });
      const withDeviceUrl = replaceState.mock.calls[1]?.[2] as string;
      const withDeviceParams = new URLSearchParams(
        withDeviceUrl.split("?")[1] ?? "",
      );
      expect(withDeviceParams.get("id")).toBe("leaf-202");
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

it("explains invalid scope links without echoing the rejected input", () => {
  const { notice, state } = recoverUrlState(
    new URLSearchParams({ mode: "live", service: "bad|value" }),
  );
  expect(state.args.service).toBe("");
  expect(notice).toContain("Service may contain");
  expect(notice).not.toContain("bad|value");
});
