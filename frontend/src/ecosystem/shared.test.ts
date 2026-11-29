import { describe, expect, it } from "vitest";
import { splRex } from "./shared";

describe("ecosystem shared SPL helpers", () => {
  it("escapes backslashes via splQuoted in splRex while rejecting invalid field names", () => {
    expect(splRex(String.raw`(?<client_ip>\d+\.\d+\.\d+\.\d+)`)).toBe(
      String.raw`| rex field=_raw "(?<client_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)"`,
    );
    expect(() => splRex("(?<x>a)", "BAD-FIELD")).toThrow(
      "Invalid extraction pattern.",
    );
  });
});
