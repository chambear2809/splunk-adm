import { expect, it } from "vitest";
import { agentsHost } from "./AgentsLazyPage";

it("exposes the URL helpers used by the packaged Agents inspector", () => {
  const { urlState } = agentsHost("test");
  expect(urlState.isSafeIdentifier("netclaw-123")).toBe(true);
  expect(urlState.isSafeIdentifier("bad|input")).toBe(false);
  expect(urlState.pageURL).toBeTypeOf("function");
});
