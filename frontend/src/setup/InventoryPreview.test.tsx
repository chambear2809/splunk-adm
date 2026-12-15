import { describe, expect, it, vi } from "vitest";
import { requestInventoryPreview } from "./InventoryPreview";

const response = (body: unknown, status = 200) =>
  ({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  }) as Response;

describe("inventory preview", () => {
  it("posts an empty authenticated request and returns aggregate counts", async () => {
    const fetcher = vi.fn().mockResolvedValue(
      response({
        mode: "preview",
        automatic: false,
        incomplete: false,
        decisions: [
          {
            action: "verify",
            reason: "authoritative_assignment",
            assignment: { scope: "CV" },
          },
          {
            action: "hold",
            reason: "fresh_telemetry_missing",
            assignment: { scope: "other" },
          },
        ],
      }),
    );
    const result = await requestInventoryPreview(fetcher);
    expect(result).toEqual({
      total: 2,
      byAction: { verify: 1, hold: 1 },
      byReason: { authoritative_assignment: 1, fresh_telemetry_missing: 1 },
    });
    expect(fetcher).toHaveBeenCalledWith(
      expect.stringContaining("inventory-reconciliation"),
      expect.objectContaining({ method: "POST", body: "{}" }),
    );
  });

  it("does not expose assignment rows and reports administrator denial", async () => {
    await expect(
      requestInventoryPreview(vi.fn().mockResolvedValue(response({}, 403))),
    ).rejects.toThrow("Administrator access");
  });

  it("rejects malformed or oversized decision responses", async () => {
    await expect(
      requestInventoryPreview(
        vi.fn().mockResolvedValue(response({ payload: {} })),
      ),
    ).rejects.toThrow("invalid decision list");
  });
});
