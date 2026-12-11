import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ControllerApmTable, ControllerPath } from "./AppDynamicsCatalog";

it("makes missing device evidence explicit without claiming traversal", () => {
  const html = renderToStaticMarkup(<ControllerPath />);
  expect(html).toContain("Unknown");
  expect(html).toContain("ACI evidence is quarantined");
  expect(html).not.toContain("observed traversal");
});

it("renders measured APM separately and distinguishes missing errors from zero", () => {
  const html = renderToStaticMarkup(
    <ControllerApmTable
      result={{
        earliest: 1796927220,
        latest: 1796927462,
        samples: [
          {
            sampleAt: 1796927400,
            tier: "Ecommerce-Services",
            transaction: "Categories",
            transactionId: "212",
            callsPerMinute: 4,
            averageResponseMs: 271,
          },
          {
            sampleAt: 1796927400,
            tier: "Ecommerce-Services",
            transaction: "Health",
            transactionId: "223",
            errorsPerMinute: 0,
          },
        ],
      }}
    />,
  );
  expect(html).toContain("AppDynamics transaction metrics");
  expect(html).toMatch(
    /Categories<\/td>\s*<td[^>]*>4<\/td>\s*<td[^>]*>271<\/td>\s*<td[^>]*>—<\/td>/,
  );
  expect(html).toMatch(
    /Health<\/td>\s*<td[^>]*>—<\/td>\s*<td[^>]*>—<\/td>\s*<td[^>]*>0<\/td>/,
  );
});
