import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { DeltaSummaryCards } from "../shared/DeltaSummaryCards";
import type { ScanDeltaTotals } from "@/types/scanDelta";

// Annotated, not inferred: an inferred fixture drops a field from the response type silently.
const totals: ScanDeltaTotals = { added: 5, removed: 0, unchanged: 0, changed: 1, by_severity: {}, by_type: {} };

describe("DeltaSummaryCards", () => {
  it("lists the severity counts in severity order, whatever order the API sent", () => {
    render(
      <DeltaSummaryCards
        category="findings"
        totals={{ ...totals, by_severity: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, INFO: 1, LOW: 1, UNKNOWN: 1, NEGLIGIBLE: 1 } }}
      />,
    );

    const order = screen.getAllByText(/^(CRITICAL|HIGH|MEDIUM|LOW|NEGLIGIBLE|INFO|UNKNOWN)$/).map((el) => el.textContent);
    expect(order).toEqual(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "INFO", "UNKNOWN"]);
  });

  it("shows placeholders, not zeros, before the first response", () => {
    const { container } = render(<DeltaSummaryCards category="findings" totals={undefined} />);

    expect(screen.queryByText("+0")).not.toBeInTheDocument();
    for (const label of ["Added", "Removed", "Changed", "Unchanged"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    expect(container.querySelectorAll(".animate-pulse")).toHaveLength(4);
  });

  it("has no Changed tile for crypto, whose assets are only added or removed", () => {
    render(<DeltaSummaryCards category="crypto" totals={totals} />);

    expect(screen.getByText("+5")).toBeInTheDocument();
    expect(screen.queryByText("Changed")).not.toBeInTheDocument();
  });
});
