import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect } from "vitest";
import { ThreatIntelligenceDashboard } from "../ThreatIntelligenceDashboard";

const threatIntel = {
  kev_count: 0,
  kev_ransomware_count: 0,
  high_epss_count: 0,
  medium_epss_count: 0,
  avg_epss_score: null,
  max_epss_score: null,
  weaponized_count: 0,
  active_exploitation_count: 0,
};

function makeStats(prioritized: {
  total: number;
  actionable_total?: number;
  actionable_critical?: number;
  actionable_high?: number;
  deprioritized_count: number;
}) {
  return {
    critical: 0,
    high: 2,
    medium: 0,
    low: 0,
    risk_score: 21.1,
    threat_intel: threatIntel,
    prioritized: {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      actionable_critical: 0,
      actionable_high: 0,
      actionable_total: 0,
      ...prioritized,
    },
  };
}

describe("ThreatIntelligenceDashboard noise reduction", () => {
  it("uses the vulnerability-only total as denominator and clamps at 100%", () => {
    // Stale stored stats can still hold deprioritized > total; the badge must never exceed 100%.
    render(<ThreatIntelligenceDashboard stats={makeStats({ total: 2, deprioritized_count: 81 })} />);
    expect(screen.getByText(/100% noise reduction/)).toBeInTheDocument();
    expect(screen.queryByText(/4050%/)).not.toBeInTheDocument();
  });

  it("shows no reduction badge when the scan has no vulnerabilities", () => {
    render(<ThreatIntelligenceDashboard stats={makeStats({ total: 0, deprioritized_count: 0 })} />);
    expect(screen.queryByText(/noise reduction/)).not.toBeInTheDocument();
  });
});

describe("ThreatIntelligenceDashboard reachability card", () => {
  const reachability = {
    analyzed_count: 30,
    reachable_count: 12,
    confirmed_reachable_count: 4,
    likely_reachable_count: 8,
    unreachable_count: 10,
    unknown_count: 8,
    reachable_critical: 0,
    reachable_high: 0,
  };

  it("shows the symbol-level count as confirmed, not the reachable total", () => {
    render(
      <ThreatIntelligenceDashboard stats={{ ...makeStats({ total: 30, deprioritized_count: 0 }), reachability }} />,
    );
    const confirmedRow = screen.getByText(/Confirmed Reachable/).closest("div")?.parentElement;
    expect(confirmedRow).toHaveTextContent("4");
    expect(confirmedRow).not.toHaveTextContent("12");
  });

  it("keeps the import-level count on the likely row", () => {
    render(
      <ThreatIntelligenceDashboard stats={{ ...makeStats({ total: 30, deprioritized_count: 0 }), reachability }} />,
    );
    const likelyRow = screen.getByText(/Likely Reachable/).closest("div")?.parentElement;
    expect(likelyRow).toHaveTextContent("8");
  });

  it("edges the tinted likely and unreachable pills in their own hue instead of the neutral badge outline", () => {
    render(
      <ThreatIntelligenceDashboard stats={{ ...makeStats({ total: 30, deprioritized_count: 0 }), reachability }} />,
    );
    const pill = (label: RegExp, count: string) =>
      within(screen.getByText(label).closest("div")?.parentElement as HTMLElement).getByText(count);
    const likely = pill(/Likely Reachable/, "8");
    const unreachable = pill(/Unreachable/, "10");

    expect(likely).toHaveClass("border-orange-500/30");
    expect(unreachable).toHaveClass("border-green-500/30");
    expect(likely).not.toHaveClass("border-foreground/45");
    expect(unreachable).not.toHaveClass("border-foreground/45");
  });
});

describe("ThreatIntelligenceDashboard KEV row", () => {
  it("says it counts findings, not CVEs", () => {
    render(<ThreatIntelligenceDashboard stats={makeStats({ total: 2, deprioritized_count: 0 })} />);
    expect(screen.getByText("KEV findings (actively exploited)")).toBeInTheDocument();
  });
});

describe("ThreatIntelligenceDashboard actionable counts", () => {
  // Actionable counts include findings no reachability verdict exists for, so the labels claim no reachability.
  it("labels them by severity and exploitability only", () => {
    render(<ThreatIntelligenceDashboard stats={makeStats({ total: 2, deprioritized_count: 0 })} />);

    expect(screen.getByText("Critical + Exploitable")).toBeInTheDocument();
    expect(screen.getByText("High + Exploitable")).toBeInTheDocument();
    expect(screen.queryByText(/Exploitable \+ Reachable/)).not.toBeInTheDocument();
  });
});

describe("ThreatIntelligenceDashboard deep links", () => {
  it("links prioritized tiles to the matching findings when project/scan ids are given", () => {
    render(
      <MemoryRouter>
        <ThreatIntelligenceDashboard
          stats={makeStats({ total: 5, deprioritized_count: 0, actionable_total: 3, actionable_critical: 2, actionable_high: 1 })}
          projectId="P"
          scanId="S"
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole("link", { name: /Action Required/ })).toHaveAttribute("href", "/projects/P/scans/S?priority=actionable&severity=CRITICAL");
    expect(screen.getByRole("link", { name: /High Priority/ })).toHaveAttribute("href", "/projects/P/scans/S?priority=actionable&severity=HIGH");
    expect(screen.getByRole("link", { name: /Total Actionable/ })).toHaveAttribute("href", "/projects/P/scans/S?priority=actionable");
    expect(screen.getByRole("link", { name: /KEV findings/ })).toHaveAttribute("href", "/projects/P/scans/S?priority=kev");
  });

  it("links the deprioritized tile and the EPSS rows", () => {
    render(
      <MemoryRouter>
        <ThreatIntelligenceDashboard
          stats={{ ...makeStats({ total: 5, deprioritized_count: 2 }), threat_intel: { ...threatIntel, high_epss_count: 1, medium_epss_count: 3 } }}
          projectId="P"
          scanId="S"
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole("link", { name: /Deprioritized/ })).toHaveAttribute("href", "/projects/P/scans/S?priority=deprioritized");
    expect(screen.getByRole("link", { name: /High EPSS/ })).toHaveAttribute("href", "/projects/P/scans/S?epss=high");
    expect(screen.getByRole("link", { name: /Medium EPSS/ })).toHaveAttribute("href", "/projects/P/scans/S?epss=medium");
  });

  it("renders plain tiles without ids (no router needed)", () => {
    render(<ThreatIntelligenceDashboard stats={makeStats({ total: 5, deprioritized_count: 0, actionable_total: 3 })} />);
    expect(screen.queryByRole("link", { name: /Action Required/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Deprioritized/ })).not.toBeInTheDocument();
  });
});

describe("ThreatIntelligenceDashboard EPSS figures", () => {
  it("shows a near-certain max EPSS below 100%", () => {
    render(
      <ThreatIntelligenceDashboard
        stats={{ ...makeStats({ total: 0, deprioritized_count: 0 }), threat_intel: { ...threatIntel, avg_epss_score: 0.5, max_epss_score: 0.99999 } }}
      />,
    );

    expect(screen.getByText("99.99%")).toBeInTheDocument();
  });
});
