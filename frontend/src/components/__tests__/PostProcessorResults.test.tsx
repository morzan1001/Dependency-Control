import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect } from "vitest";
import { EPSSKEVResults, ReachabilityResults } from "../PostProcessorResults";
import type { EPSSKEVSummary } from "../PostProcessorResults";
import { getRiskColorClass } from "@/lib/finding-utils";

const baseData: EPSSKEVSummary = {
  total_vulnerabilities: 100,
  epss_enriched: 100,
  kev_matches: 0,
  kev_ransomware: 0,
  epss_scores: { high: 0, medium: 0, low: 0 },
  exploit_maturity: {
    weaponized: 1,
    active: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  },
  avg_epss_score: null,
  max_epss_score: null,
  avg_risk_score: null,
  max_risk_score: null,
  kev_details: [],
  high_risk_cves: [],
  high_risk_total: 0,
  timestamp: "2026-07-07T00:00:00Z",
};

describe("EPSSKEVResults exploit maturity bars", () => {
  it("colors the Progress indicator (not the track) for each maturity", () => {
    render(<EPSSKEVResults data={baseData} />);

    // Only the weaponized row (count > 0) is rendered, giving one progress bar.
    const bars = screen.getAllByRole("progressbar");
    expect(bars).toHaveLength(1);

    const cls = bars[0].getAttribute("class") ?? "";
    // Color must target the moving Indicator via the child selector, else the whole track is colored.
    expect(cls).toContain("[&>div]:bg-red-600");
    expect(cls).not.toMatch(/(^|\s)bg-red-600(\s|$)/);
  });
});

describe("EPSSKEVResults deep links", () => {
  const linked = { ...baseData, epss_scores: { high: 2, medium: 1, low: 3 } };

  it("links maturity rows and EPSS cards to the scan findings, including waived", () => {
    render(
      <MemoryRouter>
        <EPSSKEVResults data={linked} projectId="P" scanId="S" />
      </MemoryRouter>,
    );
    expect(screen.getByRole("link", { name: /Weaponized/ })).toHaveAttribute("href", "/projects/P/scans/S?maturity=weaponized&waived=all");
    expect(screen.getByRole("link", { name: /Likely to be exploited/ })).toHaveAttribute("href", "/projects/P/scans/S?epss=high&waived=all");
    expect(screen.getByRole("link", { name: /Moderate probability/ })).toHaveAttribute("href", "/projects/P/scans/S?epss=medium&waived=all");
  });

  it("does not link the KEV, enriched or average tiles", () => {
    render(
      <MemoryRouter>
        <EPSSKEVResults data={{ ...linked, kev_matches: 3 }} projectId="P" scanId="S" />
      </MemoryRouter>,
    );
    expect(screen.getByText("KEV CVEs at scan time").closest("a")).toBeNull();
    expect(screen.getByText("EPSS Enriched").closest("a")).toBeNull();
  });

  it("renders plain numbers without ids", () => {
    render(<EPSSKEVResults data={linked} />);
    expect(screen.queryByRole("link")).toBeNull();
  });
});

describe("EPSSKEVResults risk-score tile label", () => {
  it("does not reuse the dashboard's 'Avg Risk Score' wording", () => {
    // This avg_risk_score averages per-CVE threat scores, the dashboard's project exposure: one label would mislead.
    render(<EPSSKEVResults data={{ ...baseData, avg_risk_score: 30.9, max_risk_score: 88.0 }} />);

    expect(screen.getByText("Avg Threat Score")).toBeInTheDocument();
    expect(screen.queryByText("Avg Risk Score")).toBeNull();
  });
});

describe("EPSSKEVResults KEV tile label", () => {
  it("says it counts CVEs as enriched at scan time", () => {
    // The scan stats count KEV findings, waiver-aware; this tile counts CVEs from the scan-time snapshot.
    render(<EPSSKEVResults data={{ ...baseData, kev_matches: 3 }} />);

    expect(screen.getByText("KEV CVEs at scan time")).toBeInTheDocument();
  });
});

const reachabilityData = {
  total_vulnerabilities: 60,
  analyzed: 60,
  reachability_levels: { confirmed: 5, likely: 37, unknown: 0, unreachable: 18 },
  callgraph_info: [
    { language: "python", total_modules: 120, total_imports: 340, coverage_modules: 87 },
  ],
  languages: ["python"],
  reachable_vulnerabilities: Array.from({ length: 30 }, (_, i) => ({
    cve: `CVE-2026-${i}`,
    component: "pkg",
    version: "1.0.0",
    severity: "HIGH",
    reachability_level: "likely",
    reachable_functions: [],
  })),
  unreachable_vulnerabilities: Array.from({ length: 30 }, (_, i) => ({
    cve: `CVE-2025-${i}`,
    component: "pkg",
    version: "1.0.0",
    severity: "LOW",
    reachability_level: "unreachable",
    reachable_functions: [],
  })),
  reachable_total: 42,
  unreachable_total: 18,
  timestamp: "2026-08-30T00:00:00Z",
};

describe("ReachabilityResults truncated lists", () => {
  it("counts the population, not the server-capped list", () => {
    render(<ReachabilityResults data={reachabilityData} />);

    expect(screen.getByText("Reachable Vulnerabilities (42)")).toBeInTheDocument();
    expect(screen.getByText("Showing 15 of 42")).toBeInTheDocument();
  });

  it("omits the truncation note when everything is shown", () => {
    const data = {
      ...reachabilityData,
      unreachable_vulnerabilities: reachabilityData.unreachable_vulnerabilities.slice(0, 4),
      unreachable_total: 4,
    };
    render(<ReachabilityResults data={data} />);

    expect(screen.getByText("Unreachable Vulnerabilities (4)")).toBeInTheDocument();
    expect(screen.queryByText(/Showing 4 of/)).toBeNull();
  });

  it("reports the coverage universe of each callgraph", () => {
    render(<ReachabilityResults data={reachabilityData} />);

    expect(screen.getByText("Packages in coverage")).toBeInTheDocument();
    expect(screen.getByText("87")).toBeInTheDocument();
  });
});

const HIGH_RISK_ROWS_SHOWN = 10;
const HIGH_RISK_IN_PAYLOAD = 20;
const HIGH_RISK_TOTAL = 35;

function highRiskCve(index: number): EPSSKEVSummary["high_risk_cves"][number] {
  return {
    cve: `CVE-2026-${7000 + index}`,
    component: `pkg-${index}`,
    version: "1.0.0",
    risk_score: 99 - index,
    epss_score: null,
    in_kev: false,
    exploit_maturity: "unknown",
  };
}

describe("EPSSKEVResults high-risk list", () => {
  it("names the population the card was cut from, not the rows it shows", () => {
    // The server keeps 20 of 35 and the card renders 10, so neither array length is the high-risk total.
    render(
      <EPSSKEVResults
        data={{
          ...baseData,
          high_risk_cves: Array.from({ length: HIGH_RISK_IN_PAYLOAD }, (_, i) => highRiskCve(i)),
          high_risk_total: HIGH_RISK_TOTAL,
        }}
      />,
    );

    expect(screen.getByText(new RegExp(`High Risk Vulnerabilities .*\\(${HIGH_RISK_TOTAL}\\)`))).toBeInTheDocument();
    expect(
      screen.getByText(`Showing ${HIGH_RISK_ROWS_SHOWN} of ${HIGH_RISK_TOTAL}`),
    ).toBeInTheDocument();
  });

  it("names the risk score the list was cut at", () => {
    render(<EPSSKEVResults data={{ ...baseData, high_risk_cves: [highRiskCve(0)], high_risk_total: 1, high_risk_threshold: 56 }} />);

    expect(screen.getByText("High Risk Vulnerabilities (Risk Score > 56) (1)")).toBeInTheDocument();
  });

  it("names the old cut-off for a result stored before the summary carried one", () => {
    render(<EPSSKEVResults data={{ ...baseData, high_risk_cves: [highRiskCve(0)], high_risk_total: 1 }} />);

    expect(screen.getByText("High Risk Vulnerabilities (Risk Score > 70) (1)")).toBeInTheDocument();
  });

  it("says nothing about a cut when every high-risk finding is on screen", () => {
    render(
      <EPSSKEVResults
        data={{
          ...baseData,
          high_risk_cves: [highRiskCve(0)],
          high_risk_total: 1,
        }}
      />,
    );

    expect(screen.queryByText(/Showing \d+ of/)).toBeNull();
  });

  it("colours each score on the risk scale the hotspot table uses", () => {
    render(
      <EPSSKEVResults
        data={{
          ...baseData,
          high_risk_cves: [{ ...highRiskCve(0), risk_score: 90 }, { ...highRiskCve(1), risk_score: 59.7 }],
          high_risk_total: 2,
        }}
      />,
    );

    expect(screen.getByText("Risk: 90")).toHaveClass(getRiskColorClass(90));
    expect(screen.getByText("Risk: 59.7")).toHaveClass(getRiskColorClass(59.7));
  });
});

describe("EPSSKEVResults on a phone", () => {
  it("wraps a KEV row's ransomware and due-date pills under the CVE instead of cutting them off", () => {
    render(
      <EPSSKEVResults
        data={{
          ...baseData,
          kev_matches: 1,
          kev_details: [{ cve: "CVE-2021-44228", component: "org.apache.logging.log4j:log4j-core", due_date: "2021-12-24", ransomware: true }],
        }}
      />,
    );

    const row = screen.getByText("Ransomware").parentElement?.parentElement;
    expect(row).toHaveClass("flex-wrap", "justify-between", "gap-2");
    expect(screen.getByText("org.apache.logging.log4j:log4j-core")).toHaveClass("wrap-anywhere");
    expect(screen.getByText("Ransomware").parentElement).toHaveClass("flex-wrap");
  });

  it("wraps a high-risk row's score under the CVE instead of breaking the CVE over three lines", () => {
    render(<EPSSKEVResults data={{ ...baseData, high_risk_cves: [highRiskCve(0)], high_risk_total: 1 }} />);

    expect(screen.getByText("Risk: 99").parentElement).toHaveClass("flex-wrap");
  });

  it("breaks a high-risk CVE's long component@version anywhere, as the KEV rows do", () => {
    const cve = { ...highRiskCve(0), component: "org.apache.logging.log4j:log4j-core", version: "2.14.1" };
    render(<EPSSKEVResults data={{ ...baseData, high_risk_cves: [cve], high_risk_total: 1 }} />);

    fireEvent.click(screen.getByText(cve.cve));

    expect(screen.getByText("org.apache.logging.log4j:log4j-core@2.14.1")).toHaveClass("wrap-anywhere");
  });

  it("puts a maturity label above its bar on a phone, so the bar keeps a width, and beside it from sm on", () => {
    render(<EPSSKEVResults data={baseData} />);

    const label = screen.getByText("Weaponized (Ransomware)");
    expect(label).toHaveClass("w-full", "sm:w-32");
    expect(label.parentElement).toHaveClass("flex-wrap");
  });
});

describe("ReachabilityResults on a phone", () => {
  it("puts a level label above its bar on a phone and beside it from sm on", () => {
    render(<ReachabilityResults data={reachabilityData} />);

    const label = screen.getByText("Confirmed").closest("div");
    expect(label).toHaveClass("w-full", "sm:w-32");
    expect(label?.parentElement).toHaveClass("flex-wrap");
  });

  it("breaks a long component@version anywhere in the reachable and the unreachable list", () => {
    render(
      <ReachabilityResults
        data={{
          ...reachabilityData,
          reachable_vulnerabilities: [{ ...reachabilityData.reachable_vulnerabilities[0], cve: "CVE-2021-44228", component: "org.apache.logging.log4j:log4j-core", version: "2.14.1" }],
          unreachable_vulnerabilities: [{ ...reachabilityData.unreachable_vulnerabilities[0], cve: "CVE-2022-42889", component: "org.apache.commons:commons-text", version: "1.9" }],
          reachable_total: 1,
          unreachable_total: 1,
        }}
      />,
    );

    fireEvent.click(screen.getByText("CVE-2021-44228"));

    expect(screen.getByText("org.apache.logging.log4j:log4j-core@2.14.1")).toHaveClass("wrap-anywhere");
    expect(screen.getByText("org.apache.commons:commons-text@1.9")).toHaveClass("wrap-anywhere");
  });

  it("shows each row's severity in the severity pill every other list uses", () => {
    render(
      <ReachabilityResults
        data={{
          ...reachabilityData,
          reachable_vulnerabilities: [{ ...reachabilityData.reachable_vulnerabilities[0], severity: "high" }],
          unreachable_vulnerabilities: [{ ...reachabilityData.unreachable_vulnerabilities[0], severity: "medium" }],
          reachable_total: 1,
          unreachable_total: 1,
        }}
      />,
    );

    expect(screen.getByText("HIGH")).toHaveClass("bg-severity-high", "text-severity-high-foreground");
    expect(screen.getByText("MEDIUM")).toHaveClass("bg-severity-medium", "text-severity-medium-foreground");
  });

  it("wraps a vulnerability row's badges under the CVE", () => {
    render(<ReachabilityResults data={reachabilityData} />);

    expect(screen.getByText("CVE-2026-0").parentElement).toHaveClass("flex-wrap");
    expect(screen.getByText("CVE-2025-0").parentElement?.parentElement).toHaveClass("flex-wrap", "gap-2");
  });
});

describe("post-processor stat tiles on a tablet", () => {
  it("lays the EPSS/KEV tiles out two by two until xl, where four fit beside their icons", () => {
    render(<EPSSKEVResults data={baseData} />);

    const grid = screen.getByText("EPSS Enriched").closest(".grid");
    expect(grid).toHaveClass("md:grid-cols-2", "xl:grid-cols-4");
    expect(grid).not.toHaveClass("md:grid-cols-4");
  });

  it("lays the reachability tiles out the same way", () => {
    render(<ReachabilityResults data={reachabilityData} />);

    const grid = screen.getByText("Analyzed").closest(".grid");
    expect(grid).toHaveClass("md:grid-cols-2", "xl:grid-cols-4");
    expect(grid).not.toHaveClass("md:grid-cols-4");
  });
});

describe("EPSSKEVResults EPSS figures", () => {
  it("shows a near-certain max EPSS and CVE score below 100%", () => {
    render(
      <EPSSKEVResults
        data={{
          ...baseData,
          avg_epss_score: 0.5,
          max_epss_score: 0.99999,
          high_risk_cves: [{ ...highRiskCve(0), epss_score: 0.99999 }],
          high_risk_total: 1,
        }}
      />,
    );

    expect(screen.getByText("Max: 99.99%")).toBeInTheDocument();
    fireEvent.click(screen.getByText("CVE-2026-7000"));
    expect(screen.getByText("EPSS: 99.99%")).toBeInTheDocument();
  });
});
