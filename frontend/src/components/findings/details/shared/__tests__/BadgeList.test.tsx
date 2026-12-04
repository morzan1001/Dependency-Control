import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { AlertTriangle } from "lucide-react";
import { BadgeList, CweBadgeList } from "../BadgeList";

describe("BadgeList", () => {
  it("links each item it can build a URL for, under its formatted label", () => {
    render(
      <BadgeList
        items={["79", "89"]}
        variant="outline"
        icon={AlertTriangle}
        formatLabel={(cwe) => `CWE-${cwe}`}
        buildUrl={(cwe) => `https://cwe.mitre.org/data/definitions/${cwe}.html`}
        badgeClassName="font-mono"
      />,
    );

    const link = screen.getByText("CWE-89").closest("a")!;
    expect(link).toHaveAttribute("href", "https://cwe.mitre.org/data/definitions/89.html");
    expect(link).toHaveAttribute("target", "_blank");
    expect(screen.getByTitle("CWE-89")).toHaveClass("hover:bg-muted", "cursor-pointer", "font-mono");
    expect(screen.getByTitle("CWE-79").querySelectorAll("svg")).toHaveLength(2);
  });

  it("renders plain badges with the given class when there is nothing to link", () => {
    render(<BadgeList items={["A01:2021"]} variant="outline" badgeClassName="text-orange-600 border-orange-300" />);

    const badge = screen.getByText("A01:2021");
    expect(badge.closest("a")).toBeNull();
    expect(badge.className).toContain("text-orange-600 border-orange-300");
    expect(badge.className).not.toContain("cursor-pointer");
  });

  it("renders nothing for an empty list", () => {
    const { container } = render(<BadgeList items={[]} />);

    expect(container).toBeEmptyDOMElement();
  });
});

describe("CweBadgeList", () => {
  it("links a bare and a CWE- prefixed id to the same MITRE page", () => {
    render(<CweBadgeList ids={["79", "cwe-89"]} />);

    expect(screen.getByText("CWE-79").closest("a")).toHaveAttribute("href", "https://cwe.mitre.org/data/definitions/79.html");
    expect(screen.getByText("CWE-89").closest("a")).toHaveAttribute("href", "https://cwe.mitre.org/data/definitions/89.html");
  });

  it("shows NVD's non-numeric markers as plain text without a MITRE link", () => {
    render(<CweBadgeList ids={["NVD-CWE-noinfo", "79", "NVD-CWE-Other"]} />);

    expect(screen.getByText("NVD-CWE-noinfo").closest("a")).toBeNull();
    expect(screen.getByText("NVD-CWE-Other").closest("a")).toBeNull();
    expect(screen.getByText("CWE-79").closest("a")).toHaveAttribute("href", "https://cwe.mitre.org/data/definitions/79.html");
  });
});
