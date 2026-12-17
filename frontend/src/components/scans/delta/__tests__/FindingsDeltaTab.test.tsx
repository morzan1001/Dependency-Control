import { render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { FindingsDeltaTab } from "../tabs/FindingsDeltaTab";
import * as api from "@/api/scanDelta";
import { formatDate } from "@/lib/utils";

vi.mock("@/api/scanDelta");

function renderTab() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <FindingsDeltaTab projectId="p1" fromScanId="a" toScanId="b" />
    </QueryClientProvider>,
  );
}

const sampleResponse = {
  category: "findings",
  from_scan_id: "a",
  to_scan_id: "b",
  project_id: "p1",
  totals: {
    added: 2,
    removed: 1,
    unchanged: 5,
    changed: 0,
    by_severity: { CRITICAL: 1 },
    by_type: { vulnerability: 1 },
  },
  page: 1,
  page_size: 50,
  total_pages: 1,
  items: [
    {
      change: "added",
      finding_id: "f1",
      finding_type: "vulnerability",
      severity: "CRITICAL",
      title: "CVE-1",
      component: "lib",
      cve_id: "CVE-1",
      file_path: null,
      first_seen: "2026-05-11T08:00:00Z",
    },
  ],
};

describe("FindingsDeltaTab", () => {
  beforeEach(() => vi.clearAllMocks());

  it("renders finding rows in a table with change and severity badges", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();
    await waitFor(() => expect(screen.getByText("CVE-1")).toBeInTheDocument());

    const table = screen.getByRole("table");
    expect(within(table).getByText("+ added")).toBeInTheDocument();
    expect(within(table).getByText("CRITICAL")).toBeInTheDocument();
  });

  it("names each row's type with the findings table's badge, in a column as wide as the table's", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();

    const table = await screen.findByRole("table");
    expect(await within(table).findByText("Vulnerability")).toHaveClass("wrap-anywhere");
    expect(within(table).queryByText("vulnerability")).not.toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Type" })).toHaveClass("w-[160px]");
  });

  it("labels the type chips as the type column below names the types, and still filters by the raw type", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();
    await waitFor(() => expect(api.getScanDelta).toHaveBeenCalledTimes(1));

    for (const label of ["Vulnerability", "Secret", "SAST", "IaC", "License", "Malware", "EOL"]) {
      expect(screen.getByRole("button", { name: label })).toBeInTheDocument();
    }
    fireEvent.click(screen.getByRole("button", { name: "IaC" }));
    await waitFor(() => {
      const calls = (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mock.calls;
      expect(calls[calls.length - 1][0].findingType).toEqual(["iac"]);
    });
  });

  it("renders summary totals from the response", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();
    await waitFor(() => expect(screen.getByText("+2")).toBeInTheDocument());
    expect(screen.getByText("−1")).toBeInTheDocument();
    expect(screen.getByText("5")).toBeInTheDocument();
    expect(screen.getByText("Unchanged")).toBeInTheDocument();
  });

  it("shows skeleton rows while loading", () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockReturnValue(new Promise(() => {}));
    renderTab();
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 3); // header + 3 skeleton rows
  });

  it("re-fetches when severity filter changes", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();
    await waitFor(() => expect(api.getScanDelta).toHaveBeenCalledTimes(1));

    const sevToggle = screen.getByRole("button", { name: /^critical$/i });
    fireEvent.click(sevToggle);
    await waitFor(() => {
      const calls = (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mock.calls;
      const lastCall = calls[calls.length - 1][0];
      expect(lastCall.severity).toEqual(["critical"]);
    });
  });

  it("shows a changed record with both versions and the CVEs that moved", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({
      ...sampleResponse,
      totals: { ...sampleResponse.totals, changed: 1 },
      items: [
        {
          change: "changed",
          finding_id: "lodash:4.17.21",
          finding_type: "vulnerability",
          severity: "CRITICAL",
          title: "",
          component: "lodash",
          cve_id: "CVE-2020-8203",
          file_path: null,
          first_seen: "2026-01-05T00:00:00Z",
          from_version: "4.17.20",
          to_version: "4.17.21",
          added_cves: [],
          dropped_cves: ["CVE-2020-8203"],
        },
      ],
    });
    renderTab();

    const table = await screen.findByRole("table");
    await waitFor(() => expect(within(table).getByText("↻ changed")).toBeInTheDocument());
    expect(within(table).getByText("4.17.20 → 4.17.21")).toBeInTheDocument();
    expect(within(table).getByText("−CVE-2020-8203")).toBeInTheDocument();
    expect(screen.getByText("↻1")).toBeInTheDocument();
  });

  it("shows when a finding was first detected", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();

    const table = await screen.findByRole("table");
    expect(within(table).getByRole("columnheader", { name: "First seen" })).toBeInTheDocument();
    await waitFor(() => expect(within(table).getByText(formatDate("2026-05-11T08:00:00Z"))).toBeInTheDocument());
  });

  it("filters to changed records", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue(sampleResponse);
    renderTab();
    await waitFor(() => expect(api.getScanDelta).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole("button", { name: /^changed$/i }));

    await waitFor(() => {
      const calls = (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mock.calls;
      expect(calls[calls.length - 1][0].change).toBe("changed");
    });
  });

  it("returns to the first page when a filter changes", async () => {
    const getScanDelta = api.getScanDelta as unknown as ReturnType<typeof vi.fn>;
    getScanDelta.mockImplementation(async (args: { page: number }) => ({ ...sampleResponse, page: args.page, total_pages: 3 }));
    renderTab();
    fireEvent.click(await screen.findByRole("button", { name: /next/i }));
    await waitFor(() => expect(getScanDelta).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2 })));

    fireEvent.click(screen.getByRole("button", { name: /^high$/i }));

    await waitFor(() =>
      expect(getScanDelta).toHaveBeenLastCalledWith(expect.objectContaining({ page: 1, severity: ["high"] })),
    );
  });

  it("keeps the previous totals and rows, dimmed, while a filter change loads", async () => {
    const getScanDelta = api.getScanDelta as unknown as ReturnType<typeof vi.fn>;
    getScanDelta.mockResolvedValueOnce(sampleResponse).mockReturnValue(new Promise(() => {}));
    renderTab();
    await screen.findByText("CVE-1");

    fireEvent.click(screen.getByRole("button", { name: /^added$/i }));

    await waitFor(() => expect(getScanDelta).toHaveBeenCalledTimes(2));
    expect(screen.getByText("+2").closest(".space-y-2")).toHaveClass("opacity-60");
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 1);
    expect(within(table).getByText("CVE-1").closest("tbody")).toHaveClass("opacity-60");
  });

  it("moves the pager to the requested page while that page loads", async () => {
    const getScanDelta = api.getScanDelta as unknown as ReturnType<typeof vi.fn>;
    getScanDelta.mockResolvedValueOnce({ ...sampleResponse, total_pages: 3 }).mockReturnValue(new Promise(() => {}));
    renderTab();

    fireEvent.click(await screen.findByRole("button", { name: /next/i }));

    expect(await screen.findByText(/Page 2 of 3/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /next/i })).toBeDisabled();
  });

  it("renders two findings that share an id on different components", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    const licenseFinding = { ...sampleResponse.items[0], finding_id: "LIC-UNKNOWN", finding_type: "license", title: "Unknown license" };
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({
      ...sampleResponse,
      items: [{ ...licenseFinding, component: "libA" }, { ...licenseFinding, component: "libB" }],
    });
    renderTab();

    expect(await screen.findByText("libA")).toBeInTheDocument();
    expect(screen.getByText("libB")).toBeInTheDocument();
    expect(consoleError.mock.calls.flat().join(" ")).not.toMatch(/same key/);
    consoleError.mockRestore();
  });

  it("explains above the table how many findings its own filtered response hides behind waivers", async () => {
    const getScanDelta = api.getScanDelta as unknown as ReturnType<typeof vi.fn>;
    let answerFiltered: (value: unknown) => void = () => {};
    const filtered = new Promise((resolve) => { answerFiltered = resolve; });
    getScanDelta.mockImplementation(async (args: { findingType?: string[] }) => (args.findingType
      ? filtered
      : { ...sampleResponse, from_waived_excluded: 12, to_waived_excluded: 9, waiver_only_changes: 0 }));
    renderTab();

    const box = (await screen.findByText(/12 waived hidden/)).closest(".border-dashed");
    // Between the filters and the table, so neither the tiles nor the chip just clicked move when it changes.
    const isBefore = (a: Element, b: Element) => Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    expect(isBefore(screen.getByRole("button", { name: "EOL" }), box!)).toBe(true);
    expect(isBefore(box!, screen.getByRole("table"))).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "License" }));
    await waitFor(() => expect(getScanDelta).toHaveBeenCalledTimes(2));
    expect(screen.getByText(/12 waived hidden/).closest(".opacity-60")).not.toBeNull();

    answerFiltered({ ...sampleResponse, from_waived_excluded: 3, to_waived_excluded: 1, waiver_only_changes: 0 });
    expect(await screen.findByText(/3 waived hidden/)).toBeInTheDocument();
    expect(screen.queryByText(/12 waived hidden/)).not.toBeInTheDocument();
  });

  it("says so under the table when no finding changed, where a phone shows it", async () => {
    (api.getScanDelta as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({ ...sampleResponse, items: [] });
    renderTab();

    expect((await screen.findByText("No findings changes")).closest("table")).toBeNull();
  });
});
