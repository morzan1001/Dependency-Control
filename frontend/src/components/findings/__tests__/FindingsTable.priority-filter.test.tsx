import { render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, it, expect, vi } from "vitest";
import { FindingsTable } from "../FindingsTable";

vi.mock("@/api/scans", () => ({ scanApi: { getFindings: vi.fn() } }));
import { scanApi } from "@/api/scans";
const getFindingsMock = scanApi.getFindings as ReturnType<typeof vi.fn>;

function renderWithProviders(node: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  render(<QueryClientProvider client={client}><MemoryRouter>{node}</MemoryRouter></QueryClientProvider>);
}
const emptyEnvelope = { items: [], total: 0, page: 1, size: 50, pages: 1 };

describe("FindingsTable priority filter", () => {
  beforeEach(() => { getFindingsMock.mockReset(); getFindingsMock.mockResolvedValue(emptyEnvelope); });

  it("sends priority=actionable when the priority prop is set", async () => {
    renderWithProviders(<FindingsTable scanId="s1" projectId="p1" priority="actionable" />);
    await waitFor(() => expect(getFindingsMock).toHaveBeenCalled());
    const [, params] = getFindingsMock.mock.calls[0];
    expect((params as Record<string, unknown>).priority).toBe("actionable");
  });

  it("omits priority by default", async () => {
    renderWithProviders(<FindingsTable scanId="s1" projectId="p1" />);
    await waitFor(() => expect(getFindingsMock).toHaveBeenCalled());
    const [, params] = getFindingsMock.mock.calls[0];
    expect((params as Record<string, unknown>).priority).toBeUndefined();
  });
});
