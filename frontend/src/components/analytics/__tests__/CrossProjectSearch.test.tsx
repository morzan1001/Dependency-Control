import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, it, expect, vi } from "vitest";
import { DEBOUNCE_DELAY_MS } from "@/lib/constants";
import { CrossProjectSearch } from "../CrossProjectSearch";

vi.mock("@/api/analytics", () => ({
  analyticsApi: {
    searchDependenciesAdvanced: vi.fn(),
    getDependencyTypes: vi.fn(),
  },
}));
vi.mock("@/api/projects", () => ({
  projectApi: { getAll: vi.fn(async () => ({ items: [], total: 0, page: 1, size: 50, pages: 0 })), getOne: vi.fn() },
}));

vi.mock("@/hooks/queries/use-instances", () => ({ useInstanceNames: () => new Map() }));

import { analyticsApi } from "@/api/analytics";
import { projectApi } from "@/api/projects";

const search = vi.mocked(analyticsApi.searchDependenciesAdvanced);

afterEach(() => {
  vi.useRealTimers();
});

describe("CrossProjectSearch version filter", () => {
  it("searches for a version once the user stops typing, not once per keystroke", () => {
    vi.useFakeTimers();
    search.mockResolvedValue({ items: [], total: 0, page: 1, size: 50, pages: 1 });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_DELAY_MS);
    });
    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));

    for (const value of ["4", "4.1", "4.17"]) {
      fireEvent.change(screen.getByPlaceholderText("e.g., 1.0.0"), { target: { value } });
    }
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_DELAY_MS);
    });

    const versions = search.mock.calls.map(([, options]) => options?.version);
    expect(versions).toEqual([undefined, "4.17"]);
  });
});

describe("CrossProjectSearch filter panel", () => {
  it("counts the active filters on the toggle and clears them all", () => {
    search.mockResolvedValue({ items: [], total: 0, page: 1, size: 50, pages: 1 });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));
    fireEvent.change(screen.getByPlaceholderText("e.g., 1.0.0"), { target: { value: "4.17" } });

    const toggle = screen.getByRole("button", { name: /Filters/ });
    expect(document.getElementById(toggle.getAttribute("aria-controls") ?? "")).not.toBeNull();
    expect(toggle).toHaveTextContent("1");
    fireEvent.click(screen.getByRole("button", { name: /Clear all/ }));

    expect(screen.getByPlaceholderText("e.g., 1.0.0")).toHaveValue("");
    expect(screen.getByRole("button", { name: /Filters/ })).not.toHaveTextContent(/\d/);
  });

  it("names the active filters beside the toggle once the panel is closed", () => {
    search.mockResolvedValue({ items: [], total: 0, page: 1, size: 50, pages: 1 });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));
    fireEvent.change(screen.getByPlaceholderText("e.g., 1.0.0"), { target: { value: "4.17" } });

    fireEvent.click(screen.getByRole("button", { name: /^Filters/ }));

    expect(screen.getByRole("button", { name: /Version: 4\.17/ })).toBeInTheDocument();
  });
});

describe("CrossProjectSearch load error", () => {
  it("says the search failed instead of reporting no packages, and retries it", async () => {
    search.mockReset();
    search.mockRejectedValue(
      Object.assign(new Error("Request failed"), { response: { status: 403, data: { detail: "Not enough permissions" } } }),
    );
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });

    expect(await screen.findByRole("alert")).toHaveTextContent("Not enough permissions");
    expect(screen.queryByText(/No packages found/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(search).toHaveBeenCalledTimes(2));
  });
});

describe("CrossProjectSearch later page error", () => {
  it("keeps the loaded rows, stops requesting the failed page and offers a retry", async () => {
    search.mockReset();
    search.mockImplementation(async (_q, options) => {
      if (options?.skip) {
        // A failure that takes a moment, as over the network, renders the fetching state in between.
        await new Promise((resolve) => setTimeout(resolve, 5));
        throw new Error("Request failed with status code 504");
      }
      const items = [0, 1, 2].map((i) => ({
        project_id: "p",
        project_name: "P",
        package: `lodash-${i}`,
        version: "4.17.21",
        type: "npm",
        direct: true,
      }));
      return { items, total: items.length + 1, page: 1, size: 50, pages: 2 };
    });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);

    const main = document.createElement("main");
    Object.defineProperty(main, "clientHeight", { value: 800, configurable: true });
    document.body.appendChild(main);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
      { container: main },
    );

    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });
    await screen.findByText("lodash-0");
    await waitFor(() => expect(client.getQueryCache().getAll().some((q) => q.state.status === "error")).toBe(true));
    await act(() => new Promise((resolve) => setTimeout(resolve, 100)));

    expect(screen.getByText("lodash-0")).toBeInTheDocument();
    expect(search.mock.calls.map(([, options]) => options?.skip)).toEqual([0, 3]);
    expect(screen.getByRole("alert")).toHaveTextContent("Failed to load more dependencies");
    expect(screen.getByRole("alert")).toHaveTextContent("Request failed with status code 504");

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await act(() => new Promise((resolve) => setTimeout(resolve, 100)));

    expect(search.mock.calls.map(([, options]) => options?.skip)).toEqual([0, 3, 3]);
    expect(screen.getByRole("alert")).toHaveTextContent("Request failed with status code 504");
  });
});

describe("CrossProjectSearch project filter", () => {
  it("reads no project list until the filter panel opens, and then a single page", async () => {
    const getAll = vi.mocked(projectApi.getAll);
    getAll.mockClear();
    getAll.mockResolvedValue({ items: [], total: 801, page: 1, size: 100, pages: 9 });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(getAll).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));
    await waitFor(() => expect(getAll).toHaveBeenCalledTimes(1));
  });
});

describe("CrossProjectSearch source filter", () => {
  it("offers the image, file and directory sources with their source icons", async () => {
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));
    fireEvent.click(screen.getByText("All sources").closest("button")!);

    const options = await screen.findAllByRole("option");
    expect(options.map((option) => option.textContent)).toEqual(["All sources", "Docker Image", "Source File", "Directory"]);
    const iconClasses = options.slice(1).map((option) => option.querySelector("svg")!.getAttribute("class"));
    expect(iconClasses[0]).toContain("lucide-container h-4 w-4 text-blue-500");
    expect(iconClasses[1]).toContain("lucide-file-code h-4 w-4 text-green-500");
    expect(iconClasses[2]).toContain("lucide-hard-drive h-4 w-4 text-amber-500");
  });
});

describe("CrossProjectSearch on a narrow screen", () => {
  it("holds the table to its columns and 200px for Project, scrolling it sideways, so the rows stay under their headers", async () => {
    search.mockReset();
    search.mockResolvedValue({
      items: [{ project_id: "p", project_name: "P", package: "lodash", version: "4.17.21", type: "npm", direct: true }],
      total: 1,
      page: 1,
      size: 50,
      pages: 1,
    });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const main = document.createElement("main");
    Object.defineProperty(main, "clientHeight", { value: 800, configurable: true });
    document.body.appendChild(main);
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
      { container: main },
    );

    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });

    const table = (await screen.findByText("lodash")).closest("table");
    expect(table).toHaveClass("table-fixed", "min-w-[820px]");
    expect(table?.parentElement).toHaveClass("overflow-auto");
  });

  it("hands assistive technology each result as a row of five cells under the header, and opens it from the keyboard", async () => {
    search.mockReset();
    search.mockResolvedValue({
      items: [{ project_id: "p", project_name: "P", package: "lodash", version: "4.17.21", type: "npm", direct: true }],
      total: 1,
      page: 1,
      size: 50,
      pages: 1,
    });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const onSelectResult = vi.fn();
    const main = document.createElement("main");
    Object.defineProperty(main, "clientHeight", { value: 800, configurable: true });
    document.body.appendChild(main);
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>
          <CrossProjectSearch onSelectResult={onSelectResult} />
        </MemoryRouter>
      </QueryClientProvider>,
      { container: main },
    );

    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });

    const table = (await screen.findByText("lodash")).closest("table")!;
    const [, result, ...rest] = within(table).getAllByRole("row");
    expect(rest).toHaveLength(0);
    expect(within(result).getAllByRole("cell")).toHaveLength(5);
    fireEvent.keyDown(result, { key: "Enter" });
    expect(onSelectResult).toHaveBeenCalledWith(expect.objectContaining({ package: "lodash" }));
  });
});

describe("CrossProjectSearch accessible names", () => {
  it("tells assistive technology whether its filter panel is open", () => {
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const toggle = screen.getByRole("button", { name: /Filters/ });

    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
  });

  it("names its search field and links every filter's label to its field", () => {
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Filters/ }));

    expect(screen.getByRole("textbox", { name: "Search packages" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Version" })).toBeInTheDocument();
    for (const name of ["Package Type", "Source", "Vulnerability Status", "Project"]) {
      const field = screen.getByRole("combobox", { name });
      expect(document.querySelector(`label[for="${field.id}"]`)?.textContent).toBe(name);
    }
  });
});

describe("CrossProjectSearch namesakes", () => {
  it("names the owner of each result project whose name another result project shares, as the project picker does", async () => {
    search.mockReset();
    search.mockResolvedValue({
      items: [
        { project_id: "p-retail", project_name: "checkout-service", package: "lodash", version: "4.17.21", type: "npm", direct: true },
        { project_id: "p-pay", project_name: "checkout-service", package: "lodash", version: "4.17.20", type: "npm", direct: true },
        { project_id: "p-search", project_name: "search", package: "lodash", version: "4.17.21", type: "npm", direct: true },
      ],
      total: 3,
      page: 1,
      size: 50,
      pages: 1,
    });
    vi.mocked(analyticsApi.getDependencyTypes).mockResolvedValue([]);
    vi.mocked(projectApi.getOne).mockImplementation(async (id: string) => ({
      id,
      name: id === "p-search" ? "search" : "checkout-service",
      teams: [{ id: `t-${id}`, name: id === "p-retail" ? "Retail" : "Payments" }],
    }));
    const main = document.createElement("main");
    Object.defineProperty(main, "clientHeight", { value: 800, configurable: true });
    document.body.appendChild(main);
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>
          <CrossProjectSearch />
        </MemoryRouter>
      </QueryClientProvider>,
      { container: main },
    );

    fireEvent.change(screen.getByPlaceholderText(/Search for a package name/), { target: { value: "lodash" } });

    expect(await screen.findByText("Retail")).toBeInTheDocument();
    expect(screen.getByText("Payments")).toBeInTheDocument();
    expect(projectApi.getOne).not.toHaveBeenCalledWith("p-search");
  });
});
