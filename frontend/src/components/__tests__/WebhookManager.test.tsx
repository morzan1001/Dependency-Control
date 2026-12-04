import { render as rtlRender, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { beforeEach, describe, it, expect, vi } from "vitest";

import { toast } from "sonner";

import { webhookApi } from "@/api/webhooks";
import type { Webhook } from "@/types/webhook";

import { WebhookManager } from "../WebhookManager";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

let queryClient: QueryClient;
beforeEach(() => {
  queryClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
});
const render = (ui: ReactElement) =>
  rtlRender(ui, { wrapper: ({ children }) => <QueryClientProvider client={queryClient}>{children}</QueryClientProvider> });
vi.mock("@/api/webhooks", () => ({ webhookApi: { test: vi.fn() } }));

vi.mock("@/context/useAuth", () => ({
  useAuth: () => ({
    isAuthenticated: true,
    isLoading: false,
    permissions: ["webhook:create", "webhook:delete", "webhook:update"],
    hasPermission: (p: string) =>
      ["webhook:create", "webhook:delete", "webhook:update"].includes(p),
    login: vi.fn(),
    logout: vi.fn(),
  }),
}));

describe("WebhookManager", () => {
  it("exposes every webhook event type in the create dialog, titled like the notification events", () => {
    render(
      <WebhookManager
        webhooks={[]}
        isLoading={false}
        onCreate={vi.fn().mockResolvedValue({ id: "w1" })}
        onUpdate={vi.fn()}
        onDelete={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));

    for (const label of [
      "Scan Completed",
      "Vulnerability Found",
      "Analysis Failed",
      "SBOM Ingested",
      "Crypto Asset Ingested",
      "Crypto Policy Changed",
      "License Policy Changed",
      "Compliance Report Generated",
    ]) {
      expect(screen.getByLabelText(label)).toBeInTheDocument();
    }
    expect(within(screen.getByRole("group", { name: "Events" })).getAllByRole("checkbox")).toHaveLength(9);
  });

  it("describes the webhook dialog under its title, like the team dialog", () => {
    const hook: Webhook = {
      id: "w-described",
      url: "https://example.com/hook",
      events: ["scan.completed"],
      is_active: true,
      only_actionable: false,
      min_severity: null,
      only_with_fix: false,
      created_at: "2026-10-01T08:00:00Z",
      webhook_type: "generic",
      secret_configured: false,
    };
    render(
      <WebhookManager
        webhooks={[hook]}
        isLoading={false}
        onCreate={vi.fn()}
        onUpdate={vi.fn()}
        onDelete={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Add Webhook" }));
    expect(screen.getByRole("dialog", { name: "Add Webhook" })).toHaveAccessibleDescription(
      "Create a new webhook to receive event notifications.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));
    expect(screen.getByRole("dialog", { name: "Edit Webhook" })).toHaveAccessibleDescription("Update webhook details.");
  });

  it.each([
    [false, undefined],
    [true, "generic"],
  ])("sends webhook_type generic for a workflow URL only when the JSON opt-out is ticked (%s)", async (optOut, expected) => {
    const onCreate = vi.fn().mockResolvedValue({ id: "w1" });
    render(
      <WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), {
      target: { value: "https://prod-1.westeurope.logic.azure.com/workflows/abc/triggers/manual" },
    });
    if (optOut) fireEvent.click(screen.getByLabelText(/event JSON instead/i));
    fireEvent.click(screen.getByLabelText(/Scan completed/i));
    fireEvent.click(screen.getByRole("button", { name: /Create Webhook/i }));

    await waitFor(() => expect(onCreate).toHaveBeenCalledTimes(1));
    expect(onCreate.mock.calls[0][0].webhook_type).toBe(expected);
  });

  it.each([
    ["Minimum severity", "High and above", { min_severity: "HIGH" }],
    ["Priority", "Actionable only", { only_actionable: true }],
    ["Fix", "Fix available only", { only_with_fix: true }],
  ])("sends the alert filter %s → %s on create", async (combobox, option, sent) => {
    const onCreate = vi.fn().mockResolvedValue({ id: "w1" });
    render(
      <WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://example.com/hook" } });
    fireEvent.click(screen.getByRole("combobox", { name: combobox }));
    fireEvent.click(screen.getByRole("option", { name: option }));
    fireEvent.click(screen.getByLabelText(/Scan completed/i));
    fireEvent.click(screen.getByRole("button", { name: /Create Webhook/i }));

    await waitFor(() => expect(onCreate).toHaveBeenCalledTimes(1));
    expect(onCreate.mock.calls[0][0]).toMatchObject(sent);
  });

  it("sends no alert-filter fields on create while the filter stays at its defaults", async () => {
    const onCreate = vi.fn().mockResolvedValue({ id: "w1" });
    render(
      <WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://example.com/hook" } });
    fireEvent.click(screen.getByLabelText(/Scan completed/i));
    fireEvent.click(screen.getByRole("button", { name: /Create Webhook/i }));

    await waitFor(() => expect(onCreate).toHaveBeenCalledTimes(1));
    for (const key of ["min_severity", "only_actionable", "only_with_fix"]) {
      expect(onCreate.mock.calls[0][0]).not.toHaveProperty(key);
    }
  });

  it("clears a stored minimum severity on edit by sending null, and nothing else", async () => {
    const onUpdate = vi.fn().mockResolvedValue({});
    const hook: Webhook = {
      id: "w-edit",
      url: "https://example.com/hook",
      events: ["scan.completed"],
      is_active: true,
      only_actionable: false,
      min_severity: "HIGH",
      only_with_fix: false,
      created_at: "2026-10-01T08:00:00Z",
      webhook_type: "generic",
      secret_configured: false,
    };
    render(<WebhookManager webhooks={[hook]} isLoading={false} onCreate={vi.fn()} onUpdate={onUpdate} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));
    expect(screen.getByRole("combobox", { name: "Minimum severity" })).toHaveTextContent("High and above");

    fireEvent.click(screen.getByRole("combobox", { name: "Minimum severity" }));
    fireEvent.click(screen.getByRole("option", { name: "Any severity" }));
    fireEvent.click(screen.getByRole("button", { name: "Save Changes" }));

    await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1));
    expect(onUpdate).toHaveBeenCalledWith("w-edit", { min_severity: null });
  });

  it("caps the dialog at the viewport and scrolls its form, so Create stays reachable", () => {
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));

    expect(screen.getByRole("dialog", { name: "Add Webhook" })).toHaveClass("max-h-[calc(100dvh-2rem)]", "flex", "flex-col");
    expect(screen.getByLabelText("URL").closest(".overflow-y-auto")).not.toBeNull();
  });

  it("scrolls the form as one, without a second scrollbar around the events", () => {
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));

    expect(screen.getByRole("group", { name: "Events" })).not.toHaveClass("overflow-y-auto");
  });

  it("keeps a create draft across closing and reopening the dialog", () => {
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), {
      target: { value: "https://example.com/draft" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));

    expect(screen.getByLabelText("URL")).toHaveValue("https://example.com/draft");
  });

  const slackHook: Webhook = {
    id: "w-slack",
    url: "https://hooks.slack.com/services/T0/B0/x",
    events: ["vulnerability.found"],
    is_active: true,
    only_actionable: false,
    min_severity: null,
    only_with_fix: false,
    created_at: "2026-10-07T07:26:42Z",
    webhook_type: "slack",
    last_failure_at: "2026-10-07T09:25:42Z",
    secret_configured: false,
  };

  const renderWith = (webhooks: Webhook[]) =>
    render(
      <WebhookManager
        webhooks={webhooks}
        isLoading={false}
        onCreate={vi.fn()}
        onUpdate={vi.fn()}
        onDelete={vi.fn().mockResolvedValue(undefined)}
      />,
    );

  it("labels a Slack webhook as Slack", () => {
    renderWith([slackHook]);

    expect(screen.getByText("Slack")).toBeInTheDocument();
  });

  it("names the events in the table with the labels of the webhook dialog", () => {
    renderWith([{ ...slackHook, events: ["vulnerability.found", "compliance_report.generated"] }]);

    expect(screen.getByText("Vulnerability Found")).toBeInTheDocument();
    expect(screen.getByText("Compliance Report Generated")).toBeInTheDocument();
    expect(screen.queryByText("vulnerability.found")).not.toBeInTheDocument();
  });

  it("shows an event the dialog does not offer by its stored name", () => {
    renderWith([{ ...slackHook, events: ["scan_completed"] }]);

    expect(screen.getByText("scan_completed")).toBeInTheDocument();
  });

  it("marks a webhook whose last delivery failed", () => {
    renderWith([slackHook, { ...slackHook, id: "w-ok", last_triggered_at: "2026-10-07T10:00:00Z" }]);

    expect(screen.getAllByText("Failing")).toHaveLength(1);
  });

  it("shows a paused webhook as Paused, not by its last delivery", () => {
    renderWith([{ ...slackHook, is_active: false }]);

    expect(screen.getByText("Paused")).toBeInTheDocument();
    expect(screen.queryByText("Failing")).not.toBeInTheDocument();
  });

  it("shows a webhook without a delivery yet as a one-line pill, like its other states", () => {
    renderWith([{ ...slackHook, last_failure_at: undefined }]);

    expect(screen.getByText("No deliveries yet")).toHaveClass("rounded-full", "whitespace-nowrap");
    expect(screen.getByRole("columnheader", { name: "Status" })).toHaveClass("w-[160px]");
  });

  it("stacks Add Webhook under the title on a phone, like the waiver list's header", () => {
    renderWith([slackHook]);

    const header = screen.getByRole("heading", { name: "Webhooks" }).parentElement?.parentElement;
    expect(header).toHaveClass("flex-col", "sm:flex-row", "sm:items-center", "sm:justify-between");
    expect(header).toContainElement(screen.getByRole("button", { name: /Add Webhook/i }));
  });

  it("keeps the URL column 200px wide and scrolls the table sideways on a narrow screen", () => {
    renderWith([slackHook]);

    const table = screen.getByRole("table");
    const fixedColumns = screen
      .getAllByRole("columnheader")
      .reduce((sum, header) => sum + Number(/w-\[(\d+)px\]/.exec(header.className)?.[1] ?? 0), 0);
    expect(table).toHaveClass("table-fixed", `min-w-[${fixedColumns + 200}px]`);
    expect(table.parentElement).toHaveClass("overflow-auto");
    expect(screen.getByRole("columnheader", { name: "URL" })).toHaveClass("w-auto");
  });

  it("names an empty list under the table, where a phone shows it, instead of in a row centred on the table's full width", () => {
    renderWith([]);

    expect(screen.getByText("No webhooks configured").closest("table")).toBeNull();
  });

  it("shows why a test delivery failed", async () => {
    vi.mocked(webhookApi.test).mockResolvedValue({ success: false, status_code: 400, error: "HTTP 400: no_text" });
    renderWith([slackHook]);

    fireEvent.click(screen.getByRole("button", { name: /Send test/i }));

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Failed to deliver test", { description: "HTTP 400: no_text" }));
    expect(webhookApi.test).toHaveBeenCalledWith("w-slack");
  });

  it("names a test that could not be sent and why", async () => {
    vi.mocked(webhookApi.test).mockRejectedValue(new Error("Network Error"));
    renderWith([slackHook]);

    fireEvent.click(screen.getByRole("button", { name: /Send test/i }));

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Failed to send test", { description: "Network Error" }));
  });

  it("deletes a webhook from its named Delete button once confirmed in a dialog naming its URL in bold, like the user deletion", async () => {
    const nativeConfirm = vi.spyOn(window, "confirm");
    const onDelete = vi.fn().mockResolvedValue(undefined);
    render(<WebhookManager webhooks={[slackHook]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={onDelete} />);

    fireEvent.click(screen.getByRole("button", { name: "Delete webhook" }));
    const dialog = screen.getByRole("dialog", { name: "Delete Webhook" });
    expect(within(dialog).getByText(slackHook.url, { selector: "strong" })).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(onDelete).toHaveBeenCalledWith("w-slack"));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(toast.success).toHaveBeenCalledWith("Webhook deleted");
    expect(nativeConfirm).not.toHaveBeenCalled();
  });

  it("keeps a webhook whose deletion is cancelled", async () => {
    const onDelete = vi.fn().mockResolvedValue(undefined);
    render(<WebhookManager webhooks={[slackHook]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={onDelete} />);

    fireEvent.click(screen.getByRole("button", { name: "Delete webhook" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "Delete Webhook" })).getByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(onDelete).not.toHaveBeenCalled();
  });

  it("keeps the deletion dialog open when the deletion fails", async () => {
    const onDelete = vi.fn().mockRejectedValue(new Error("boom"));
    render(<WebhookManager webhooks={[slackHook]} isLoading={false} onCreate={vi.fn()} onUpdate={vi.fn()} onDelete={onDelete} />);

    fireEvent.click(screen.getByRole("button", { name: "Delete webhook" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "Delete Webhook" })).getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Failed to delete webhook", { description: "boom" }));
    expect(screen.getByRole("dialog", { name: "Delete Webhook" })).toBeInTheDocument();
  });

  it("ends the create dialog in an outline Cancel before Create Webhook and keeps the draft it closes on", () => {
    const onCreate = vi.fn();
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://example.com/draft" } });

    expect(screen.getByRole("button", { name: "Create Webhook" })).not.toHaveClass("w-full");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));

    expect(screen.getByLabelText("URL")).toHaveValue("https://example.com/draft");
    expect(onCreate).not.toHaveBeenCalled();
  });

  it("creates one webhook when Create is clicked twice while the first request runs", () => {
    const onCreate = vi.fn(() => new Promise<never>(() => undefined));
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://example.com/hook" } });
    fireEvent.click(screen.getByLabelText(/Scan completed/i));

    const create = screen.getByRole("button", { name: /Create Webhook/i });
    fireEvent.click(create);
    fireEvent.click(create);

    expect(onCreate).toHaveBeenCalledTimes(1);
  });

  it("stores a Slack URL with its detected type after a Teams URL was edited away", async () => {
    const onCreate = vi.fn().mockResolvedValue({ id: "w-new" });
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    const url = screen.getByLabelText("URL");

    fireEvent.change(url, { target: { value: "https://contoso.webhook.office.com/webhookb2/abc" } });
    fireEvent.click(screen.getByLabelText(/send the event JSON instead/i));
    fireEvent.change(url, { target: { value: "https://hooks.slack.com/services/T0/B0/x" } });
    fireEvent.click(screen.getByLabelText(/Vulnerability found/i));
    fireEvent.click(screen.getByRole("button", { name: /Create Webhook/i }));

    await waitFor(() => expect(onCreate).toHaveBeenCalled());
    expect(onCreate.mock.calls[0][0]).not.toHaveProperty("webhook_type");
  });
  it("shows the API error when creating a webhook fails", async () => {
    const onCreate = vi.fn().mockRejectedValue({ response: { data: { detail: "Plain HTTP is only allowed for loopback hosts" } } });
    render(<WebhookManager webhooks={[]} isLoading={false} onCreate={onCreate} onUpdate={vi.fn()} onDelete={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: /Add Webhook/i }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "http://example.com/hook" } });
    fireEvent.click(screen.getByLabelText(/Scan completed/i));
    fireEvent.click(screen.getByRole("button", { name: /Create Webhook/i }));

    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith("Failed to create webhook", {
        description: "Plain HTTP is only allowed for loopback hosts",
      }),
    );
  });

  describe("editing a webhook", () => {
    const TEAMS_URL = "https://contoso.webhook.office.com/webhookb2/abc";
    const SLACK_URL = "https://hooks.slack.com/services/T0/B0/x";

    const stored: Webhook = {
      id: "w-edit",
      url: "https://example.com/hook",
      events: ["scan.completed", "analysis.failed"],
      is_active: true,
      only_actionable: false,
      min_severity: null,
      only_with_fix: false,
      created_at: "2026-10-01T08:00:00Z",
      webhook_type: "generic",
      secret_configured: true,
    };
    const teamsCards: Webhook = { ...stored, url: TEAMS_URL, webhook_type: "teams" };
    const teamsJson: Webhook = { ...stored, url: TEAMS_URL, webhook_type: "generic" };
    const apiTeams: Webhook = { ...stored, webhook_type: "teams" };

    beforeEach(() => vi.clearAllMocks());

    const renderEditor = (webhook: Webhook, onUpdate = vi.fn().mockResolvedValue(webhook)) => {
      render(
        <WebhookManager webhooks={[webhook]} isLoading={false} onCreate={vi.fn()} onUpdate={onUpdate} onDelete={vi.fn()} />,
      );
      fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));
      return onUpdate;
    };
    const urlInput = () => screen.getByLabelText("URL");
    const optOut = () => screen.queryByLabelText(/send the event JSON instead/i);
    const saveButton = () => screen.getByRole("button", { name: "Save Changes" });

    const saved = async (onUpdate: ReturnType<typeof vi.fn>) => {
      fireEvent.click(saveButton());
      await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1));
      return onUpdate.mock.calls[0];
    };

    it("opens prefilled with the webhook and offers Save Changes before anything changed, like the other edit dialogs", () => {
      renderEditor(stored);

      expect(urlInput()).toHaveValue("https://example.com/hook");
      expect(screen.getByLabelText(/Scan completed/i)).toBeChecked();
      expect(screen.getByLabelText(/Analysis failed/i)).toBeChecked();
      expect(screen.getByLabelText(/Vulnerability found/i)).not.toBeChecked();
      expect(screen.getByLabelText(/^Secret/)).toHaveValue("");
      expect(screen.getByRole("switch", { name: "Active" })).toBeChecked();
      expect(saveButton()).toBeEnabled();
    });

    it("ends in an outline Cancel before Save Changes, like the other edit dialogs", () => {
      renderEditor(stored);

      expect(screen.getByRole("button", { name: "Cancel" })).toHaveClass("border");
      expect(saveButton()).not.toHaveClass("w-full");
      expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
    });

    it("keeps a pause made while the dialog was open when nothing was changed, and confirms like the other Save buttons", async () => {
      const onUpdate = vi.fn().mockResolvedValue(stored);
      const props = { isLoading: false, onCreate: vi.fn(), onUpdate, onDelete: vi.fn() };
      const { rerender } = render(<WebhookManager webhooks={[stored]} {...props} />);
      fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));

      rerender(<WebhookManager webhooks={[{ ...stored, is_active: false }]} {...props} />);
      fireEvent.click(saveButton());

      await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Webhook updated"));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(onUpdate).not.toHaveBeenCalled();
    });

    it("closes through Cancel without saving and drops the edits", () => {
      const onUpdate = renderEditor(stored);
      fireEvent.change(urlInput(), { target: { value: "https://example.com/abandoned" } });

      fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      expect(onUpdate).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));
      expect(urlInput()).toHaveValue("https://example.com/hook");
    });

    it.each([
      ["closed", () => fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })],
      [
        "saved",
        () => {
          fireEvent.click(screen.getByRole("switch", { name: "Active" }));
          fireEvent.click(saveButton());
        },
      ],
    ])("returns focus to the Edit button once the dialog is %s", async (_case, close) => {
      renderEditor(stored);

      close();

      await waitFor(() => expect(screen.getByRole("button", { name: "Edit webhook" })).toHaveFocus());
    });

    it("diffs against the webhook as it was when the dialog opened", async () => {
      const onUpdate = vi.fn().mockResolvedValue(stored);
      const props = { isLoading: false, onCreate: vi.fn(), onUpdate, onDelete: vi.fn() };
      const { rerender } = render(<WebhookManager webhooks={[stored]} {...props} />);
      fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));

      rerender(<WebhookManager webhooks={[{ ...stored, events: ["scan.completed"] }]} {...props} />);
      fireEvent.change(urlInput(), { target: { value: "https://example.com/fixed" } });
      const [, data] = await saved(onUpdate);

      expect(data).toStrictEqual({ url: "https://example.com/fixed" });
    });

    it("claims no stored secret for a webhook without one", () => {
      renderEditor({ ...stored, secret_configured: false });

      expect(screen.getByLabelText(/^Secret/)).not.toHaveAttribute("placeholder");
      expect(screen.queryByRole("button", { name: "Remove" })).not.toBeInTheDocument();
    });

    it("offers to replace or remove a stored secret", () => {
      renderEditor(stored);

      expect(screen.getByLabelText(/^Secret/)).toHaveAttribute("placeholder", "Configured — enter a new value to replace");
      expect(screen.getByRole("button", { name: "Remove" })).toBeInTheDocument();
    });

    it("discards unsaved edits when the dialog is closed", () => {
      renderEditor(stored);
      fireEvent.change(urlInput(), { target: { value: "https://example.com/abandoned" } });

      fireEvent.click(screen.getByRole("button", { name: "Close" }));
      fireEvent.click(screen.getByRole("button", { name: "Edit webhook" }));

      expect(urlInput()).toHaveValue("https://example.com/hook");
    });

    it("treats an event unticked and ticked again as unchanged", async () => {
      const onUpdate = renderEditor(stored);

      fireEvent.click(screen.getByLabelText(/Scan completed/i));
      fireEvent.click(screen.getByLabelText(/Scan completed/i));
      fireEvent.click(saveButton());

      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(onUpdate).not.toHaveBeenCalled();
    });

    it.each([
      ["the new URL", () => fireEvent.change(urlInput(), { target: { value: "https://example.com/fixed" } }), { url: "https://example.com/fixed" }],
      [
        "the new event list",
        () => fireEvent.click(screen.getByLabelText(/Vulnerability found/i)),
        { events: ["scan.completed", "analysis.failed", "vulnerability.found"] },
      ],
      ["a newly entered secret", () => fireEvent.change(screen.getByLabelText(/^Secret/), { target: { value: "rotated" } }), { secret: "rotated" }],
      ["a null secret to remove the stored one", () => fireEvent.click(screen.getByRole("button", { name: "Remove" })), { secret: null }],
      ["is_active false to pause it", () => fireEvent.click(screen.getByRole("switch", { name: "Active" })), { is_active: false }],
    ])("sends only %s", async (_change, edit, expected) => {
      const onUpdate = renderEditor(stored);

      edit();
      const [id, data] = await saved(onUpdate);

      expect(id).toBe("w-edit");
      expect(data).toStrictEqual(expected);
    });

    it("removes the stored secret even when a new one was typed first", async () => {
      const onUpdate = renderEditor(stored);

      fireEvent.change(screen.getByLabelText(/^Secret/), { target: { value: "rotated" } });
      fireEvent.click(screen.getByRole("button", { name: "Remove" }));
      expect(screen.getByLabelText(/^Secret/)).toHaveAttribute("placeholder", "Removed when you save");
      const [, data] = await saved(onUpdate);

      expect(data).toStrictEqual({ secret: null });
    });

    it("offers the JSON opt-out only while the URL is a Teams URL", () => {
      renderEditor(stored);
      expect(optOut()).not.toBeInTheDocument();

      fireEvent.change(urlInput(), { target: { value: TEAMS_URL } });

      expect(optOut()).toBeInTheDocument();
    });

    it("shows the stored JSON opt-out of a Teams webhook ticked", () => {
      renderEditor(teamsJson);

      expect(optOut()).toBeChecked();
    });

    it.each([
      ["ticking the opt-out sends the generic type", teamsCards, () => fireEvent.click(optOut()!), { webhook_type: "generic" }],
      ["unticking the opt-out sends the Teams type", teamsJson, () => fireEvent.click(optOut()!), { webhook_type: "teams" }],
      [
        "a new Teams URL keeps a ticked opt-out",
        teamsJson,
        () => fireEvent.change(urlInput(), { target: { value: "https://contoso.webhook.office.com/webhookb2/def" } }),
        { url: "https://contoso.webhook.office.com/webhookb2/def", webhook_type: "generic" },
      ],
      [
        "a Slack URL leaves the type to the server",
        teamsJson,
        () => fireEvent.change(urlInput(), { target: { value: SLACK_URL } }),
        { url: SLACK_URL },
      ],
      [
        "a plain URL leaves the opt-out to the server",
        teamsJson,
        () => fireEvent.change(urlInput(), { target: { value: "https://example.com/fixed" } }),
        { url: "https://example.com/fixed" },
      ],
      [
        "a new URL keeps a type set over the API",
        apiTeams,
        () => fireEvent.change(urlInput(), { target: { value: "https://example.com/fixed" } }),
        { url: "https://example.com/fixed", webhook_type: "teams" },
      ],
      [
        "a new Teams URL leaves a type set over the API to the server",
        apiTeams,
        () => fireEvent.change(urlInput(), { target: { value: TEAMS_URL } }),
        { url: TEAMS_URL },
      ],
    ])("%s", async (_case, webhook, edit, expected) => {
      const onUpdate = renderEditor(webhook);

      edit();
      const [, data] = await saved(onUpdate);

      expect(data).toStrictEqual(expected);
    });

    it("closes once the change is saved", async () => {
      const onUpdate = renderEditor(stored);

      fireEvent.click(screen.getByRole("switch", { name: "Active" }));
      await saved(onUpdate);

      await waitFor(() => expect(screen.queryByRole("button", { name: "Save Changes" })).not.toBeInTheDocument());
      expect(toast.success).toHaveBeenCalledWith("Webhook updated");
    });

    it("shows the API error and stays open when saving fails", async () => {
      const onUpdate = renderEditor(
        stored,
        vi.fn().mockRejectedValue({ response: { data: { detail: "Plain HTTP is only allowed for loopback hosts" } } }),
      );

      fireEvent.change(urlInput(), { target: { value: "http://example.com/hook" } });
      await saved(onUpdate);

      await waitFor(() =>
        expect(toast.error).toHaveBeenCalledWith("Failed to update webhook", {
          description: "Plain HTTP is only allowed for loopback hosts",
        }),
      );
      expect(saveButton()).toBeInTheDocument();
    });

    it.each([
      ["a false update permission", false],
      ["an update permission the user lacks", "system:manage"],
    ])("offers no Edit for %s", (_case, updatePermission) => {
      render(
        <WebhookManager
          webhooks={[stored]}
          isLoading={false}
          onCreate={vi.fn()}
          onUpdate={vi.fn()}
          onDelete={vi.fn()}
          updatePermission={updatePermission}
        />,
      );

      expect(screen.queryByRole("button", { name: "Edit webhook" })).not.toBeInTheDocument();
    });
  });

  it("refreshes the webhook lists after a test, so the row shows the recorded answer", async () => {
    vi.mocked(webhookApi.test).mockResolvedValue({ success: true, status_code: 200, error: null });
    renderWith([slackHook]);
    const invalidate = vi.spyOn(queryClient, "invalidateQueries");

    fireEvent.click(screen.getByRole("button", { name: /Send test/i }));

    await waitFor(() => expect(invalidate).toHaveBeenCalledWith({ queryKey: ["webhooks"] }));
  });
});
