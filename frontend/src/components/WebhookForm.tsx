import { useState } from "react"
import { Webhook, WebhookCreate, WebhookType, WebhookUpdate } from "@/types/webhook"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Checkbox } from "@/components/ui/checkbox"
import { Switch } from "@/components/ui/switch"
import { VulnerabilityAlertFilter } from "@/components/filters/VulnerabilityAlertFilter"
import type { NotificationFilter } from "@/types/user"
import { SecretInput } from "@/components/settings/SecretInput"
import { toast } from "sonner"
import { getErrorMessage, toggle } from "@/lib/utils"
import { EMPTY_NOTIFICATION_FILTER, WEBHOOK_EVENTS } from "@/lib/constants"

// Mirrors the server's detection, which decides the type when the request names none.
function detectWebhookType(url: string): WebhookType {
  let host: string;
  let path: string;
  try {
    const parsed = new URL(url);
    host = parsed.hostname.toLowerCase();
    path = parsed.pathname;
  } catch {
    return "generic";
  }
  if (host === "hooks.slack.com" && path.startsWith("/services/")) return "slack";
  if (host === "webhook.office.com" || host.endsWith(".webhook.office.com")) return "teams";
  if ((host === "logic.azure.com" || host.endsWith(".logic.azure.com")) && path.includes("/workflows/")) return "teams";
  if ((host === "api.powerplatform.com" || host.endsWith(".api.powerplatform.com")) && path.includes("/workflows/")) return "teams";
  return "generic";
}

interface WebhookFormState {
  url: string
  events: string[]
  secret: string | null
  sendJson: boolean
  isActive: boolean
  alertFilter: NotificationFilter
}

const CREATE_LABELS = { title: "Add Webhook", description: "Create a new webhook to receive event notifications.", submit: "Create Webhook", pending: "Creating..." }
const EDIT_LABELS = { title: "Edit Webhook", description: "Update webhook details.", submit: "Save Changes", pending: "Saving..." }

const EMPTY_FORM: WebhookFormState = {
  url: "",
  events: [],
  secret: "",
  sendJson: false,
  isActive: true,
  alertFilter: EMPTY_NOTIFICATION_FILTER,
}

function sendsJsonToTeams(webhook: Webhook): boolean {
  return detectWebhookType(webhook.url) === "teams" && webhook.webhook_type === "generic"
}

function formFor(webhook: Webhook): WebhookFormState {
  return {
    ...EMPTY_FORM,
    url: webhook.url,
    events: webhook.events,
    sendJson: sendsJsonToTeams(webhook),
    isActive: webhook.is_active,
    alertFilter: {
      min_severity: webhook.min_severity ?? null,
      only_actionable: webhook.only_actionable,
      only_with_fix: webhook.only_with_fix,
    },
  }
}

function createPayload(form: WebhookFormState): WebhookCreate {
  return {
    url: form.url,
    events: form.events,
    ...(form.secret ? { secret: form.secret } : {}),
    ...(form.alertFilter.only_actionable ? { only_actionable: true } : {}),
    ...(form.alertFilter.min_severity ? { min_severity: form.alertFilter.min_severity } : {}),
    ...(form.alertFilter.only_with_fix ? { only_with_fix: true } : {}),
    // The JSON opt-out exists for Teams URLs only; a value left from an edited-away Teams URL must not stick.
    ...(form.sendJson && detectWebhookType(form.url) === "teams" ? { webhook_type: "generic" as const } : {}),
  }
}

function changedFields(webhook: Webhook, form: WebhookFormState): WebhookUpdate {
  const changes: WebhookUpdate = {}
  const urlChanged = form.url !== webhook.url
  if (urlChanged) changes.url = form.url
  if (form.events.length !== webhook.events.length || form.events.some(e => !webhook.events.includes(e))) {
    changes.events = form.events
  }
  if (form.secret !== "") changes.secret = form.secret
  if (form.isActive !== webhook.is_active) changes.is_active = form.isActive
  const { alertFilter } = form
  if (alertFilter.only_actionable !== webhook.only_actionable) changes.only_actionable = alertFilter.only_actionable
  if (alertFilter.min_severity !== (webhook.min_severity ?? null)) changes.min_severity = alertFilter.min_severity
  if (alertFilter.only_with_fix !== webhook.only_with_fix) changes.only_with_fix = alertFilter.only_with_fix
  // The server detects the type of a new URL sent without one, so only the Teams opt-out and a type set over the API need naming.
  const mustNameType = urlChanged ? form.sendJson : form.sendJson !== sendsJsonToTeams(webhook)
  const newType = detectWebhookType(form.url)
  const storedType = webhook.webhook_type ?? "generic"
  const typeSetOverApi = storedType !== "generic" && storedType !== detectWebhookType(webhook.url)
  if (mustNameType && newType === "teams") {
    changes.webhook_type = form.sendJson ? "generic" : "teams"
  } else if (urlChanged && typeSetOverApi && newType === "generic") {
    changes.webhook_type = storedType
  }
  return changes
}

type WebhookFormProps = { readonly onSaved: () => void } & (
  | { readonly webhook?: undefined; readonly onCreate: (data: WebhookCreate) => Promise<unknown> }
  | { readonly webhook: Webhook; readonly onUpdate: (data: WebhookUpdate) => Promise<unknown> }
)

// Owns the DialogContent rather than living inside it, so a create draft survives closing the dialog.
export function WebhookForm(props: WebhookFormProps) {
  const { webhook, onSaved } = props
  const [form, setForm] = useState<WebhookFormState>(() => (webhook ? formFor(webhook) : EMPTY_FORM))
  const [saving, setSaving] = useState(false)
  const patchForm = (patch: Partial<WebhookFormState>) => setForm(prev => ({ ...prev, ...patch }))
  const isTeamsUrl = detectWebhookType(form.url) === "teams"
  const labels = webhook ? EDIT_LABELS : CREATE_LABELS

  const handleSubmit = async () => {
    setSaving(true)
    try {
      if (props.webhook) {
        const changes = changedFields(props.webhook, form)
        if (Object.keys(changes).length > 0) await props.onUpdate(changes)
        toast.success("Webhook updated")
      } else {
        await props.onCreate(createPayload(form))
        setForm(EMPTY_FORM)
        toast.success("Webhook created")
      }
      onSaved()
    } catch (error) {
      toast.error(webhook ? "Failed to update webhook" : "Failed to create webhook", {
        description: getErrorMessage(error),
      })
    } finally {
      setSaving(false)
    }
  }

  return (
    <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col">
      <DialogHeader>
        <DialogTitle>{labels.title}</DialogTitle>
        <DialogDescription>{labels.description}</DialogDescription>
      </DialogHeader>
      <div className="-mx-1 min-h-0 flex-1 space-y-4 overflow-y-auto px-1">
        {webhook && (
          <div className="flex items-center justify-between">
            <div className="grid gap-0.5 leading-tight">
              <Label htmlFor="webhook-active">Active</Label>
              <span className="text-xs text-muted-foreground">A paused webhook receives no deliveries.</span>
            </div>
            <Switch id="webhook-active" checked={form.isActive} onCheckedChange={isActive => patchForm({ isActive })} />
          </div>
        )}
        <div className="space-y-2">
          <Label htmlFor="webhook-url">URL</Label>
          <Input
            id="webhook-url"
            value={form.url}
            onChange={e => patchForm({ url: e.target.value })}
            placeholder="https://example.com/webhook"
          />
          {isTeamsUrl && (
            <div className="flex items-start space-x-2">
              <Checkbox
                id="webhook-send-json"
                checked={form.sendJson}
                onCheckedChange={sendJson => patchForm({ sendJson })}
                className="mt-0.5"
              />
              <Label htmlFor="webhook-send-json" className="text-xs font-normal text-muted-foreground">
                Detected as a Microsoft Teams workflow URL, so payloads are sent as Adaptive Cards. Tick to
                send the event JSON instead, e.g. for a plain Logic App or Power Automate flow.
              </Label>
            </div>
          )}
        </div>
        <div className="space-y-2">
          <Label htmlFor="webhook-secret">Secret (Optional)</Label>
          <SecretInput
            id="webhook-secret"
            value={form.secret}
            configured={webhook?.secret_configured ?? false}
            onChange={secret => patchForm({ secret })}
          />
        </div>
        <div className="space-y-2">
          <Label id="webhook-events-label">Events</Label>
          <div role="group" aria-labelledby="webhook-events-label" className="space-y-2 max-h-64 overflow-y-auto pr-1">
            {WEBHOOK_EVENTS.map(event => (
              <div key={event.id} className="flex items-start space-x-2">
                <Checkbox
                  id={event.id}
                  checked={form.events.includes(event.id)}
                  onCheckedChange={() => setForm(prev => ({ ...prev, events: toggle(prev.events, event.id) }))}
                  className="mt-1"
                />
                <div className="grid gap-0.5 leading-tight">
                  <Label htmlFor={event.id} className="font-medium">
                    {event.label}
                  </Label>
                  <span className="text-xs text-muted-foreground">
                    {event.description}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
        <VulnerabilityAlertFilter
          idPrefix="webhook"
          value={form.alertFilter}
          onChange={alertFilter => patchForm({ alertFilter })}
        />
      </div>
      <DialogFooter>
        <DialogClose asChild>
          <Button type="button" variant="outline">Cancel</Button>
        </DialogClose>
        <Button onClick={handleSubmit} disabled={saving || !form.url || form.events.length === 0}>
          {saving ? labels.pending : labels.submit}
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}
