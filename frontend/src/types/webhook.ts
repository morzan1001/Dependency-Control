export type WebhookType = "generic" | "teams" | "slack";

export interface Webhook {
  id: string;
  project_id?: string;
  team_id?: string;
  url: string;
  events: string[];
  is_active: boolean;
  only_actionable: boolean;
  min_severity: string | null;
  only_with_fix: boolean;
  created_at: string;
  last_triggered_at?: string;
  last_failure_at?: string;
  webhook_type?: WebhookType;
  secret_configured: boolean;
}

export interface WebhookCreate {
  url: string;
  events: string[];
  secret?: string;
  only_actionable?: boolean;
  min_severity?: string | null;
  only_with_fix?: boolean;
  webhook_type?: WebhookType;
}

// Only the sent fields change; a null secret removes the stored one.
export interface WebhookUpdate {
  url?: string;
  events?: string[];
  is_active?: boolean;
  only_actionable?: boolean;
  min_severity?: string | null;
  only_with_fix?: boolean;
  secret?: string | null;
  webhook_type?: WebhookType;
}

export interface WebhookTestResult {
  success: boolean;
  status_code: number | null;
  error: string | null;
}
