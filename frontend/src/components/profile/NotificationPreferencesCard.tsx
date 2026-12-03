import { useState } from 'react';
import { useUpdateMe } from '@/hooks/queries/use-users';
import { NotificationFilter, User } from '@/types/user';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { toast } from "sonner"
import { NotificationMatrix } from './NotificationMatrix';

interface NotificationPreferencesCardProps {
  readonly user: User | undefined;
  readonly availableChannels: string[] | undefined;
}

const ANY_SEVERITY = '__any__';
const SEVERITY_OPTIONS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
const EMPTY_FILTER: NotificationFilter = { min_severity: null, only_actionable: false, only_with_fix: false };

export function NotificationPreferencesCard({ user, availableChannels }: NotificationPreferencesCardProps) {
  const [prefs, setPrefs] = useState<Record<string, string[]>>(
    () => user?.notification_preferences || {}
  );
  const [filter, setFilter] = useState<NotificationFilter>(() => user?.notification_filter ?? EMPTY_FILTER);

  const updateMeMutation = useUpdateMe({ errorTitle: "Failed to save preferences" });

  const handleSave = () => {
    updateMeMutation.mutate(
      { notification_preferences: prefs, notification_filter: filter },
      { onSuccess: () => toast.success("Notification preferences saved") }
    );
  };

  if (!availableChannels?.length) {
    return null;
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Notification Preferences</CardTitle>
        <CardDescription>
          Choose how you want to be notified about project events. These are your default preferences and can be overridden per project.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <NotificationMatrix value={prefs} onChange={setPrefs} channels={availableChannels} />
        <div className="space-y-4 border-t pt-4">
          <div className="space-y-1">
            <h3 className="text-sm font-medium">Relevance</h3>
            <p className="text-xs text-muted-foreground">Narrow vulnerability alerts to the findings you care about.</p>
          </div>
          <div className="space-y-2 max-w-xs">
            <Label htmlFor="notification-min-severity">Minimum severity</Label>
            <Select
              value={filter.min_severity ?? ANY_SEVERITY}
              onValueChange={value => setFilter(prev => ({ ...prev, min_severity: value === ANY_SEVERITY ? null : value }))}
            >
              <SelectTrigger id="notification-min-severity">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ANY_SEVERITY}>Any severity</SelectItem>
                {SEVERITY_OPTIONS.map(severity => (
                  <SelectItem key={severity} value={severity}>
                    {severity.charAt(0) + severity.slice(1).toLowerCase()}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-start space-x-2">
            <Checkbox
              id="notification-only-actionable"
              checked={filter.only_actionable}
              onCheckedChange={checked => setFilter(prev => ({ ...prev, only_actionable: Boolean(checked) }))}
              className="mt-0.5"
            />
            <Label htmlFor="notification-only-actionable" className="text-xs font-normal text-muted-foreground">
              Only actionable findings (in CISA KEV or high EPSS, not ruled out by reachability).
            </Label>
          </div>
          <div className="flex items-start space-x-2">
            <Checkbox
              id="notification-only-with-fix"
              checked={filter.only_with_fix}
              onCheckedChange={checked => setFilter(prev => ({ ...prev, only_with_fix: Boolean(checked) }))}
              className="mt-0.5"
            />
            <Label htmlFor="notification-only-with-fix" className="text-xs font-normal text-muted-foreground">
              Only when a fix is available.
            </Label>
          </div>
        </div>
        <Button onClick={handleSave} disabled={updateMeMutation.isPending}>
          {updateMeMutation.isPending ? "Saving..." : "Save Preferences"}
        </Button>
      </CardContent>
    </Card>
  );
}
