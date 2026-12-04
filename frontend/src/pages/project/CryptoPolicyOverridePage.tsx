import { useState, type ReactNode } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ChevronDown, ChevronUp, Info } from "lucide-react";
import {
  putProjectPolicy, deleteProjectPolicy, getEffectivePolicy,
} from "@/api/cryptoPolicy";
import { CryptoPolicyEditor } from "@/components/crypto/CryptoPolicyEditor";
import { PolicyAuditTimeline } from "@/components/audit/PolicyAuditTimeline";
import { ManagedGlobally } from "@/components/project/RetentionRescanFields";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import type { CryptoRule } from "@/types/cryptoPolicy";

interface Props {
  readonly projectId: string;
  readonly canEdit: boolean;
}

export function CryptoPolicyOverridePage({ projectId, canEdit }: Props) {
  const qc = useQueryClient();
  const effective = useQuery({
    queryKey: ["crypto-policy", "effective", projectId],
    queryFn: () => getEffectivePolicy(projectId),
  });

  const save = useMutation({
    mutationFn: (rules: CryptoRule[]) => putProjectPolicy(projectId, rules),
    onSuccess: () => {
      toast.success("Override saved");
      qc.invalidateQueries({ queryKey: ["crypto-policy"] });
    },
    meta: { errorTitle: "Failed to save override" },
  });

  const reset = useMutation({
    mutationFn: () => deleteProjectPolicy(projectId),
    onSuccess: () => {
      toast.success("Override removed");
      qc.invalidateQueries({ queryKey: ["crypto-policy"] });
    },
    meta: { errorTitle: "Failed to remove override" },
  });

  if (effective.isLoading) return <div>Loading…</div>;
  if (effective.isError || !effective.data) {
    return <div className="p-6 text-destructive">Failed to load crypto policy.</div>;
  }

  const lockedByAdmin = effective.data.override_locked;
  const editable = canEdit && !lockedByAdmin;
  const hasOverride = (effective.data.override_version ?? 0) > 0;

  let overrideStatus: string;
  if (!effective.data.override_version) {
    overrideStatus = "no override active";
  } else if (lockedByAdmin) {
    overrideStatus = `override version ${effective.data.override_version} stored but ignored`;
  } else {
    overrideStatus = `override version ${effective.data.override_version}`;
  }

  const rulesAndHistory = (
    <>
      <CryptoPolicyEditor
        subtitle={editable
          ? "Every rule that applies when scanning this project. Edit a system rule to override it; revert or remove to drop the override."
          : "Every rule that applies when scanning this project."}
        initialRules={effective.data.rules}
        systemRules={effective.data.system_rules}
        readOnly={!editable}
        onSave={async (rules) => { await save.mutateAsync(rules); }}
        onResetOverride={
          editable && hasOverride
            ? () => reset.mutate()
            : undefined
        }
      />

      {!canEdit && !lockedByAdmin && (
        <div className="flex items-center gap-2 p-3 text-sm text-blue-800 bg-blue-50 border border-blue-200 rounded-lg dark:bg-blue-950/50 dark:text-blue-200 dark:border-blue-900">
          <Info className="h-4 w-4 shrink-0" />
          <p>You need project admin rights to edit overrides.</p>
        </div>
      )}

      <PolicyAuditTimeline
        policyScope="project"
        projectId={projectId}
        canRevert={editable}
      />
    </>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle>Cryptographic Policy</CardTitle>
        <CardDescription>
          System version {effective.data.system_version} · {overrideStatus} · {effective.data.rules.length}{" "}
          rule{effective.data.rules.length === 1 ? "" : "s"} applied
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {lockedByAdmin
          ? <ManagedGloballyRules hasOverride={hasOverride}>{rulesAndHistory}</ManagedGloballyRules>
          : rulesAndHistory}
      </CardContent>
    </Card>
  );
}

function ManagedGloballyRules({ hasOverride, children }: Readonly<{ hasOverride: boolean; children: ReactNode }>) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <ManagedGlobally>
        {`The system policy applies to every project; project overrides are disabled.${
          hasOverride ? " Saved override rules are kept and re-apply automatically if global enforcement is disabled." : ""
        }`}
      </ManagedGlobally>
      <Collapsible open={open} onOpenChange={setOpen}>
        <CollapsibleTrigger asChild>
          <Button variant="ghost" size="sm" className="w-full justify-between">
            <span className="text-sm">{open ? "Hide" : "Show"} rules and audit history</span>
            {open ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-6 pt-4">{children}</CollapsibleContent>
      </Collapsible>
    </>
  );
}
