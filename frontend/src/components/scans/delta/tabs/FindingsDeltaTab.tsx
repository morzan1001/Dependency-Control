import { useState } from "react";
import type { FindingDeltaItem } from "@/types/scanDelta";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { SeverityBadge } from "@/components/findings/SeverityBadge";
import { FindingTypeBadge } from "@/components/findings/FindingTypeBadge";
import { FINDING_TYPE_LABELS } from "@/lib/constants";
import { formatDate, toggle } from "@/lib/utils";
import { ChangeBadge } from "../shared/ChangeBadge";
import { DeltaError } from "../shared/DeltaError";
import { Pagination } from "@/components/ui/pagination";
import { DeltaSummaryCards } from "../shared/DeltaSummaryCards";
import { DeltaWaivers } from "../DeltaComparability";
import { DeltaEmptyText, DeltaFilterBar, DeltaFilterGroup, DeltaLoadingRows } from "../shared/DeltaTableParts";
import { type DeltaTabProps, useDeltaTabQuery } from "../shared/useDeltaTabQuery";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const TYPES = ["vulnerability", "secret", "sast", "iac", "license", "malware", "eol"] as const;
const CHANGES = ["all", "added", "removed", "changed"] as const;
type FindingsChangeFilter = (typeof CHANGES)[number];

function ChangedDetail({ item }: { readonly item: FindingDeltaItem }) {
  return (
    <div className="flex flex-wrap gap-x-2 font-mono text-xs">
      {item.from_version !== item.to_version && <span>{`${item.from_version} → ${item.to_version}`}</span>}
      {item.added_cves.map((cve) => <span key={cve} className="text-red-600">{`+${cve}`}</span>)}
      {item.dropped_cves.map((cve) => <span key={cve} className="text-green-600">{`−${cve}`}</span>)}
    </div>
  );
}

export function FindingsDeltaTab(props: DeltaTabProps) {
  const [severity, setSeverity] = useState<string[]>([]);
  const [types, setTypes] = useState<string[]>([]);
  const [change, setChange] = useState<FindingsChangeFilter>("all");

  const { query, page, setPage } = useDeltaTabQuery({
    ...props,
    category: "findings",
    filters: {
      change,
      severity: severity.length ? severity : undefined,
      findingType: types.length ? types : undefined,
    },
  });
  const { data, isLoading, isError, isPlaceholderData } = query;
  const dimmed = isPlaceholderData ? "opacity-60" : undefined;

  if (isError) return <DeltaError category="findings" />;

  return (
    <div className="space-y-3 text-sm">
      <DeltaSummaryCards category="findings" totals={data?.totals} className={dimmed} />
      <DeltaFilterBar>
        <DeltaFilterGroup label="Severity" options={SEVERITIES} isActive={(s) => severity.includes(s)}
          onSelect={(s) => setSeverity(toggle(severity, s))} />
        <DeltaFilterGroup label="Type" options={TYPES} isActive={(t) => types.includes(t)}
          onSelect={(t) => setTypes(toggle(types, t))} labelOf={(t) => FINDING_TYPE_LABELS[t]} />
        <DeltaFilterGroup label="Change" options={CHANGES} isActive={(c) => change === c} onSelect={setChange} />
      </DeltaFilterBar>
      <DeltaWaivers delta={data} className={dimmed} />
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[110px]">Change</TableHead>
              <TableHead className="w-[110px]">Severity</TableHead>
              <TableHead className="w-[160px]">Type</TableHead>
              <TableHead>Title</TableHead>
              <TableHead>Component</TableHead>
              <TableHead className="w-[120px]">First seen</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody className={dimmed}>
            {(data?.items as FindingDeltaItem[] | undefined)?.map((item, i) => (
              <TableRow key={`${item.change}-${item.finding_id}-${i}`}>
                <TableCell><ChangeBadge change={item.change} /></TableCell>
                <TableCell><SeverityBadge severity={item.severity} /></TableCell>
                <TableCell><FindingTypeBadge type={item.finding_type} /></TableCell>
                <TableCell>{item.title}</TableCell>
                <TableCell className="text-muted-foreground">
                  {item.component ?? ""}
                  {item.change === "changed" && <ChangedDetail item={item} />}
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {item.first_seen ? formatDate(item.first_seen) : ""}
                </TableCell>
              </TableRow>
            ))}
            <DeltaLoadingRows isLoading={isLoading} columns={6} />
          </TableBody>
        </Table>
        <DeltaEmptyText isLoading={isLoading} rows={data?.items.length ?? 0} text="No findings changes" />
      </div>
      <Pagination page={page} totalPages={data?.total_pages ?? 1} nextDisabled={isPlaceholderData} onChange={setPage} />
    </div>
  );
}
