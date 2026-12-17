import { useState } from "react";
import type { ComponentDeltaItem } from "@/types/scanDelta";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ChangeBadge } from "../shared/ChangeBadge";
import { DeltaError } from "../shared/DeltaError";
import { Pagination } from "@/components/ui/pagination";
import { DeltaSummaryCards } from "../shared/DeltaSummaryCards";
import { DeltaEmptyText, DeltaFilterBar, DeltaFilterGroup, DeltaLoadingRows } from "../shared/DeltaTableParts";
import { type DeltaTabProps, useDeltaTabQuery } from "../shared/useDeltaTabQuery";

const CHANGES = ["all", "added", "removed", "changed"] as const;
type ComponentChangeFilter = (typeof CHANGES)[number];

export function ComponentsDeltaTab(props: DeltaTabProps) {
  const [change, setChange] = useState<ComponentChangeFilter>("all");

  const { query, page, setPage } = useDeltaTabQuery({ ...props, category: "components", filters: { change } });
  const { data, isLoading, isError, isPlaceholderData } = query;
  const dimmed = isPlaceholderData ? "opacity-60" : undefined;

  if (isError) return <DeltaError category="components" />;

  return (
    <div className="space-y-3 text-sm">
      <DeltaSummaryCards category="components" totals={data?.totals} className={dimmed} />
      <DeltaFilterBar>
        <DeltaFilterGroup label="Change" options={CHANGES} isActive={(c) => change === c} onSelect={setChange} />
      </DeltaFilterBar>
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[110px]">Change</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>Version</TableHead>
              <TableHead>License</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody className={dimmed}>
            {(data?.items as ComponentDeltaItem[] | undefined)?.map((item, i) => (
              <TableRow key={`${item.change}-${item.name}-${i}`}>
                <TableCell><ChangeBadge change={item.change} /></TableCell>
                <TableCell>{item.name}</TableCell>
                <TableCell className="font-mono text-xs text-muted-foreground">
                  {item.change === "version_changed"
                    ? `${item.from_version} → ${item.to_version}`
                    : item.version ?? ""}
                </TableCell>
                <TableCell className="font-mono text-xs text-muted-foreground">
                  {(item.from_license ?? "") !== (item.to_license ?? "")
                    ? `${item.from_license ?? ""} → ${item.to_license ?? ""}`
                    : item.license ?? item.to_license ?? ""}
                </TableCell>
              </TableRow>
            ))}
            <DeltaLoadingRows isLoading={isLoading} columns={4} />
          </TableBody>
        </Table>
        <DeltaEmptyText isLoading={isLoading} rows={data?.items.length ?? 0} text="No component changes" />
      </div>
      <Pagination page={page} totalPages={data?.total_pages ?? 1} nextDisabled={isPlaceholderData} onChange={setPage} />
    </div>
  );
}
