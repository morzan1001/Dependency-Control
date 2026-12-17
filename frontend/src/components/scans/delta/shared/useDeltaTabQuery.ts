import { useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getScanDelta, type GetScanDeltaArgs } from "@/api/scanDelta";
import type { DeltaCategory } from "@/types/scanDelta";

export interface DeltaTabProps {
  readonly projectId: string;
  readonly fromScanId: string;
  readonly toScanId: string;
}

interface DeltaQueryArgs extends DeltaTabProps {
  category: DeltaCategory;
  filters: Omit<GetScanDeltaArgs, "projectId" | "fromScanId" | "toScanId" | "category" | "page" | "pageSize">;
}

const PAGE_SIZE = 50;
// A comparison moves only when a scan finishes or a waiver changes, and both invalidate these keys.
const STALE_MS = 5 * 60 * 1000;

export const deltaQuery = ({ category, projectId, fromScanId, toScanId, filters }: DeltaQueryArgs, page = 1) => ({
  queryKey: ["scan-delta", category, projectId, fromScanId, toScanId, page, filters],
  queryFn: () => getScanDelta({ projectId, fromScanId, toScanId, category, page, pageSize: PAGE_SIZE, ...filters }),
  staleTime: STALE_MS,
});

export function useDeltaTabQuery(args: DeltaQueryArgs) {
  const [page, setPage] = useState(1);
  const filterKey = JSON.stringify(args.filters);
  const [pageFilterKey, setPageFilterKey] = useState(filterKey);
  if (pageFilterKey !== filterKey) {
    setPageFilterKey(filterKey);
    setPage(1);
  }

  const query = useQuery({ ...deltaQuery(args, page), placeholderData: keepPreviousData });
  return { query, page, setPage };
}
