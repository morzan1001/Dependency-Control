import { useQuery } from "@tanstack/react-query";
import { ShieldOff } from "lucide-react";
import { scanApi } from "@/api/scans";
import { filterQueryParams, type FindingsFilterProps } from "@/lib/scan-filters";
import { FindingsTable } from "./FindingsTable";
import { ScanContext } from "./details/SastDetailsView";

interface WaivedFindingsSectionProps extends FindingsFilterProps {
    scanId: string;
    projectId: string;
    category?: string;
    scanContext?: ScanContext;
    /** Top offset (px) for the inner table's sticky header. */
    stickyHeaderTop?: number;
}

export function WaivedFindingsSection({
    scanId,
    projectId,
    category,
    scanContext,
    stickyHeaderTop,
    ...filters
}: Readonly<WaivedFindingsSectionProps>) {
    // Cheap probe (limit=1) to learn whether any waived finding matches the active filter.
    const { data: probe } = useQuery({
        queryKey: ['waived-findings-probe', scanId, category, filters],
        queryFn: () =>
            scanApi.getFindings(scanId, {
                skip: 0,
                limit: 1,
                category,
                ...filterQueryParams(filters),
                waived: true,
            }),
    });

    const total = probe?.total ?? 0;
    if (total === 0) return null;

    return (
        <section className="mt-8 opacity-70">
            <header className="mb-2 flex items-center gap-2 text-sm text-muted-foreground">
                <ShieldOff className="h-4 w-4" aria-hidden />
                <h3 className="font-medium">Waived findings</h3>
                <span className="rounded bg-muted px-1.5 py-0.5 text-xs">{total}</span>
                <span className="text-xs">— excluded from statistics</span>
            </header>
            <div className="rounded-md border bg-muted/30">
                <FindingsTable
                    scanId={scanId}
                    projectId={projectId}
                    category={category}
                    scanContext={scanContext}
                    stickyHeaderTop={stickyHeaderTop}
                    waivedFilter="waived"
                    {...filters}
                />
            </div>
        </section>
    );
}
