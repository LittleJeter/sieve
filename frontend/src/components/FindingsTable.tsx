import { useMemo, useState } from "react";
import { fmtPct, plainTier, tierTone } from "../format";
import type { FindingTableRow } from "../types";

interface Props {
  rows: FindingTableRow[];
  totalCount: number;
  onSelect: (findingId: string) => void;
}

type SortKey = "tier" | "epss" | "cvss" | "sla";

const TIER_RANK: Record<string, number> = { Act: 4, Attend: 3, "Track*": 2, Track: 1 };

export function FindingsTable({ rows, totalCount, onSelect }: Props) {
  const [sortBy, setSortBy] = useState<SortKey>("tier");
  const [asc, setAsc] = useState(false);

  const sorted = useMemo(() => {
    const copy = [...rows];
    copy.sort((a, b) => {
      let cmp = 0;
      if (sortBy === "tier") {
        const ra = a.is_accepted ? 0 : TIER_RANK[a.ssvc_tier] ?? 0;
        const rb = b.is_accepted ? 0 : TIER_RANK[b.ssvc_tier] ?? 0;
        cmp = ra - rb || (a.epss_score ?? 0.25) - (b.epss_score ?? 0.25) || a.cvss_score - b.cvss_score;
      } else if (sortBy === "epss") {
        cmp = (a.epss_score ?? 0.25) - (b.epss_score ?? 0.25);
      } else if (sortBy === "cvss") {
        cmp = a.cvss_score - b.cvss_score;
      } else {
        // For SLA, fewer days remaining is more urgent
        cmp = b.days_remaining - a.days_remaining;
      }
      return asc ? cmp : -cmp;
    });
    return copy;
  }, [rows, sortBy, asc]);

  function toggleSort(next: SortKey) {
    if (sortBy === next) {
      setAsc((v) => !v);
    } else {
      setSortBy(next);
      setAsc(false);
    }
  }

  function sortIndicator(col: SortKey) {
    if (sortBy !== col) return "";
    return asc ? " ↑" : " ↓";
  }

  return (
    <section className="panel table-panel" aria-labelledby="findings-table-caption">
      <div
        tabIndex={0}
        role="region"
        aria-labelledby="findings-table-caption"
        className="table-wrapper"
      >
        <table className="findings-table">
          <caption id="findings-table-caption" className="visually-hidden">
            Individual prioritized CVE findings ({rows.length} of {totalCount} shown)
          </caption>
          <thead>
            <tr>
              <th scope="col">CVE &amp; Package</th>
              <th scope="col">
                <button type="button" className="th-sort" onClick={() => toggleSort("tier")}>
                  SSVC Tier{sortIndicator("tier")}
                </button>
              </th>
              <th scope="col">
                <button type="button" className="th-sort" onClick={() => toggleSort("epss")}>
                  EPSS 30d{sortIndicator("epss")}
                </button>
              </th>
              <th scope="col">
                <button type="button" className="th-sort" onClick={() => toggleSort("cvss")}>
                  CVSS{sortIndicator("cvss")}
                </button>
              </th>
              <th scope="col">Asset &amp; Exposure</th>
              <th scope="col">Owner Team</th>
              <th scope="col">
                <button type="button" className="th-sort" onClick={() => toggleSort("sla")}>
                  SLA Clock{sortIndicator("sla")}
                </button>
              </th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r) => {
              const tone = r.is_accepted ? "accepted" : tierTone(r.ssvc_tier);
              return (
                <tr key={r.id}>
                  <th scope="row">
                    <button type="button" className="row-cve-btn" onClick={() => onSelect(r.id)}>
                      {r.cve_id}
                    </button>
                    <span className="row-sub">
                      {r.package} {r.installed_version}
                      {r.fixed_version ? ` → ${r.fixed_version}` : ""}
                      {r.in_kev ? " · KEV" : ""}
                    </span>
                  </th>
                  <td>
                    <span className={`tier-pill tier-${tone}`}>
                      {r.is_accepted ? "Accepted" : plainTier(r.ssvc_tier)}
                    </span>
                  </td>
                  <td>
                    {r.epss_status === "epss_unscored" ? (
                      <span className="chip">Unscored (floor)</span>
                    ) : (
                      fmtPct(r.epss_score, 2)
                    )}
                  </td>
                  <td>{r.cvss_score.toFixed(1)}</td>
                  <td>
                    <span className="row-host">{r.hostname}</span>
                    <span className="row-sub">
                      {r.exposure_assumed
                        ? "Unknown → treated internet-facing"
                        : r.effective_exposure === "internet_facing"
                          ? "Internet-facing"
                          : "Internal"}
                      {r.runtime_loaded ? " · Runtime" : " · Dormant"}
                      {r.compensating_control_cited ? " · WAF/Ctrl" : ""}
                    </span>
                  </td>
                  <td>{r.owner_team}</td>
                  <td>
                    <span className={`due due-${r.sla_status}`}>{r.sla_label}</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {totalCount > rows.length && (
        <p className="hint table-foot">
          Showing top {rows.length} highest-priority findings out of {totalCount.toLocaleString()} matching the current filter.
        </p>
      )}
    </section>
  );
}
