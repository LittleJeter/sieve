export function fmtPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return "Unscored";
  const pct = value * 100;
  if (pct > 0 && pct < 0.1) return "<0.1%";
  return `${pct.toFixed(digits)}%`;
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

export function slaChipText(status: string, days: number): string {
  if (status === "overdue") return `Overdue ${Math.abs(days).toFixed(0)}d`;
  if (status === "accepted") return `Exception ends in ${Math.max(0, days).toFixed(0)}d`;
  return `${Math.max(0, days).toFixed(0)}d left`;
}

export function tierTone(tier: string): string {
  if (tier === "Act") return "act";
  if (tier === "Attend") return "attend";
  if (tier === "Accepted") return "accepted";
  return "track";
}

export function plainTier(tier: string): string {
  switch (tier) {
    case "Act":
      return "Act now";
    case "Attend":
      return "Attend soon";
    case "Track*":
      return "Track closely";
    case "Track":
      return "Track";
    default:
      return tier;
  }
}
