import { useMemo, useState } from "react";
import { fmtPct, plainTier, tierTone } from "../format";
import type { ScatterPoint, SpotlightContrast } from "../types";
import { Rich } from "./Rich";

interface Props {
  points: ScatterPoint[];
  spotlights: SpotlightContrast[];
  onSelect: (findingId: string) => void;
}

const W = 640;
const H = 320;
const M = { l: 52, r: 16, t: 14, b: 42 };

const xOf = (cvss: number) => M.l + (Math.min(Math.max(cvss, 0), 10) / 10) * (W - M.l - M.r);
const yOf = (epss: number) => M.t + (1 - Math.sqrt(Math.min(Math.max(epss, 0), 1))) * (H - M.t - M.b);

function jitter(id: string): number {
  let h = 0;
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) | 0;
  return (Math.abs(h) % 1000) / 1000 - 0.5;
}

const TIER_ORDER: Record<string, number> = { Track: 0, "Track*": 1, Attend: 2, Act: 3 };

export function RiskScatter({ points, spotlights, onSelect }: Props) {
  const [hover, setHover] = useState<ScatterPoint | null>(null);

  const ordered = useMemo(
    () => [...points].sort((a, b) => (TIER_ORDER[a.ssvc_tier] ?? 0) - (TIER_ORDER[b.ssvc_tier] ?? 0)),
    [points]
  );

  const zoneX = xOf(7);
  const zoneY = yOf(0.1);
  const epssTicks = [0, 0.01, 0.1, 0.5, 1];

  return (
    <section className="panel scatter-panel" aria-labelledby="scatter-title">
      <div className="section-head">
        <h2 id="scatter-title">Severity vs. likelihood of attack</h2>
        <p>
          A CVSS 9.8 nobody is exploiting can matter less than a 7.5 that attackers are already using. Compare three real
          examples from this scan in one click:
        </p>
      </div>

      {spotlights.length > 0 && (
        <div className="spotlight-row" role="group" aria-label="One-click SSVC triage contrasts">
          {spotlights.map((s) => (
            <button
              key={s.finding_id}
              type="button"
              className={`spotlight-pill spot-${tierTone(s.tier)}`}
              onClick={() => onSelect(s.finding_id)}
            >
              <span className="spot-tag">{s.tag}</span>
              <span className="spot-label">{s.label}</span>
            </button>
          ))}
        </div>
      )}

      <div className="scatter-frame">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          role="group"
          aria-label={`Risk scatter of ${points.length} findings. CVSS severity on the horizontal axis, EPSS exploit probability on the vertical axis.`}
        >
          <rect
            className="fix-zone"
            x={zoneX}
            y={M.t}
            width={W - M.r - zoneX}
            height={zoneY - M.t}
            rx="6"
          />

          {epssTicks.map((t) => (
            <g key={t}>
              <line className="grid-line" x1={M.l} x2={W - M.r} y1={yOf(t)} y2={yOf(t)} />
              <text className="axis-tick" x={M.l - 8} y={yOf(t) + 4} textAnchor="end">
                {t === 0 ? "0%" : `${t * 100}%`}
              </text>
            </g>
          ))}
          {[0, 2, 4, 6, 8, 10].map((t) => (
            <text key={t} className="axis-tick" x={xOf(t)} y={H - M.b + 18} textAnchor="middle">
              {t}
            </text>
          ))}
          <text className="axis-title" x={(M.l + W - M.r) / 2} y={H - 6} textAnchor="middle">
            CVSS severity →
          </text>
          <text className="axis-title" transform={`translate(14 ${(M.t + H - M.b) / 2}) rotate(-90)`} textAnchor="middle">
            EPSS exploit odds →
          </text>

          {ordered.map((p) => {
            const cx = xOf(p.cvss_score) + jitter(p.id) * 10;
            const cy = yOf(p.epss_plot_y) + jitter(p.id + "y") * 8;
            const tone = p.is_accepted ? "accepted" : tierTone(p.ssvc_tier);
            const filled = p.effective_exposure === "internet_facing";
            const label = `${p.cve_id} on ${p.hostname}: ${plainTier(p.ssvc_tier)}. CVSS ${p.cvss_score}, EPSS ${fmtPct(p.epss_score)}${p.in_kev ? ", on CISA KEV" : ""}.`;
            return (
              <g
                key={p.id}
                className={`dot dot-${tone}${filled ? " is-filled" : ""}${p.epss_status === "epss_unscored" ? " is-unscored" : ""}`}
                tabIndex={0}
                role="button"
                aria-label={label}
                onMouseEnter={() => setHover(p)}
                onFocus={() => setHover(p)}
                onClick={() => onSelect(p.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(p.id);
                  }
                }}
              >
                {p.in_kev && <circle className="kev-ring" cx={cx} cy={cy} r={8.5} />}
                <circle className="dot-core" cx={cx} cy={cy} r={p.ssvc_tier === "Act" ? 5.5 : 4.2} />
              </g>
            );
          })}

          <text className="zone-label" x={zoneX + 8} y={zoneY - 8}>
            Fix first
          </text>
        </svg>
      </div>

      <p className="scatter-caption" aria-live="polite">
        {hover ? (
          <>
            <strong>{hover.cve_id}</strong> · {hover.package} on {hover.hostname} — <Rich text={hover.why_summary} />
          </>
        ) : (
          "Point at or tab to a dot to see why it landed where it did. Click it for the full decision."
        )}
      </p>

      <ul className="legend" aria-label="Chart legend">
        <li><span className="swatch swatch-act" /> Act</li>
        <li><span className="swatch swatch-attend" /> Attend</li>
        <li><span className="swatch swatch-track" /> Track</li>
        <li><span className="swatch swatch-ring" /> Ring = on CISA KEV</li>
        <li><span className="swatch swatch-hollow" /> Hollow = internal only</li>
        <li><span className="swatch swatch-dashed" /> Dashed = no EPSS score yet</li>
      </ul>
    </section>
  );
}
