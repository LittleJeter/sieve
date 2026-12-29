import { useEffect, useState } from "react";
import { fetchDrift } from "../api";
import { plainTier } from "../format";
import type { ConsolePayload, DriftPayload } from "../types";

interface Props {
  scans: ConsolePayload["available_scans"];
  onSelect: (findingId: string) => void;
}

const STATES: Array<{ key: "regressed" | "new" | "fixed" | "persisting"; label: string; blurb: string }> = [
  { key: "regressed", label: "Regressed", blurb: "Was fixed before, came back (rollback or rebuild)." },
  { key: "new", label: "New", blurb: "First time any scanner reported it." },
  { key: "fixed", label: "Fixed", blurb: "The later scan no longer sees it. Only scans can close findings." },
  { key: "persisting", label: "Still open", blurb: "Reported in both scans." },
];

export function DriftPage({ scans, onSelect }: Props) {
  const [from, setFrom] = useState("quarter_close_scan");
  const [to, setTo] = useState("after_patch_tuesday");
  const [data, setData] = useState<DriftPayload | null>(null);
  const [filter, setFilter] = useState<string>("regressed");
  const [error, setError] = useState("");

  useEffect(() => {
    if (from === to) {
      setError("Pick two different scans to compare.");
      setData(null);
      return;
    }
    setError("");
    fetchDrift(from, to)
      .then(setData)
      .catch((e) => setError(e instanceof Error ? e.message : "Could not load drift."));
  }, [from, to]);

  const items = data ? data.items.filter((i) => i.drift_state === filter) : [];

  return (
    <div className="page">
      <section className="panel" aria-labelledby="drift-title">
        <div className="section-head">
          <h2 id="drift-title">What changed between two scans</h2>
          <p>Compare any two scans to see what got fixed, what's new, and what came back.</p>
        </div>
        <div className="drift-pickers">
          <label>
            Earlier scan
            <select value={from} onChange={(e) => setFrom(e.target.value)}>
              {scans.map((s) => (
                <option key={s.slug} value={s.slug}>{s.title}</option>
              ))}
            </select>
          </label>
          <label>
            Later scan
            <select value={to} onChange={(e) => setTo(e.target.value)}>
              {scans.map((s) => (
                <option key={s.slug} value={s.slug}>{s.title}</option>
              ))}
            </select>
          </label>
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
      </section>

      {data && (
        <>
          <div className="drift-tiles" role="group" aria-label="Filter by change type">
            {STATES.map((s) => (
              <button
                key={s.key}
                type="button"
                className={`drift-tile tile-${s.key}`}
                aria-pressed={filter === s.key}
                onClick={() => setFilter(s.key)}
              >
                <span className="tile-count">{data.summary[s.key].toLocaleString()}</span>
                <span className="tile-label">{s.label}</span>
                <span className="tile-blurb">{s.blurb}</span>
              </button>
            ))}
          </div>

          <section className="panel" aria-label={`${filter} findings`}>
            {items.length === 0 ? (
              <p className="muted">No findings in this group.</p>
            ) : (
              <ul className="drift-list">
                {items.slice(0, 60).map((i) => (
                  <li key={`${i.drift_state}-${i.id}`} className="drift-row">
                    <div>
                      <p className="drift-cve">
                        {i.cve_id} <span className="muted">· {i.package} {i.installed_version}</span>
                      </p>
                      <p className="muted">{i.hostname} · {plainTier(i.ssvc_tier)}{i.in_kev ? " · KEV" : ""}</p>
                    </div>
                    {i.drift_state !== "fixed" && (
                      <button type="button" className="btn-ghost" onClick={() => onSelect(i.id)}>
                        Details
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
