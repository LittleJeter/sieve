import type { FunnelStage } from "../types";

interface Props {
  stages: FunnelStage[];
  selected: string;
  onSelect: (key: string) => void;
}

export function ReductionFunnel({ stages, selected, onSelect }: Props) {
  const max = Math.max(1, ...stages.map((s) => s.count));

  return (
    <section className="panel funnel-band" aria-labelledby="funnel-title">
      <div className="section-head">
        <h2 id="funnel-title">From scanner noise to a short fix list</h2>
        <p>Each step removes findings that can't realistically hurt you yet. Click a step to filter the chart and board.</p>
      </div>
      <ol className="funnel">
        {stages.map((s, i) => {
          const fill =
            s.count === 0 ? 0.03 : Math.max(0.08, Math.log10(s.count + 1) / Math.log10(max + 1));
          const pressed = selected === s.key;
          return (
            <li key={s.key} className={`funnel-stage${s.key === "act" ? " is-act" : ""}`}>
              <button type="button" aria-pressed={pressed} onClick={() => onSelect(s.key)}>
                <span className="stage-step">Step {i + 1}</span>
                <span className="stage-count">{s.count.toLocaleString()}</span>
                <span className="stage-label">{s.label}</span>
                <span className="stage-sub">{s.sublabel}</span>
                <span className="stage-meter" aria-hidden="true">
                  <span style={{ inlineSize: `${fill * 100}%` }} />
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
