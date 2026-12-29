import { useEffect, useState } from "react";
import { fetchPolicies, togglePolicy } from "../api";
import { plainTier } from "../format";
import type { PolicyItem } from "../types";
import { Rich } from "../components/Rich";

interface Props {
  notify: (msg: string, tone?: "ok" | "bad") => void;
}

export function PoliciesPage({ notify }: Props) {
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    fetchPolicies()
      .then((r) => setPolicies(r.policies))
      .catch((e) => setError(e instanceof Error ? e.message : "Could not load policies."));
  }, []);

  async function toggle(p: PolicyItem) {
    try {
      const res = await togglePolicy(p.id, !p.enabled);
      setPolicies((list) => list.map((x) => (x.id === p.id ? { ...x, enabled: res.enabled } : x)));
      notify(`${p.id} ${res.enabled ? "enabled" : "disabled"}. Applies to the next scan you ingest.`);
    } catch (e) {
      notify(e instanceof Error ? e.message : "Toggle failed.", "bad");
    }
  }

  return (
    <div className="page">
      <section className="panel" aria-labelledby="pol-title">
        <div className="section-head">
          <h2 id="pol-title">Prioritization policies</h2>
          <p>
            Ten rules written as YAML and tested with a matching and a non-matching example each. They label findings so
            you can see which rule fired. Scoring itself comes from the SSVC decision tree.
          </p>
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
      </section>
      <div className="policy-grid">
        {policies.map((p) => (
          <article key={p.id} className={`policy-card${p.enabled ? "" : " is-off"}`}>
            <header>
              <p className="policy-id">{p.id} · {p.mitre_technique}</p>
              <h3>{p.name}</h3>
            </header>
            <p><Rich text={p.description} /></p>
            <ul className="chip-row">
              <li className="chip">{plainTier(p.ssvc_outcome)} · {p.sla_days}d</li>
              <li className="chip">{p.active_scan_matches} matches in current scan</li>
            </ul>
            <details>
              <summary>YAML and Sigma export</summary>
              <pre className="cli"><code>{p.raw_yaml}</code></pre>
              <pre className="cli"><code>{p.sigma_yaml}</code></pre>
            </details>
            <footer>
              <label className="switch">
                <input type="checkbox" checked={p.enabled} onChange={() => toggle(p)} />
                <span>{p.enabled ? "Enabled" : "Disabled"}</span>
              </label>
            </footer>
          </article>
        ))}
      </div>
    </div>
  );
}
