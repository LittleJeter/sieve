import { useEffect, useState } from "react";
import {
  addAssetControl,
  fetchAssets,
  removeAssetControl,
  updateAssetExposure,
} from "../api";
import type { AssetInventoryItem } from "../types";

interface Props {
  onChanged: () => void;
  notify: (msg: string, tone?: "ok" | "bad") => void;
}

export function AssetsPage({ onChanged, notify }: Props) {
  const [assets, setAssets] = useState<AssetInventoryItem[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState("");

  function reload() {
    fetchAssets()
      .then((r) => setAssets(r.assets))
      .catch((e) => setError(e instanceof Error ? e.message : "Could not load asset inventory."));
  }

  useEffect(() => {
    reload();
  }, []);

  async function changeExposure(
    asset: AssetInventoryItem,
    next: "internet_facing" | "internal" | "unknown"
  ) {
    setBusyId(asset.asset_id);
    try {
      await updateAssetExposure(asset.asset_id, next);
      reload();
      onChanged();
      notify(
        `Updated ${asset.hostname} exposure to ${next.replace("_", "-")}. SSVC tiers recalculated across the scan.`
      );
    } catch (e) {
      notify(e instanceof Error ? e.message : "Exposure update failed.", "bad");
    } finally {
      setBusyId(null);
    }
  }

  async function simulateWaf(asset: AssetInventoryItem) {
    setBusyId(asset.asset_id);
    const ruleId = `SIM-WAF-${asset.asset_id.slice(0, 8).toUpperCase()}`;
    const cves = asset.metrics.kev_cves.length
      ? asset.metrics.kev_cves
      : asset.metrics.priority_cves;
    try {
      await addAssetControl(asset.asset_id, {
        control_type: "waf_virtual_patch",
        rule_id: ruleId,
        description: `Simulated edge virtual patch blocking exploit payloads on ${asset.hostname}`,
        covered_cves: cves,
      });
      reload();
      onChanged();
      notify(
        `Applied ${ruleId} on ${asset.hostname}. Findings downgrade one tier (never deleted) with ${ruleId} cited as evidence.`
      );
    } catch (e) {
      notify(e instanceof Error ? e.message : "Could not apply virtual patch.", "bad");
    } finally {
      setBusyId(null);
    }
  }

  async function dropControl(asset: AssetInventoryItem, ruleId: string) {
    setBusyId(asset.asset_id);
    try {
      await removeAssetControl(asset.asset_id, ruleId);
      reload();
      onChanged();
      notify(
        `Removed ${ruleId} from ${asset.hostname}. Unprotected edge findings immediately re-escalate.`
      );
    } catch (e) {
      notify(e instanceof Error ? e.message : "Could not remove control.", "bad");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="page">
      <section className="panel" aria-labelledby="assets-page-title">
        <div className="section-head">
          <h2 id="assets-page-title">Asset exposure &amp; what-if virtual patch simulator</h2>
          <p>
            Every host records its network posture, regulated data tier, runtime-loaded packages, and verified compensating
            controls. Unclassified hosts default to internet-facing, and WAF virtual patches downgrade urgency one tier
            without hiding the underlying CVE.
          </p>
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
      </section>

      <div className="asset-grid">
        {assets.map((a) => {
          const isBusy = busyId === a.asset_id;
          const canSimulateWaf =
            a.effective_exposure === "internet_facing" &&
            a.compensating_controls.length === 0 &&
            (a.metrics.act_count > 0 || a.metrics.attend_count > 0);

          return (
            <article
              key={a.asset_id}
              className={`asset-card${a.exposure_assumed ? " is-unclassified" : ""}`}
            >
              <header className="asset-card-head">
                <div>
                  <p className="policy-id">
                    {a.asset_group} · {a.environment} · {a.owner_team}
                  </p>
                  <h3>{a.hostname}</h3>
                </div>
                <div className="chip-row">
                  {a.metrics.act_count > 0 && (
                    <span className="chip chip-kev">{a.metrics.act_count} Act</span>
                  )}
                  {a.metrics.attend_count > 0 && (
                    <span className="chip chip-ticket">{a.metrics.attend_count} Attend</span>
                  )}
                  <span className="chip">{a.metrics.total_findings} total</span>
                </div>
              </header>

              {a.exposure_assumed && (
                <p className="callout callout-warn">
                  <strong>Shadow / unclassified exposure:</strong> Treated as internet-facing (`SV-POL-006`) until an
                  analyst confirms its network placement below.
                </p>
              )}

              <dl className="asset-facts">
                <dt>Data &amp; criticality</dt>
                <dd>
                  <code>{a.data_classification}</code> · <code>{a.business_criticality}</code>
                </dd>
                <dt>Runtime vs. dormant</dt>
                <dd>
                  {a.metrics.runtime_findings} active in memory · {a.metrics.dormant_findings} dormant on disk (VEX{" "}
                  <code>code_not_reachable</code>)
                </dd>
                <dt>Loaded packages</dt>
                <dd>
                  {a.runtime_loaded_packages.length
                    ? a.runtime_loaded_packages.map((pkg) => (
                        <code key={pkg} className="inline-code pkg-chip">
                          {pkg}
                        </code>
                      ))
                    : "All packages assumed active"}
                </dd>
              </dl>

              <div className="asset-controls-box">
                <label className="exposure-picker">
                  <span>Network exposure posture</span>
                  <select
                    value={a.exposure}
                    disabled={isBusy}
                    onChange={(e) =>
                      changeExposure(
                        a,
                        e.target.value as "internet_facing" | "internal" | "unknown"
                      )
                    }
                  >
                    <option value="internet_facing">Internet-facing</option>
                    <option value="internal">Internal (private VPC)</option>
                    <option value="unknown">Unknown (fail-closed as internet-facing)</option>
                  </select>
                </label>

                {a.compensating_controls.length > 0 && (
                  <ul className="ctrl-list" aria-label="Verified compensating controls">
                    {a.compensating_controls.map((c) => (
                      <li key={c.rule_id}>
                        <div>
                          <strong>{c.rule_id}</strong>{" "}
                          <span className="muted">({c.control_type})</span>
                          <p className="muted">{c.description}</p>
                        </div>
                        <button
                          type="button"
                          className="btn-ghost"
                          disabled={isBusy}
                          onClick={() => dropControl(a, c.rule_id)}
                        >
                          Remove control
                        </button>
                      </li>
                    ))}
                  </ul>
                )}

                {canSimulateWaf && (
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={isBusy}
                    onClick={() => simulateWaf(a)}
                  >
                    + Simulate edge WAF virtual patch
                  </button>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
