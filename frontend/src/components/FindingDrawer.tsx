import { useEffect, useRef, useState } from "react";
import { createException, fetchFindingDetail, markFixGroupTicket } from "../api";
import { fmtDate, fmtPct, plainTier, tierTone } from "../format";
import type { FindingDetail } from "../types";
import { Rich } from "./Rich";

interface Props {
  findingId: string | null;
  onClose: () => void;
  onChanged: () => void;
  notify: (msg: string, tone?: "ok" | "bad") => void;
}

export function FindingDrawer({ findingId, onClose, onChanged, notify }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [error, setError] = useState("");
  const [ticketKey, setTicketKey] = useState("");
  const [justification, setJustification] = useState("");
  const [control, setControl] = useState("");
  const [days, setDays] = useState(30);
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (findingId && !dlg.open) dlg.showModal();
    if (!findingId && dlg.open) dlg.close();
  }, [findingId]);

  useEffect(() => {
    if (!findingId) return;
    let cancelled = false;
    setDetail(null);
    setError("");
    setFormError("");
    setTicketKey("");
    setJustification("");
    setControl("");
    setDays(30);
    fetchFindingDetail(findingId)
      .then((d) => !cancelled && setDetail(d))
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : "Could not load finding."));
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  async function saveTicket(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    try {
      const res = await markFixGroupTicket(detail.fix_group_id, ticketKey.trim());
      notify(res.note);
      onChanged();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Could not save ticket.", "bad");
    }
  }

  async function submitException(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    setSubmitting(true);
    setFormError("");
    try {
      await createException({
        finding_id: detail.id,
        justification: justification.trim(),
        compensating_note: control.trim(),
        expires_in_days: days,
      });
      notify("Exception requested. A different person must approve it.");
      onChanged();
      onClose();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Request failed.");
    } finally {
      setSubmitting(false);
    }
  }

  const tone = detail ? (detail.is_accepted ? "accepted" : tierTone(detail.ssvc_tier)) : "track";

  return (
    <dialog
      ref={ref}
      className="drawer"
      aria-labelledby="drawer-title"
      onClose={onClose}
      onClick={(e) => {
        if (e.target === ref.current) ref.current?.close();
      }}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      <div className="drawer-inner">
        <header className="drawer-head">
          <h1 id="drawer-title">{detail ? `${detail.cve_id}` : "Finding details"}</h1>
          <button type="button" className="btn-ghost" aria-label="Close details" autoFocus onClick={() => ref.current?.close()}>
            Close
          </button>
        </header>

        {error && <p className="form-error" role="alert">{error}</p>}
        {!detail && !error && <p className="muted">Loading…</p>}

        {detail && (
          <>
            <div className={`verdict verdict-${tone}`}>
              <span className="verdict-tier">{detail.is_accepted ? "Accepted risk" : plainTier(detail.ssvc_tier)}</span>
              <p className="verdict-why"><Rich text={detail.why_summary} /></p>
              <p className="verdict-meta">
                {detail.package} {detail.installed_version}
                {detail.fixed_version ? ` → ${detail.fixed_version}` : ""} on {detail.hostname} · {detail.owner_team}
              </p>
            </div>

            <section className="drawer-section" aria-labelledby="path-title">
              <h2 id="path-title">How Sieve decided</h2>
              <ol className="ssvc-path">
                {detail.decision_path.map((s) => (
                  <li key={s.step}>
                    <span className="ssvc-step">{s.step}</span>
                    <span className="ssvc-value">{s.value}</span>
                    <span className="ssvc-detail"><Rich text={s.detail} /></span>
                  </li>
                ))}
              </ol>
              {detail.base_ssvc_tier !== detail.ssvc_tier && (
                <p className="callout">
                  Without the compensating control this would be <strong>{plainTier(detail.base_ssvc_tier)}</strong>. The
                  control lowers urgency but the finding stays open until a scan stops seeing it.
                </p>
              )}
            </section>

            <section className="drawer-section" aria-labelledby="playbook-title">
              <h2 id="playbook-title">What to do</h2>
              <p className="playbook-head"><Rich text={detail.analyst_playbook.headline} /></p>
              <ol className="playbook-steps">
                {detail.analyst_playbook.steps.map((s) => (
                  <li key={s}><Rich text={s} /></li>
                ))}
              </ol>
              <p className="callout callout-warn">
                <strong>Common mistake:</strong> <Rich text={detail.analyst_playbook.avoid_mistake} />
              </p>
            </section>

            <section className="drawer-section" aria-labelledby="assets-title">
              <h2 id="assets-title">
                Same fix, {detail.affected_assets.length} asset{detail.affected_assets.length === 1 ? "" : "s"}
              </h2>
              <ul className="asset-list">
                {detail.affected_assets.map((a) => (
                  <li key={a.asset_id}>
                    <span className="asset-name">{a.hostname}</span>
                    <span className="muted">
                      {a.effective_exposure === "internet_facing" ? "Internet-facing" : "Internal"} · {plainTier(a.ssvc_tier)}
                    </span>
                  </li>
                ))}
              </ul>
            </section>

            <details className="drawer-details">
              <summary>Evidence and raw scores</summary>
              <dl className="facts">
                <dt>CVSS</dt>
                <dd>{detail.cvss_score} <code>{detail.cvss_vector}</code></dd>
                <dt>EPSS</dt>
                <dd>
                  {detail.epss_status === "epss_unscored"
                    ? "No score published yet (treated conservatively)"
                    : `${fmtPct(detail.epss_score, 2)} (${fmtPct(detail.epss_percentile)} percentile)`}
                </dd>
                <dt>CISA KEV</dt>
                <dd>
                  {detail.in_kev
                    ? `Yes, added ${detail.kev_date_added}; ransomware use: ${detail.kev_ransomware_use}`
                    : "Not listed"}
                </dd>
                <dt>Reported by</dt>
                <dd>{detail.reported_by.join(", ")} ({detail.raw_sightings} raw rows)</dd>
                <dt>First seen</dt>
                <dd>{fmtDate(detail.first_seen)} · due {fmtDate(detail.sla_due_at)} ({detail.sla_label})</dd>
                <dt>Policies matched</dt>
                <dd>{detail.matched_policies.length ? detail.matched_policies.join(", ") : "None"}</dd>
                {detail.compensating_control_cited && (
                  <>
                    <dt>Control</dt>
                    <dd>{detail.compensating_control_cited}</dd>
                  </>
                )}
              </dl>
            </details>

            <details className="drawer-details">
              <summary>Remediation command (shell-escaped)</summary>
              <pre className="cli"><code>{detail.remediation_cli}</code></pre>
            </details>

            <section className="drawer-section" aria-labelledby="actions-title">
              <h2 id="actions-title">Track the work</h2>
              <form className="inline-form" onSubmit={saveTicket}>
                <label htmlFor="ticket-key">Ticket key</label>
                <div className="inline-row">
                  <input
                    id="ticket-key"
                    value={ticketKey}
                    onChange={(e) => setTicketKey(e.target.value)}
                    placeholder="SEC-1042"
                    pattern="[A-Za-z0-9._\-]*"
                    maxLength={40}
                  />
                  <button type="submit" className="btn-secondary">Mark ticket created</button>
                </div>
                <p className="hint">This records the ticket only. The finding closes when a later scan stops reporting it.</p>
              </form>

              {detail.can_request_exception ? (
                <details className="drawer-details">
                  <summary>Request a risk exception</summary>
                  <form className="stack-form" onSubmit={submitException}>
                    <label htmlFor="exc-why">Business reason</label>
                    <textarea
                      id="exc-why"
                      required
                      minLength={15}
                      maxLength={1000}
                      rows={3}
                      value={justification}
                      onChange={(e) => setJustification(e.target.value)}
                    />
                    <label htmlFor="exc-ctrl">Compensating control (optional)</label>
                    <input id="exc-ctrl" maxLength={600} value={control} onChange={(e) => setControl(e.target.value)} />
                    <label htmlFor="exc-days">Expires after (days, 1–180)</label>
                    <input
                      id="exc-days"
                      type="number"
                      min={1}
                      max={180}
                      required
                      value={days}
                      onChange={(e) => setDays(Number(e.target.value))}
                    />
                    {formError && <p className="form-error" role="alert">{formError}</p>}
                    <button type="submit" className="btn-primary" disabled={submitting}>
                      {submitting ? "Submitting…" : "Submit for second approval"}
                    </button>
                  </form>
                </details>
              ) : (
                <p className="callout callout-act">
                  This finding is on CISA KEV and reachable from the internet, so it can't be risk-accepted. Patch it or
                  put a verified compensating control in front of it.
                </p>
              )}
            </section>
          </>
        )}
      </div>
    </dialog>
  );
}
