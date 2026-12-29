import { useState } from "react";
import { approveException } from "../api";
import { fmtDate } from "../format";
import type { PendingException } from "../types";

interface Props {
  items: PendingException[];
  onChanged: () => void;
  notify: (msg: string, tone?: "ok" | "bad") => void;
}

export function PendingApprovals({ items, onChanged, notify }: Props) {
  const [busy, setBusy] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});

  async function approve(id: string) {
    setBusy(id);
    setErrors((e) => ({ ...e, [id]: "" }));
    try {
      await approveException(id);
      notify("Exception approved. The finding moves to Accepted risk until it expires.");
      onChanged();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Approval failed.";
      setErrors((e) => ({ ...e, [id]: msg }));
      notify(msg, "bad");
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="panel approvals" aria-labelledby="approvals-title">
      <div className="section-head">
        <h2 id="approvals-title">Waiting for a second approver</h2>
        <p>Nobody can approve their own exception, and every exception expires.</p>
      </div>
      {items.length === 0 ? (
        <p className="muted">No exceptions are waiting for review.</p>
      ) : (
        <ul className="approval-list">
          {items.map((x) => (
            <li key={x.id} className="approval">
              <p className="approval-who">
                <strong>{x.requester}</strong> asked for {x.expires_in_days} days
              </p>
              <p className="approval-why">{x.justification}</p>
              {x.compensating_note && <p className="approval-note">Control: {x.compensating_note}</p>}
              <div className="approval-foot">
                <span className="muted">Would expire {fmtDate(x.expires_at)}</span>
                <button type="button" className="btn-primary" disabled={busy === x.id} onClick={() => approve(x.id)}>
                  {busy === x.id ? "Approving…" : "Approve"}
                </button>
              </div>
              {errors[x.id] && (
                <p className="form-error" role="alert">
                  {errors[x.id]}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
