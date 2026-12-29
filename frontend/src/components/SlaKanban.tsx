import { useState } from "react";
import { slaChipText } from "../format";
import type { ConsolePayload, FixGroupCardData } from "../types";

interface Props {
  kanban: ConsolePayload["kanban"];
  onSelect: (findingId: string) => void;
}

const COLUMNS: Array<{
  key: keyof ConsolePayload["kanban"];
  title: string;
  sla: string;
  tone: string;
  blurb: string;
}> = [
  { key: "Act", title: "Act", sla: "Fix within 7 days", tone: "act", blurb: "Being exploited and reachable from the internet." },
  { key: "Attend", title: "Attend", sla: "Fix within 30 days", tone: "attend", blurb: "Serious, but exposure or exploitation is limited." },
  { key: "Track*", title: "Track", sla: "90–180 days", tone: "track", blurb: "Low real-world risk. Batch into routine patching." },
  { key: "Accepted", title: "Accepted risk", sla: "Time-boxed", tone: "accepted", blurb: "Approved by a second person. Reopens on expiry." },
];

const PAGE = 6;

function Card({ card, onSelect }: { card: FixGroupCardData; onSelect: (id: string) => void }) {
  return (
    <article className="fix-card">
      <h4>
        <button type="button" className="card-link" onClick={() => onSelect(card.sample_finding_id)}>
          {card.headline}
        </button>
      </h4>
      <ul className="chip-row" aria-label="Card facts">
        <li className="chip">{card.findings_cleared} finding{card.findings_cleared === 1 ? "" : "s"}</li>
        {card.kev_findings_cleared > 0 && <li className="chip chip-kev">{card.kev_findings_cleared} KEV</li>}
        {card.ticket_created && <li className="chip chip-ticket">{card.ticket_key || "Ticket open"}</li>}
      </ul>
      <footer>
        <span className="owner">{card.assigned_owner || card.owner_teams.join(", ")}</span>
        <span className={`due due-${card.sla_status}`}>{slaChipText(card.sla_status, card.days_remaining)}</span>
      </footer>
    </article>
  );
}

export function SlaKanban({ kanban, onSelect }: Props) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  return (
    <section className="board-section" aria-labelledby="board-title">
      <div className="section-head">
        <h2 id="board-title">Who owes a fix, and by when</h2>
        <p>Each card is one upgrade. Fixing it clears every finding it lists, across every asset.</p>
      </div>
      <div className="board">
        {COLUMNS.map((col) => {
          const cards = kanban[col.key] ?? [];
          const open = expanded[col.key];
          const shown = open ? cards : cards.slice(0, PAGE);
          return (
            <section key={col.key} className={`lane lane-${col.tone}`} aria-labelledby={`lane-${col.tone}`}>
              <header className="lane-head">
                <h3 id={`lane-${col.tone}`}>
                  {col.title} <span className="lane-count">{cards.length}</span>
                </h3>
                <p className="lane-sla">{col.sla}</p>
                <p className="lane-blurb">{col.blurb}</p>
              </header>
              {cards.length === 0 ? (
                <p className="lane-empty">Nothing here right now.</p>
              ) : (
                <div className="lane-cards">
                  {shown.map((c) => (
                    <Card key={c.fix_group_id} card={c} onSelect={onSelect} />
                  ))}
                </div>
              )}
              {cards.length > PAGE && (
                <button
                  type="button"
                  className="btn-ghost lane-more"
                  onClick={() => setExpanded((e) => ({ ...e, [col.key]: !open }))}
                >
                  {open ? "Show fewer" : `Show all ${cards.length}`}
                </button>
              )}
            </section>
          );
        })}
      </div>
    </section>
  );
}
