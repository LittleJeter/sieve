import type { TeamSlaRow } from "../types";

interface Props {
  teams: TeamSlaRow[];
  selectedTeam: string;
  onSelectTeam: (team: string) => void;
}

export function TeamSlaStrip({ teams, selectedTeam, onSelectTeam }: Props) {
  if (!teams.length) return null;

  return (
    <section className="panel team-strip-panel" aria-labelledby="team-strip-title">
      <div className="team-strip-head">
        <div>
          <h2 id="team-strip-title">Who owes fixes right now</h2>
          <p className="muted">Click an engineering team to scope the funnel, risk scatter, and board to their backlog.</p>
        </div>
        {selectedTeam !== "all" && (
          <button type="button" className="btn-ghost" onClick={() => onSelectTeam("all")}>
            Show all teams
          </button>
        )}
      </div>
      <div className="team-pills" role="group" aria-label="Filter by owner team">
        {teams.map((t) => {
          const active = selectedTeam === t.team;
          return (
            <button
              key={t.team}
              type="button"
              className={`team-pill${t.overdue > 0 ? " has-overdue" : ""}`}
              aria-pressed={active}
              onClick={() => onSelectTeam(active ? "all" : t.team)}
            >
              <span className="team-name">{t.team}</span>
              <span className="team-badges">
                {t.overdue > 0 && <span className="tbadge tbadge-bad">{t.overdue} overdue</span>}
                {t.act > 0 && <span className="tbadge tbadge-act">{t.act} Act</span>}
                {t.attend > 0 && <span className="tbadge tbadge-attend">{t.attend} Attend</span>}
                {t.act === 0 && t.attend === 0 && (
                  <span className="tbadge tbadge-ok">{t.total_active} Track</span>
                )}
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}
