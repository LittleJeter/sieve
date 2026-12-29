import { useCallback, useEffect, useState } from "react";
import { activateScan, fetchConsole, resetDemo } from "./api";
import { FindingDrawer } from "./components/FindingDrawer";
import { FindingsTable } from "./components/FindingsTable";
import { PendingApprovals } from "./components/PendingApprovals";
import { ReductionFunnel } from "./components/ReductionFunnel";
import { RiskScatter } from "./components/RiskScatter";
import { SlaKanban } from "./components/SlaKanban";
import { TeamSlaStrip } from "./components/TeamSlaStrip";
import { AssetsPage } from "./pages/AssetsPage";
import { DriftPage } from "./pages/DriftPage";
import { IngestPage } from "./pages/IngestPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import type { ConsolePayload } from "./types";

type View = "console" | "assets" | "drift" | "policies" | "ingest";
type BoardMode = "kanban" | "table";
type Scheme = "light" | "dark";

const VIEWS: Array<{ key: View; label: string }> = [
  { key: "console", label: "Triage" },
  { key: "assets", label: "Assets & controls" },
  { key: "drift", label: "Scan drift" },
  { key: "policies", label: "Policies" },
  { key: "ingest", label: "Score a scan" },
];

const GROUP_LABELS: Record<string, string> = {
  all: "All assets",
  "edge-payments": "Payments edge",
  "corporate-edge": "Corporate edge",
  "data-platform": "Data platform",
  "internal-compute": "Internal compute",
};

function applyScheme(next: Scheme) {
  document.documentElement.style.colorScheme = next;
  document.documentElement.dataset.scheme = next;
}

export default function App() {
  const [view, setView] = useState<View>("console");
  const [boardMode, setBoardMode] = useState<BoardMode>("kanban");
  const [data, setData] = useState<ConsolePayload | null>(null);
  const [stage, setStage] = useState("all");
  const [group, setGroup] = useState("all");
  const [ownerTeam, setOwnerTeam] = useState("all");
  const [search, setSearch] = useState("");
  const [debounced, setDebounced] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "bad" } | null>(null);
  const [error, setError] = useState("");
  const [scheme, setScheme] = useState<Scheme>(() =>
    localStorage.getItem("sieve-scheme") === "dark" ? "dark" : "light"
  );

  useEffect(() => {
    applyScheme(scheme);
    localStorage.setItem("sieve-scheme", scheme);
  }, [scheme]);

  useEffect(() => {
    const t = setTimeout(() => setDebounced(search), 250);
    return () => clearTimeout(t);
  }, [search]);

  const load = useCallback(() => {
    fetchConsole(stage, group, debounced, ownerTeam)
      .then((d) => {
        setData(d);
        setError("");
      })
      .catch((e) => setError(e instanceof Error ? e.message : "Could not reach the Sieve API."));
  }, [stage, group, debounced, ownerTeam]);

  useEffect(() => {
    load();
  }, [load]);

  const notify = useCallback((msg: string, tone: "ok" | "bad" = "ok") => {
    setToast({ msg, tone });
    window.setTimeout(() => setToast(null), 5200);
  }, []);

  async function switchScan(slug: string) {
    try {
      await activateScan(slug);
      setStage("all");
      setOwnerTeam("all");
      load();
    } catch (e) {
      notify(e instanceof Error ? e.message : "Could not switch scans.", "bad");
    }
  }

  async function doReset() {
    try {
      await resetDemo();
      setStage("all");
      setGroup("all");
      setOwnerTeam("all");
      setSearch("");
      load();
      notify("Demo data reset to the original three scans.");
    } catch (e) {
      notify(e instanceof Error ? e.message : "Reset failed.", "bad");
    }
  }

  const funnel = data?.funnel ?? [];
  const raw = funnel.find((f) => f.key === "all")?.count ?? 0;
  const act = funnel.find((f) => f.key === "act")?.count ?? 0;
  const exportQs = `stage=${encodeURIComponent(stage)}&asset_group=${encodeURIComponent(group)}&owner_team=${encodeURIComponent(ownerTeam)}`;

  return (
    <>
      <header className="topbar">
        <div className="topbar-row">
          <a className="brand" href="/" aria-label="Sieve home">
            <svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true">
              <path d="M3 5h18l-7 8v6l-4 2v-8z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
            </svg>
            <span>Sieve</span>
          </a>

          <label className="field-inline">
            <span className="visually-hidden">Active scan</span>
            <select value={data?.active_scan.slug ?? ""} onChange={(e) => switchScan(e.target.value)}>
              {(data?.available_scans ?? []).map((s) => (
                <option key={s.slug} value={s.slug}>{s.title}</option>
              ))}
            </select>
          </label>

          <label className="field-inline">
            <span className="visually-hidden">Asset group</span>
            <select
              value={group}
              onChange={(e) => {
                setGroup(e.target.value);
                setOwnerTeam("all");
              }}
            >
              {(data?.asset_groups ?? ["all"]).map((g) => (
                <option key={g} value={g}>{GROUP_LABELS[g] ?? g}</option>
              ))}
            </select>
          </label>

          <search className="field-inline search">
            <label htmlFor="sieve-q" className="visually-hidden">
              Search CVE, package, host or team
            </label>
            <input
              id="sieve-q"
              type="search"
              placeholder="Search CVE, host, team…"
              value={search}
              maxLength={120}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              onChange={(e) => setSearch(e.target.value)}
            />
          </search>

          <div className="topbar-actions">
            <button type="button" className="btn-secondary" popoverTarget="export-menu">
              Export
            </button>
            <div id="export-menu" popover="auto" className="menu">
              <a href={`/api/v1/export?format=markdown&${exportQs}`} download>Executive summary (Markdown)</a>
              <a href={`/api/v1/export?format=jira_csv&${exportQs}`} download>Remediation tickets (Jira CSV)</a>
              <a href={`/api/v1/export?format=cyclonedx_vex&${exportQs}`} download>CycloneDX 1.5 VEX (JSON)</a>
              <a href={`/api/v1/export?format=json&${exportQs}`} download>Full findings (JSON)</a>
              <button type="button" onClick={doReset}>Reset demo data</button>
            </div>
            <button
              type="button"
              className="btn-ghost"
              aria-label={`Switch to ${scheme === "light" ? "dark" : "light"} mode`}
              onClick={() => setScheme(scheme === "light" ? "dark" : "light")}
            >
              {scheme === "light" ? "Dark" : "Light"}
            </button>
          </div>
        </div>

        <nav className="tabs" aria-label="Sections">
          {VIEWS.map((v) => (
            <button
              key={v.key}
              type="button"
              aria-current={view === v.key ? "page" : undefined}
              onClick={() => setView(v.key)}
            >
              {v.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="shell">
        {error && (
          <p className="form-error banner" role="alert">
            {error}
          </p>
        )}

        {view === "console" && data && (
          <div className="page">
            <section className="headline" aria-labelledby="headline-title">
              <div>
                <p className="eyebrow">
                  {data.active_scan.title}
                  {ownerTeam !== "all" ? ` · Scoped to ${ownerTeam}` : ""}
                </p>
                <h1 id="headline-title">
                  {act === 0 ? (
                    <>Nothing needs an emergency fix this week.</>
                  ) : (
                    <>
                      <span className="signal">{act}</span> of {raw.toLocaleString()} scanner hits need fixing this week.
                    </>
                  )}
                </h1>
                <p className="lede">{data.active_scan.description}</p>
              </div>
              <ul className="kpis" aria-label="Key numbers">
                <li className={data.kpis.overdue_count ? "kpi kpi-bad" : "kpi"}>
                  <span className="kpi-num">{data.kpis.overdue_count}</span>
                  <span className="kpi-label">past their deadline</span>
                </li>
                <li className="kpi">
                  <span className="kpi-num">{data.kpis.kev_active_count}</span>
                  <span className="kpi-label">known-exploited (KEV)</span>
                </li>
                <li className="kpi">
                  <span className="kpi-num">{data.kpis.pending_exceptions_count}</span>
                  <span className="kpi-label">awaiting approval</span>
                </li>
                <li className="kpi">
                  <span className="kpi-num">{data.kpis.noise_reduction_pct}%</span>
                  <span className="kpi-label">noise filtered out</span>
                </li>
              </ul>
            </section>

            <ReductionFunnel stages={data.funnel} selected={stage} onSelect={setStage} />

            <TeamSlaStrip
              teams={data.team_sla}
              selectedTeam={ownerTeam}
              onSelectTeam={setOwnerTeam}
            />

            <div className="split">
              <RiskScatter
                points={data.scatter}
                spotlights={data.spotlights}
                onSelect={setSelected}
              />
              <PendingApprovals items={data.pending_exceptions} onChanged={load} notify={notify} />
            </div>

            <div className="board-toolbar">
              <div className="mode-toggle" role="group" aria-label="Remediation view mode">
                <button
                  type="button"
                  aria-pressed={boardMode === "kanban"}
                  onClick={() => setBoardMode("kanban")}
                >
                  Upgrade actions ({data.kpis.upgrade_actions_count})
                </button>
                <button
                  type="button"
                  aria-pressed={boardMode === "table"}
                  onClick={() => setBoardMode("table")}
                >
                  Individual CVEs ({data.filtered_findings_count.toLocaleString()})
                </button>
              </div>
            </div>

            {boardMode === "kanban" ? (
              <SlaKanban kanban={data.kanban} onSelect={setSelected} />
            ) : (
              <FindingsTable
                rows={data.findings_table}
                totalCount={data.filtered_findings_count}
                onSelect={setSelected}
              />
            )}
          </div>
        )}

        {view === "assets" && <AssetsPage onChanged={load} notify={notify} />}
        {view === "drift" && data && <DriftPage scans={data.available_scans} onSelect={setSelected} />}
        {view === "policies" && <PoliciesPage notify={notify} />}
        {view === "ingest" && (
          <IngestPage
            notify={notify}
            onIngested={(d) => {
              setData(d);
              setStage("all");
              setOwnerTeam("all");
              setView("console");
            }}
          />
        )}
      </main>

      <FindingDrawer findingId={selected} onClose={() => setSelected(null)} onChanged={load} notify={notify} />

      <div className="toast-region" aria-live="polite">
        {toast && <p className={`toast toast-${toast.tone}`}>{toast.msg}</p>}
      </div>
    </>
  );
}
