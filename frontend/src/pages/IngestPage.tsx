import { useRef, useState } from "react";
import { ingestScannerPaste, uploadScannerFile } from "../api";
import type { ConsolePayload } from "../types";

interface Props {
  onIngested: (data: ConsolePayload) => void;
  notify: (msg: string, tone?: "ok" | "bad") => void;
}

const SAMPLES: Record<string, { format: string; asset: string; text: string }> = {
  Trivy: {
    format: "trivy",
    asset: "portal-web-01",
    text: JSON.stringify(
      {
        ArtifactName: "portal-web-01:2026.12",
        Results: [
          {
            Target: "portal-web-01 (debian 12)",
            Vulnerabilities: [
              {
                VulnerabilityID: "CVE-2023-4863",
                PkgName: "libwebp",
                InstalledVersion: "1.2.4",
                FixedVersion: "1.3.2",
                Title: "libwebp heap overflow",
              },
              {
                VulnerabilityID: "CVE-2023-26136",
                PkgName: "semver",
                InstalledVersion: "7.5.0",
                FixedVersion: "7.5.2",
              },
            ],
          },
        ],
      },
      null,
      2
    ),
  },
  Grype: {
    format: "grype",
    asset: "pay-api-prod-01",
    text: JSON.stringify(
      {
        source: { target: "pay-api-prod-01" },
        matches: [
          {
            vulnerability: { id: "CVE-2022-22965", fix: { versions: ["5.3.18"] } },
            artifact: { name: "spring-webmvc", version: "5.3.17" },
          },
        ],
      },
      null,
      2
    ),
  },
  Nessus: {
    format: "nessus",
    asset: "batch-etl-04",
    text:
      "CVE,Risk,Host,Name,Plugin Output,Solution,CVSS v3.0 Base Score\n" +
      "CVE-2022-0778,Critical,batch-etl-04.corp.internal,OpenSSL BN_mod_sqrt loop,Installed package : openssl-1.1.1m,Upgrade to : 1.1.1n,9.8\n",
  },
};

export function IngestPage({ onIngested, notify }: Props) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [text, setText] = useState("");
  const [format, setFormat] = useState("auto");
  const [title, setTitle] = useState("Ad-hoc scanner upload");
  const [asset, setAsset] = useState("uploaded-host-01");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  function loadSample(name: string) {
    const s = SAMPLES[name];
    setSelectedFile(null);
    if (fileInputRef.current) fileInputRef.current.value = "";
    setText(s.text);
    setFormat(s.format);
    setAsset(s.asset);
    setTitle(`${name} sample upload`);
    setError("");
  }

  function acceptFile(file: File | null) {
    if (!file) return;
    setSelectedFile(file);
    setTitle(file.name.replace(/\.(json|csv)$/i, "") || "Uploaded scanner file");
    setError("");
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const data = selectedFile
        ? await uploadScannerFile(selectedFile, format, title, asset)
        : await ingestScannerPaste({
            raw_text: text,
            scanner_format: format,
            scan_title: title,
            default_asset_id: asset,
          });
      notify(`Scored ${data.active_scan.deduped_findings_count} findings from your scan.`);
      onIngested(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ingest failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page">
      <section className="panel" aria-labelledby="ingest-title">
        <div className="section-head">
          <h2 id="ingest-title">Score your own scan</h2>
          <p>
            Drop a Trivy JSON, Grype JSON, or Nessus CSV report file — or paste raw scanner output below. Nothing leaves
            this machine; enrichment uses bundled CISA KEV and FIRST EPSS snapshots.
          </p>
        </div>
        <div className="sample-row">
          <span className="muted">Load a 1-click sample:</span>
          {Object.keys(SAMPLES).map((k) => (
            <button key={k} type="button" className="btn-ghost" onClick={() => loadSample(k)}>
              {k}
            </button>
          ))}
        </div>

        <form className="stack-form" onSubmit={submit} aria-labelledby="ingest-title">
          <div className="form-grid">
            <label htmlFor="ingest-format">
              Scanner format
              <select
                id="ingest-format"
                name="scanner_format"
                value={format}
                onChange={(e) => setFormat(e.target.value)}
              >
                <option value="auto">Detect automatically</option>
                <option value="trivy">Trivy JSON</option>
                <option value="grype">Grype JSON</option>
                <option value="nessus">Nessus CSV</option>
              </select>
            </label>
            <label htmlFor="ingest-scan-title">
              Scan name
              <input
                id="ingest-scan-title"
                name="scan_title"
                value={title}
                minLength={3}
                maxLength={120}
                required
                onChange={(e) => setTitle(e.target.value)}
              />
            </label>
            <label htmlFor="ingest-fallback-asset">
              Fallback asset ID
              <input
                id="ingest-fallback-asset"
                name="default_asset_id"
                value={asset}
                minLength={2}
                maxLength={80}
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                onChange={(e) => setAsset(e.target.value)}
              />
            </label>
          </div>

          <div
            className={`dropzone${dragActive ? " is-drag" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              acceptFile(e.dataTransfer.files?.[0] ?? null);
            }}
          >
            <label htmlFor="ingest-file" className="dropzone-label">
              <strong>
                {selectedFile
                  ? `Selected file: ${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} KB)`
                  : "Drop a .json or .csv scanner file here, or click to choose a file"}
              </strong>
              <span className="hint">Streaming server cap: 2 MB (413 Payload Too Large protection).</span>
            </label>
            <input
              ref={fileInputRef}
              id="ingest-file"
              name="file"
              type="file"
              accept=".json,.csv,application/json,text/csv,text/plain"
              className="visually-hidden"
              onChange={(e) => acceptFile(e.target.files?.[0] ?? null)}
            />
            {selectedFile && (
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  setSelectedFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                }}
              >
                Clear file
              </button>
            )}
          </div>

          {!selectedFile && (
            <>
              <label htmlFor="ingest-text">Or paste scanner output</label>
              <textarea
                id="ingest-text"
                name="raw_text"
                rows={10}
                required={!selectedFile}
                minLength={10}
                value={text}
                onChange={(e) => setText(e.target.value)}
                spellCheck={false}
              />
            </>
          )}

          <p className="hint">
            Unknown assets are automatically treated as internet-facing until someone classifies them on the Assets tab.
          </p>
          {error && <p className="form-error" role="alert">{error}</p>}
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "Scoring…" : selectedFile ? "Upload & score file" : "Score pasted scan"}
          </button>
        </form>
      </section>
    </div>
  );
}
