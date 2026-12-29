import type {
  AssetInventoryItem,
  ConsolePayload,
  DriftPayload,
  FindingDetail,
  PolicyItem,
} from "./types";

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) msg = String(body.detail);
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export async function fetchConsole(
  stage: string,
  assetGroup: string,
  search: string,
  ownerTeam = "all"
): Promise<ConsolePayload> {
  const params = new URLSearchParams({
    stage,
    asset_group: assetGroup,
    search,
    owner_team: ownerTeam,
  });
  return handleJson<ConsolePayload>(await fetch(`/api/v1/console?${params}`));
}

export async function activateScan(slug: string): Promise<ConsolePayload> {
  return handleJson<ConsolePayload>(
    await fetch(`/api/v1/scans/${encodeURIComponent(slug)}/activate`, { method: "POST" })
  );
}

export async function resetDemo(): Promise<ConsolePayload> {
  return handleJson<ConsolePayload>(await fetch("/api/v1/reset", { method: "POST" }));
}

export async function fetchFindingDetail(id: string): Promise<FindingDetail> {
  return handleJson<FindingDetail>(await fetch(`/api/v1/findings/${encodeURIComponent(id)}`));
}

export async function markFixGroupTicket(
  fixGroupId: string,
  ticketKey: string
): Promise<{ ticket_key: string; note: string }> {
  return handleJson(
    await fetch(`/api/v1/fix-groups/${encodeURIComponent(fixGroupId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket_created: true, ticket_key: ticketKey }),
    })
  );
}

export async function createException(payload: {
  finding_id: string;
  justification: string;
  compensating_note: string;
  expires_in_days: number;
}): Promise<{ id: string; status: string }> {
  return handleJson(
    await fetch("/api/v1/exceptions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  );
}

export async function approveException(exceptionId: string): Promise<{ id: string; status: string }> {
  return handleJson(
    await fetch(`/api/v1/exceptions/${encodeURIComponent(exceptionId)}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    })
  );
}

export async function ingestScannerPaste(payload: {
  raw_text: string;
  scanner_format: string;
  scan_title: string;
  default_asset_id: string;
}): Promise<ConsolePayload> {
  return handleJson<ConsolePayload>(
    await fetch("/api/v1/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  );
}

export async function uploadScannerFile(
  file: File,
  scannerFormat: string,
  scanTitle: string,
  defaultAssetId: string
): Promise<ConsolePayload> {
  const form = new FormData();
  form.append("file", file);
  form.append("scanner_format", scannerFormat);
  form.append("scan_title", scanTitle);
  form.append("default_asset_id", defaultAssetId);
  return handleJson<ConsolePayload>(
    await fetch("/api/v1/ingest/upload", {
      method: "POST",
      body: form,
    })
  );
}

export async function fetchAssets(): Promise<{ count: number; assets: AssetInventoryItem[] }> {
  return handleJson(await fetch("/api/v1/assets"));
}

export async function updateAssetExposure(
  assetId: string,
  exposure: "internet_facing" | "internal" | "unknown"
): Promise<AssetInventoryItem> {
  return handleJson<AssetInventoryItem>(
    await fetch(`/api/v1/assets/${encodeURIComponent(assetId)}/exposure`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exposure }),
    })
  );
}

export async function addAssetControl(
  assetId: string,
  payload: {
    control_type: string;
    rule_id: string;
    description: string;
    covered_cves: string[];
  }
): Promise<AssetInventoryItem> {
  return handleJson<AssetInventoryItem>(
    await fetch(`/api/v1/assets/${encodeURIComponent(assetId)}/controls`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    })
  );
}

export async function removeAssetControl(
  assetId: string,
  ruleId: string
): Promise<AssetInventoryItem> {
  return handleJson<AssetInventoryItem>(
    await fetch(
      `/api/v1/assets/${encodeURIComponent(assetId)}/controls/${encodeURIComponent(ruleId)}`,
      { method: "DELETE" }
    )
  );
}

export async function fetchDrift(fromScan: string, toScan: string): Promise<DriftPayload> {
  const params = new URLSearchParams({ from: fromScan, to: toScan });
  return handleJson<DriftPayload>(await fetch(`/api/v1/drift?${params}`));
}

export async function fetchPolicies(): Promise<{ count: number; policies: PolicyItem[] }> {
  return handleJson(await fetch("/api/v1/policies"));
}

export async function togglePolicy(
  policyId: string,
  enabled: boolean
): Promise<{ policy_id: string; enabled: boolean }> {
  return handleJson(
    await fetch(`/api/v1/policies/${encodeURIComponent(policyId)}/toggle`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    })
  );
}
