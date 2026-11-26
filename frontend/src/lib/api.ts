/**
 * Veritor API client for interacting with the FastAPI backend endpoints.
 */

import {
  Ecosystem,
  FileDiffItem,
  HealthCheckResponse,
  MonitoringStatusResponse,
  ReleaseComparisonResponse,
  ScanFilesResponse,
  ScanFindingsResponse,
  ScanReportResponse,
  RiskLevel,
  FindingSeverity,
  ScanRequest,
  ScanResponse,
  ScanStatusResponse,
  WatchlistCheckResponse,
  WatchlistItem,
} from "./types";

const DEFAULT_API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function getApiBaseUrl(): string {
  if (typeof window !== "undefined") {
    const saved = localStorage.getItem("veritor_api_base_url");
    if (saved && saved.trim()) {
      return saved.trim().replace(/\/+$/, "");
    }
  }
  return DEFAULT_API_URL.replace(/\/+$/, "");
}

export function setApiBaseUrl(url: string): void {
  if (typeof window !== "undefined") {
    if (!url || !url.trim()) {
      localStorage.removeItem("veritor_api_base_url");
    } else {
      localStorage.setItem("veritor_api_base_url", url.trim().replace(/\/+$/, ""));
    }
  }
}

export class ApiError extends Error {
  status: number;
  details?: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorMsg = `API request failed with status ${res.status}`;
    let details: unknown = null;
    try {
      const data = await res.json();
      if (data && typeof data === "object") {
        if ("detail" in data && typeof data.detail === "string") {
          errorMsg = data.detail;
        } else if ("error" in data && data.error && typeof data.error === "object" && "message" in data.error) {
          errorMsg = String(data.error.message);
          details = data.error.details || null;
        } else if ("message" in data && typeof data.message === "string") {
          errorMsg = data.message;
        }
      }
    } catch {
      // Body not JSON
    }
    throw new ApiError(errorMsg, res.status, details);
  }
  return res.json() as Promise<T>;
}

/**
 * Trigger a new scan.
 * POST /api/v1/scans
 */
export async function createScan(request: ScanRequest): Promise<ScanResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(request),
  });
  return handleResponse<ScanResponse>(res);
}

/**
 * Poll current status and progress of a scan.
 * GET /api/v1/scans/{scan_id}
 */
export async function getScanStatus(scanId: string): Promise<ScanStatusResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
    },
  });
  return handleResponse<ScanStatusResponse>(res);
}

const RISK_LEVELS: RiskLevel[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const FINDING_SEVERITIES: FindingSeverity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const CONFIDENCE_LEVELS = ["LOW", "MEDIUM", "HIGH"];

export function normalizeRiskLevel(level: unknown): RiskLevel {
  if (typeof level === "number") return RISK_LEVELS[level] ?? "LOW";
  if (typeof level === "string" && RISK_LEVELS.includes(level as RiskLevel)) return level as RiskLevel;
  return "LOW";
}

function normalizeReport(report: ScanReportResponse): ScanReportResponse {
  const rawRisk = report.risk as unknown as (typeof report.risk & {
    level: number | string;
    confidence: number | string;
    factors?: Array<{ id?: string; factor?: string; explanation?: string; details?: string; points: number }>;
  });
  const rawSummary = report.comparison?.summary as unknown as Record<string, number> | undefined;
  const rawSource = report.source_match as unknown as { repository?: { owner: string; name: string }; repository_url?: string } | null;
  const rawAI = report.ai as unknown as { status?: string; summary?: string; enabled?: boolean; triage_summary?: string } | null;
  return {
    ...report,
    risk: rawRisk ? {
      ...rawRisk,
      level: normalizeRiskLevel(rawRisk.level),
      confidence: rawRisk.confidence,
      factors: (rawRisk.factors ?? []).map((factor) => {
        const raw = factor as unknown as { id?: string; factor?: string; explanation?: string; details?: string; points: number };
        return { factor: raw.factor ?? raw.id ?? "Risk factor", details: raw.details ?? raw.explanation ?? "", points: raw.points };
      }),
    } : null,
    comparison: report.comparison && rawSummary ? {
      ...report.comparison,
      summary: {
        ...report.comparison.summary,
        total_package_files: rawSummary.total_package_files ?? (rawSummary.identical ?? 0) + (rawSummary.added ?? 0) + (rawSummary.modified ?? 0) + (rawSummary.binary_different ?? 0),
        total_source_files: rawSummary.total_source_files ?? (rawSummary.identical ?? 0) + (rawSummary.removed ?? 0) + (rawSummary.modified ?? 0) + (rawSummary.binary_different ?? 0),
        added_files: rawSummary.added_files ?? rawSummary.added ?? 0,
        modified_files: rawSummary.modified_files ?? rawSummary.modified ?? 0,
        removed_files: rawSummary.removed_files ?? rawSummary.removed ?? 0,
        identical_files: rawSummary.identical_files ?? rawSummary.identical ?? 0,
      },
    } : report.comparison,
    source_match: rawSource ? {
      ...report.source_match,
      repository_url: rawSource.repository_url ?? (rawSource.repository ? `https://github.com/${rawSource.repository.owner}/${rawSource.repository.name}` : undefined),
    } : report.source_match,
    security: report.security ? {
      ...report.security,
      findings: report.security.findings.map((finding) => {
        const severity = finding.severity as unknown;
        const confidence = finding.confidence as unknown;
        return {
          ...finding,
          severity: typeof severity === "number" ? FINDING_SEVERITIES[severity] ?? "INFO" : finding.severity,
          confidence: typeof confidence === "number" && Number.isInteger(confidence) && confidence <= 2 ? CONFIDENCE_LEVELS[confidence] : finding.confidence,
        };
      }),
    } : report.security,
    ai: rawAI ? {
      ...report.ai,
      enabled: rawAI.enabled ?? rawAI.status === "completed",
      triage_summary: rawAI.triage_summary ?? rawAI.summary,
    } : report.ai,
  };
}

/**
 * Fetch full integrity report once scan has completed.
 * GET /api/v1/scans/{scan_id}/report
 */
export async function getScanReport(scanId: string): Promise<ScanReportResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/report`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
    },
  });
  return normalizeReport(await handleResponse<ScanReportResponse>(res));
}

/**
 * Fetch file list and generated classifications.
 * GET /api/v1/scans/{scan_id}/files
 */
export async function getScanFiles(scanId: string): Promise<ScanFilesResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/files`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
    },
  });
  return handleResponse<ScanFilesResponse>(res);
}

/**
 * Fetch specific file diff by file path or identifier.
 * GET /api/v1/scans/{scan_id}/files/{file_id}/diff
 */
export async function getFileDiff(scanId: string, filePath: string): Promise<FileDiffItem> {
  const baseUrl = getApiBaseUrl();
  // Ensure filePath slashes are preserved while encoding each individual segment
  const cleanPath = filePath.replace(/^\/+/, "");
  const encodedPath = cleanPath
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/files/${encodedPath}/diff`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
    },
  });
  return handleResponse<FileDiffItem>(res);
}

/**
 * Fetch security findings and AI explanations.
 * GET /api/v1/scans/{scan_id}/findings
 */
export async function getScanFindings(scanId: string): Promise<ScanFindingsResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/findings`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
    },
  });
  return handleResponse<ScanFindingsResponse>(res);
}

/**
 * Export scan report as structured JSON file blob.
 * GET /api/v1/scans/{scan_id}/export/json
 */
export async function exportScanJson(scanId: string): Promise<Blob> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/export/json`);
  if (!res.ok) {
    throw new ApiError(`Failed to export JSON report: ${res.statusText}`, res.status);
  }
  return res.blob();
}

/**
 * Export scan report as PDF document blob.
 * GET /api/v1/scans/{scan_id}/export/pdf
 */
export async function exportScanPdf(scanId: string): Promise<Blob> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/export/pdf`);
  if (!res.ok) {
    throw new ApiError(`Failed to export PDF report: ${res.statusText}`, res.status);
  }
  return res.blob();
}

/**
 * Compare scan report with previous completed release.
 * GET /api/v1/scans/{scan_id}/compare-previous
 */
export async function compareScanWithPrevious(scanId: string): Promise<ReleaseComparisonResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/scans/${encodeURIComponent(scanId)}/compare-previous`);
  return handleResponse<ReleaseComparisonResponse>(res);
}

/**
 * Compare any two completed scans.
 * GET /api/v1/scans/compare?head_scan_id=...&base_scan_id=...
 */
export async function compareTwoScans(
  headScanId: string,
  baseScanId?: string,
): Promise<ReleaseComparisonResponse> {
  const baseUrl = getApiBaseUrl();
  const params = new URLSearchParams({ head_scan_id: headScanId });
  if (baseScanId) {
    params.set("base_scan_id", baseScanId);
  }
  const res = await fetch(`${baseUrl}/api/v1/scans/compare?${params.toString()}`);
  return handleResponse<ReleaseComparisonResponse>(res);
}

/**
 * Fetch all monitored watchlist packages from backend API.
 * GET /api/v1/watchlist
 */
export async function getWatchlist(): Promise<WatchlistItem[]> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/watchlist`);
  return handleResponse<WatchlistItem[]>(res);
}

/**
 * Add package to watchlist.
 * POST /api/v1/watchlist
 */
export async function addToWatchlist(req: {
  ecosystem: Ecosystem;
  package_name: string;
  notes?: string;
}): Promise<WatchlistItem> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/watchlist`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  return handleResponse<WatchlistItem>(res);
}

/**
 * Remove package from watchlist.
 * DELETE /api/v1/watchlist/{entry_id}
 */
export async function removeFromWatchlist(entryId: string): Promise<void> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/watchlist/${encodeURIComponent(entryId)}`, {
    method: "DELETE",
  });
  if (!res.ok && res.status !== 404) {
    throw new ApiError(`Failed to remove watchlist entry: ${res.statusText}`, res.status);
  }
}

/**
 * Trigger on-demand rate-limited checks for newly published versions.
 * POST /api/v1/watchlist/check
 */
export async function checkWatchlistUpdates(): Promise<WatchlistCheckResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/watchlist/check`, {
    method: "POST",
  });
  return handleResponse<WatchlistCheckResponse>(res);
}

/**
 * Get status of background release monitoring worker.
 * GET /api/v1/watchlist/monitoring-status
 */
export async function getMonitoringStatus(): Promise<MonitoringStatusResponse> {
  const baseUrl = getApiBaseUrl();
  const res = await fetch(`${baseUrl}/api/v1/watchlist/monitoring-status`);
  return handleResponse<MonitoringStatusResponse>(res);
}

/**
 * Check backend health status.
 * GET /health
 */
export async function checkBackendHealth(): Promise<HealthCheckResponse> {
  const baseUrl = getApiBaseUrl();
  try {
    const res = await fetch(`${baseUrl}/health`, {
      method: "GET",
      headers: {
        "Content-Type": "application/json",
      },
    });
    if (!res.ok) {
      return { status: "unhealthy" };
    }
    const data = await res.json();
    return { status: data.status || "ok" };
  } catch {
    return { status: "disconnected" };
  }
}

/**
 * Check local Ollama connection directly or check models available.
 */
export async function checkOllamaConnection(ollamaUrl = "http://127.0.0.1:11434"): Promise<{
  connected: boolean;
  models: string[];
}> {
  try {
    const res = await fetch(`${ollamaUrl}/api/tags`, {
      method: "GET",
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) {
      return { connected: false, models: [] };
    }
    const data = await res.json();
    const models = Array.isArray(data.models)
      ? data.models.map((m: { name?: string }) => m.name || "").filter(Boolean)
      : [];
    return { connected: true, models };
  } catch {
    return { connected: false, models: [] };
  }
}

