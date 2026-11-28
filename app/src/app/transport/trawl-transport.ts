import { AssetContactPanelUI, AssetSoftwareUI, CandidateRefreshSummaryUI, ChangeSet, DomainAssessment, EmailPostureUI, FeedStatusUI, FindingDetail, FindingFilter, FindingSummary, HistoryPoint, InstanceAggregationUI, ScanRunView, SoftwareCoverageUI } from '../models/types';

/**
 * ScanConfigUI mirrors store.ScanConfig: per-profile capability toggles,
 * Vantage assessment options, service reachability profile, and discovery
 * defaults.
 */
export interface ScanConfigUI {
  enableSubdomainDiscovery: boolean;
  enableDomainAssessment: boolean;
  enableEmailPosture: boolean;
  enableServiceProbe: boolean;
  enableSecretScan: boolean;
  assessmentProfile: string;
  discoverExternal: boolean;
  discoverActive: boolean;
  discoverBudget: number;
  probeAddresses: boolean;
  serviceProbeProfile: 'most-common' | 'extended';
  discoveryDepth: number;
  discoveryBudget: number;
  discoveryMaxSans: number;
}

export const DEFAULT_SCAN_CONFIG: ScanConfigUI = {
  enableSubdomainDiscovery: true,
  enableDomainAssessment: true,
  enableEmailPosture: true,
  enableServiceProbe: true,
  enableSecretScan: true,
  assessmentProfile: '',
  discoverExternal: true,
  discoverActive: false,
  discoverBudget: 0,
  probeAddresses: false,
  serviceProbeProfile: 'most-common',
  discoveryDepth: 1,
  discoveryBudget: 50,
  discoveryMaxSans: 25
};

/**
 * ScanProfileUI mirrors core.ProfileView: one isolated attack-surface estate
 * together with its independent scope authorisation, scan configuration, and
 * lightweight summary counts.
 */
export interface ScanProfileUI {
  id: string;
  name: string;
  description: string;
  scope: Scope;
  scanConfig: ScanConfigUI;
  assetCount: number;
  openFindingCount: number;
  lastScanAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateProfileRequestUI {
  name: string;
  description?: string;
  scanConfig?: ScanConfigUI;
  seedDomainsList?: string[];
  seedCidrsList?: string[];
  seedReposList?: string[];
  consentedEndpoints?: string[];
}

export interface UpdateProfileRequestUI {
  name?: string;
  description?: string;
  scanConfig?: ScanConfigUI;
}

/**
 * The scope is the operator's declared authorisation. It is the same record in
 * both deployments, held in the same settings key, so a portfolio authorised
 * in the desktop app is still authorised when the container is pointed at the
 * same database.
 */
export interface Scope {
  seedDomainsList: string[];
  seedCidrsList: string[];
  seedReposList: string[];
  consentedEndpoints: string[];
  isAuthorized: boolean;
  signerName: string;
  signerTitle: string;
  authorizationDate: string;
  proposedDomains?: ProposedDomain[];
  dismissedDomains?: string[];
}

/**
 * A registrable domain that certificate evidence suggests belongs to the
 * operator, awaiting their decision.
 *
 * It is not an asset. Nothing has been queried and nothing will be until it is
 * authorised: certificate co-tenancy is evidence of ownership, not proof, and
 * only the operator can close that gap.
 */
export interface ProposedDomain {
  domain: string;
  /** The authorised domain whose certificate named this one — the evidence. */
  via: string;
  /** Hops of co-tenancy from an authorised domain. Higher means weaker. */
  depth: number;
  hostnames: string[];
  issuer: string;
  discoveredAt: string;
}

/** One discovery pass. */
export interface DiscoveryResult {
  proposals: ProposedDomain[];
  searched: string[];
  /** The walk stopped early, so the proposal list may be incomplete. */
  budgetExhausted: boolean;
  errors: string[];
}

/**
 * How far certificate evidence is followed.
 *
 * Zero values mean the conservative backend defaults, so a caller that has no
 * opinion does not have to invent one.
 */
export interface DiscoveryOptions {
  depth: number;
  budget: number;
  maxSans: number;
}

export interface AssessOptionsUI {
  profile?: string;
  discover?: boolean;
  discoverActive?: boolean;
  discoverBudget?: number;
  probeAddresses?: boolean;
}

export interface CalibrationReportRow {
  experimentId: string;
  serviceClass: string;
  eventType: string;
  eventCount: number;
  reachableServiceDays: number;
  endpointCount: number;
  uniqueSourceCount: number;
  ratePerServiceDay: number;
  rateLowPerServiceDay: number;
  rateHighPerServiceDay: number;
  intervalMethod: string;
  confidence: number;
  observationStart: string;
  observationEnd: string;
  deduplicationRule: string;
}

export interface CalibrationExperiment {
  id: string;
  label: string;
  createdAt: string;
}

/**
 * BuildInfo is the identity of the running engine.
 *
 * Mirrors `pkg/version.Info`. The version shown in the interface has to come
 * from the binary rather than from a constant in the frontend: a hardcoded
 * badge is correct exactly once, at the moment someone types it, and
 * thereafter reports whatever the last person to edit it believed. It has
 * already been wrong — the header read `v0.1.0-OSS` across several releases.
 */
export interface BuildInfo {
  version: string;
  commit?: string;
  buildDate?: string;
  goVersion?: string;
  platform?: string;
}

export interface UpdateStatusUI {
  currentVersion: string;
  latestVersion?: string;
  updateAvailable: boolean;
  releaseUrl?: string;
  checkedAt?: string;
  error?: string;
}

/**
 * TrawlTransport is every operation the UI performs, expressed independently
 * of how it reaches the backend.
 *
 * Trawl ships as a Wails desktop application and as a container serving the
 * same Angular bundle over nginx. Without this seam the frontend would have to
 * know which one it is running inside, and in practice that knowledge spreads:
 * a component calls `window.go` directly, and the browser deployment loses a
 * feature that nobody notices is missing until an operator asks for it.
 *
 * So components depend on this interface and never on a transport.
 */
export interface TrawlTransport {
  /** Names the transport, for diagnostics and for the UI to disclose it. */
  readonly kind: 'wails' | 'http';

  /**
   * The build identity of the engine actually answering.
   *
   * Both transports read it from `pkg/version`, so the desktop app and a
   * browser pointed at a server report the same thing for the same build —
   * and a browser pointed at an older server reports that server, which is
   * the useful answer.
   */
  getVersion(): Promise<BuildInfo | null>;
  checkForUpdate(): Promise<UpdateStatusUI | null>;

  /**
   * Opens an external URL in the user's system browser (using Wails
   * Browser.OpenURL on desktop so WKWebView does not swallow target="_blank").
   */
  openExternalUrl?(url: string): Promise<void>;

  // Scan profiles (Change 027)
  getProfiles(): Promise<ScanProfileUI[]>;
  getProfile(id: string): Promise<ScanProfileUI | null>;
  createProfile(req: CreateProfileRequestUI): Promise<ScanProfileUI>;
  updateProfile(id: string, req: UpdateProfileRequestUI): Promise<ScanProfileUI>;
  duplicateProfile(id: string, newName?: string): Promise<ScanProfileUI>;
  deleteProfile(id: string): Promise<void>;
  getActiveProfileId(): Promise<string>;
  setActiveProfileId(id: string): Promise<void>;
  /** Sets the client-side profile header for per-tab isolation on HTTP. */
  setClientProfileId?(id: string): void;

  getAssets(status?: string): Promise<any[]>;

  /**
   * Deletes an asset and everything recorded against it.
   *
   * Discovery is high-fidelity, so assets are not held for approval; removal
   * is the operator's only ruling on an asset.
   */
  removeAsset(id: string): Promise<void>;
  getFindings(assetId: string): Promise<any[]>;
  getSecretFindings(repoUrl?: string): Promise<any[]>;
  getEmailPostures(): Promise<EmailPostureUI[]>;
  getRegressions(): Promise<any[]>;
  getCalibrationReport(experimentId: string, confidence?: number): Promise<CalibrationReportRow[]>;
  getCalibrationExperiments(): Promise<CalibrationExperiment[]>;
  createCalibrationExperiment(label: string): Promise<CalibrationExperiment>;
  getFeedStatuses(): Promise<FeedStatusUI[]>;
  refreshFeeds(epssThreshold?: number): Promise<FeedStatusUI[]>;
  /** Refreshes one catalogue (cisa-kev, epss or nvd) without fetching the others. */
  refreshFeed(feed: string, epssThreshold?: number): Promise<FeedStatusUI[]>;
  getAssetSoftware(assetId?: string): Promise<AssetSoftwareUI[]>;
  getSoftwareCoverage(assetId?: string): Promise<SoftwareCoverageUI[]>;
  refreshCandidates(force?: boolean): Promise<CandidateRefreshSummaryUI | null>;
  getAssetContactPanel(assetId: string, excludedFactors?: string[]): Promise<AssetContactPanelUI | null>;
  getWeaknessContactAggregations(): Promise<InstanceAggregationUI[]>;

  /**
   * The unified findings list across every source (Change 025).
   *
   * Unlike the legacy `getFindings`, the read paths below reject when they
   * cannot answer. An empty index and a failed request render identically as
   * an empty list, and only one of them is a statement about the estate.
   */
  getFindingIndex(filter?: FindingFilter): Promise<FindingSummary[]>;

  /**
   * One finding with its explanation, timeline and provenance, or null when
   * the key is unknown (the address may come from another installation, or the
   * data may have been erased).
   */
  getFindingDetail(key: string): Promise<FindingDetail | null>;

  /**
   * What changed between two runs. Both are optional: an omitted `to` is the
   * latest run and an omitted `from` is the run immediately before `to`.
   */
  getFindingChanges(from?: string, to?: string): Promise<ChangeSet>;

  /** The run ledger, newest first. */
  getScanRuns(): Promise<ScanRunView[]>;

  /**
   * Per-run summaries, oldest first, from `since` (RFC 3339) or from the
   * beginning when empty. These are the only source for trend lines.
   */
  getHistorySummary(since?: string): Promise<HistoryPoint[]>;

  getAssessments(): Promise<DomainAssessment[]>;
  getAssessment(domain: string): Promise<DomainAssessment | null>;
  assessDomain(domain: string, opts?: AssessOptionsUI): Promise<DomainAssessment | null>;
  probeDiscoveredServices(profile: 'most-common' | 'extended'): Promise<void>;

  getScope(): Promise<Scope | null>;
  saveScope(scope: Scope): Promise<void>;

  triggerScan(domain: string, repoUrl: string): Promise<void>;

  /**
   * Immediately cancels any active scans running for the active profile and
   * returns the number of in-flight target scans signalled to stop.
   */
  cancelScan(): Promise<number>;

  /**
   * Erases everything the engine discovered, preserving configuration and
   * authorised scope.
   *
   * It rejects when the erasure fails. A caller must be able to tell the
   * operator the truth about a destructive action, and a signature that
   * cannot fail would force it to claim success unconditionally.
   */
  eraseDiscoveredData(): Promise<void>;

  /**
   * Searches certificate transparency logs for domains related to the
   * authorised ones, returning them as proposals.
   *
   * This assesses nothing and touches none of the discovered domains. It is
   * the "discover" half of discover-then-authorise, and is safe to run
   * speculatively precisely because it is inert.
   */
  discoverRelatedDomains(options: DiscoveryOptions): Promise<DiscoveryResult>;

  /** Brings proposals into the authorised scope, making them assessable. */
  authoriseProposedDomains(domains: string[]): Promise<void>;

  /** Rules proposals out and remembers the decision, so they do not return. */
  dismissProposedDomains(domains: string[]): Promise<void>;

  /** Returns a dismissed domain to consideration, undoing a dismissal. */
  restoreDismissedDomain(domain: string): Promise<void>;

  /** The domains previously ruled out. */
  getDismissedDomains(): Promise<string[]>;

  /**
   * Subscribes to a backend event, returning an unsubscribe function.
   *
   * Both transports deliver the same event names and payloads — the Wails
   * runtime emits them directly, the HTTP transport receives them as
   * Server-Sent Events — so a component that reacts to `scan:progress` needs
   * no knowledge of which one is beneath it.
   */
  on(event: string, handler: (payload: any) => void): () => void;
}
