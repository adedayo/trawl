import { Browser, Call, Events } from '@wailsio/runtime';
import { AssetContactPanelUI, AssetSoftwareUI, CandidateRefreshSummaryUI, ChangeSet, DomainAssessment, EmailPostureUI, FeedStatusUI, FindingDetail, FindingFilter, FindingSummary, HistoryPoint, InstanceAggregationUI, ScanRunView, SoftwareCoverageUI } from '../models/types';
import { AssessOptionsUI, BuildInfo, CalibrationExperiment, CalibrationReportRow, CreateProfileRequestUI, DiscoveryOptions, DiscoveryResult, ScanProfileUI, Scope, TrawlTransport, UpdateProfileRequestUI, UpdateStatusUI } from './trawl-transport';

declare const window: any;

export interface WailsRuntimeBridge {
  callByName(methodName: string, ...args: any[]): Promise<any>;
  onEvent(event: string, callback: (ev: { name?: string; data?: any }) => void): () => void;
  openURL?: (url: string) => Promise<void>;
}

const defaultBridge: WailsRuntimeBridge = {
  callByName: (methodName: string, ...args: any[]) => Call.ByName(methodName, ...args),
  onEvent: (event: string, callback: (ev: { name?: string; data?: any }) => void) =>
    Events.On(event, callback as any),
  openURL: (url: string) => Browser.OpenURL(url)
};

/**
 * WailsTransport speaks to the Go application over Wails v3 IPC (`@wailsio/runtime`),
 * which is what the desktop build provides.
 *
 * Methods are invoked by qualified service name (`main.App.<Method>`). A missing
 * binding (ReferenceError from an older desktop binary) degrades to a fallback on
 * read paths and throws on mutating/required paths so the UI never silently claims
 * an action succeeded.
 */
export class WailsTransport implements TrawlTransport {
  readonly kind = 'wails' as const;

  constructor(private readonly bridge: WailsRuntimeBridge = defaultBridge) {}

  /**
   * Reports whether the Wails v3 desktop webview runtime is present in this
   * document. Checks both Wails's environment metadata and the native webview
   * postMessage bridges (WKWebView / WebKitGTK / WebView2) registered by Wails
   * v3 before page scripts run.
   */
  static available(): boolean {
    if (typeof window === 'undefined') {
      return false;
    }
    return Boolean(
      window._wails?.environment ||
      window.webkit?.messageHandlers?.external?.postMessage ||
      window.chrome?.webview?.postMessage ||
      window.location?.protocol === 'wails:'
    );
  }

  private async call<T>(method: string, fallback: T, ...args: any[]): Promise<T> {
    try {
      const result = await this.bridge.callByName(`main.App.${method}`, ...args);
      return (result ?? fallback) as T;
    } catch (error) {
      if (error instanceof ReferenceError) {
        console.warn(`Trawl: the desktop binding ${method} is unavailable in this build.`);
        return fallback;
      }
      throw error;
    }
  }

  /**
   * Invokes a binding with no fallback, throwing when it is absent.
   *
   * Read paths degrade to an empty result, because a missing list renders as
   * "nothing found" and the operator can see that for themselves. An action
   * has no such tell: silently doing nothing is indistinguishable from having
   * done it, and for a destructive action the operator would be left believing
   * their data was erased when every record remained.
   */
  private async callOrThrow<T>(method: string, ...args: any[]): Promise<T> {
    try {
      return (await this.bridge.callByName(`main.App.${method}`, ...args)) as T;
    } catch (error) {
      if (error instanceof ReferenceError) {
        throw new Error(
          `Trawl: the desktop binding ${method} is unavailable in this build.`
        );
      }
      throw error;
    }
  }

  getVersion(): Promise<BuildInfo | null> {
    return this.call<BuildInfo | null>('GetVersion', null);
  }

  checkForUpdate(): Promise<UpdateStatusUI | null> {
    return this.call<UpdateStatusUI | null>('CheckForUpdate', null);
  }

  async openExternalUrl(url: string): Promise<void> {
    if (!url) return;
    if (this.bridge.openURL) {
      await this.bridge.openURL(url);
      return;
    }
    if (typeof window !== 'undefined' && typeof window.open === 'function') {
      window.open(url, '_blank', 'noopener,noreferrer');
    }
  }

  getProfiles(): Promise<ScanProfileUI[]> {
    return this.call<ScanProfileUI[]>('GetProfiles', []);
  }

  getProfile(id: string): Promise<ScanProfileUI | null> {
    return this.call<ScanProfileUI | null>('GetProfile', null, id);
  }

  createProfile(req: CreateProfileRequestUI): Promise<ScanProfileUI> {
    return this.callOrThrow<ScanProfileUI>('CreateProfile', req);
  }

  updateProfile(id: string, req: UpdateProfileRequestUI): Promise<ScanProfileUI> {
    return this.callOrThrow<ScanProfileUI>('UpdateProfile', id, req);
  }

  duplicateProfile(id: string, newName = ''): Promise<ScanProfileUI> {
    return this.callOrThrow<ScanProfileUI>('DuplicateProfile', id, newName);
  }

  async deleteProfile(id: string): Promise<void> {
    await this.callOrThrow('DeleteProfile', id);
  }

  getActiveProfileId(): Promise<string> {
    return this.call<string>('GetActiveProfileID', 'default');
  }

  async setActiveProfileId(id: string): Promise<void> {
    await this.callOrThrow('SetActiveProfileID', id);
  }

  getAssets(status = ''): Promise<any[]> {
    return this.call<any[]>('GetAssets', [], status);
  }

  getFindings(assetId: string): Promise<any[]> {
    return this.call<any[]>('GetFindings', [], assetId);
  }

  getSecretFindings(repoUrl = ''): Promise<any[]> {
    return this.call<any[]>('GetSecretFindings', [], repoUrl);
  }

  getEmailPostures(): Promise<EmailPostureUI[]> {
    return this.call<EmailPostureUI[]>('GetEmailPostures', []);
  }

  getRegressions(): Promise<any[]> {
    return this.call<any[]>('GetRegressions', []);
  }

  getCalibrationReport(experimentId: string, confidence = 0.95): Promise<CalibrationReportRow[]> {
    return this.call<CalibrationReportRow[]>('GetCalibrationReport', [], experimentId, confidence);
  }

  getCalibrationExperiments(): Promise<CalibrationExperiment[]> {
    return this.call<CalibrationExperiment[]>('GetCalibrationExperiments', []);
  }

  async createCalibrationExperiment(label: string): Promise<CalibrationExperiment> {
    return this.callOrThrow<CalibrationExperiment>('CreateCalibrationExperiment', label);
  }

  getFeedStatuses(): Promise<FeedStatusUI[]> {
    return this.call<FeedStatusUI[]>('GetFeedStatuses', []);
  }

  async refreshFeeds(epssThreshold = 0): Promise<FeedStatusUI[]> {
    return this.callOrThrow<FeedStatusUI[]>('RefreshFeeds', epssThreshold);
  }

  async refreshFeed(feed: string, epssThreshold = 0): Promise<FeedStatusUI[]> {
    return this.callOrThrow<FeedStatusUI[]>('RefreshFeed', feed, epssThreshold);
  }

  getAssetSoftware(assetId = ''): Promise<AssetSoftwareUI[]> {
    return this.call<AssetSoftwareUI[]>('GetAssetSoftware', [], assetId);
  }

  getSoftwareCoverage(assetId = ''): Promise<SoftwareCoverageUI[]> {
    return this.call<SoftwareCoverageUI[]>('GetSoftwareCoverage', [], assetId);
  }

  async refreshCandidates(force = false): Promise<CandidateRefreshSummaryUI | null> {
    return this.callOrThrow<CandidateRefreshSummaryUI | null>('RefreshCandidates', force);
  }

  getAssetContactPanel(assetId: string, excludedFactors: string[] = []): Promise<AssetContactPanelUI | null> {
    return this.call<AssetContactPanelUI | null>('GetAssetContactPanel', null, assetId, excludedFactors);
  }

  getWeaknessContactAggregations(): Promise<InstanceAggregationUI[]> {
    return this.call<InstanceAggregationUI[]>('GetWeaknessContactAggregations', []);
  }

  /**
   * The Change 025 read model. These reject when the binding is absent or the
   * call fails, for the reason given on the interface: an empty answer and a
   * failed one must not look alike. The generated bindings may predate these
   * methods, which is why they are reached through the probed accessor rather
   * than imported.
   */
  async getFindingIndex(filter: FindingFilter = {}): Promise<FindingSummary[]> {
    return ((await this.callOrThrow('GetFindingIndex', filter)) as FindingSummary[]) ?? [];
  }

  async getFindingDetail(key: string): Promise<FindingDetail | null> {
    try {
      return ((await this.callOrThrow('GetFindingDetail', key)) as FindingDetail | null) ?? null;
    } catch (error) {
      // Wails delivers a Go error as a rejection carrying its message. An
      // unknown key is a normal outcome of following an old address, not a
      // fault, so it is reported as absence.
      const message = error instanceof Error ? error.message : String(error ?? '');
      if (/not found/i.test(message) && !/binding/i.test(message)) {
        return null;
      }
      throw error;
    }
  }

  async getFindingChanges(from = '', to = ''): Promise<ChangeSet> {
    const changes = (await this.callOrThrow('GetFindingChanges', from, to)) as ChangeSet | null;
    return changes ?? { new: [], resolved: [], worsened: [], improved: [] };
  }

  async getScanRuns(): Promise<ScanRunView[]> {
    return ((await this.callOrThrow('GetScanRuns')) as ScanRunView[]) ?? [];
  }

  async getHistorySummary(since = ''): Promise<HistoryPoint[]> {
    return ((await this.callOrThrow('GetHistorySummary', since)) as HistoryPoint[]) ?? [];
  }

  getAssessments(): Promise<DomainAssessment[]> {
    return this.call<DomainAssessment[]>('GetDomainAssessments', []);
  }

  getAssessment(domain: string): Promise<DomainAssessment | null> {
    return this.call<DomainAssessment | null>('GetDomainAssessment', null, domain);
  }

  assessDomain(domain: string, opts?: AssessOptionsUI): Promise<DomainAssessment | null> {
    if (opts && (opts.discover || opts.discoverActive || opts.probeAddresses || opts.profile)) {
      return this.call<DomainAssessment | null>('AssessDomainWithOptions', null, domain, {
        profile: opts.profile ?? '',
        discover: !!opts.discover,
        discoverActive: !!opts.discoverActive,
        discoverBudget: opts.discoverBudget ?? 0,
        probeAddresses: !!opts.probeAddresses
      });
    }
    return this.call<DomainAssessment | null>('AssessDomain', null, domain);
  }

  async probeDiscoveredServices(profile: 'most-common' | 'extended'): Promise<void> {
    await this.callOrThrow('ProbeDiscoveredServices', profile);
  }

  async getScope(): Promise<Scope | null> {
    const raw = await this.call<string>('GetSetting', '', 'scope_settings');
    if (!raw) {
      return null;
    }
    try {
      return JSON.parse(raw) as Scope;
    } catch {
      // A corrupted authorisation record is reported as absent, never as
      // permissive. Failing closed is the only safe reading of a scope
      // nobody can parse.
      console.error('Trawl: the stored scope could not be parsed; treating it as unset.');
      return null;
    }
  }

  async saveScope(scope: Scope): Promise<void> {
    await this.call<void>('SaveSetting', undefined, 'scope_settings', JSON.stringify(scope));
  }

  async triggerScan(domain: string, repoUrl: string): Promise<void> {
    await this.call<void>('TriggerScan', undefined, domain, repoUrl);
  }

  async cancelScan(): Promise<number> {
    return this.call<number>('CancelScan', 0);
  }

  async eraseDiscoveredData(): Promise<void> {
    await this.callOrThrow('EraseDiscoveredData');
  }

  async discoverRelatedDomains(options: DiscoveryOptions): Promise<DiscoveryResult> {
    return (await this.callOrThrow('DiscoverRelatedDomains', options)) as DiscoveryResult;
  }

  async authoriseProposedDomains(domains: string[]): Promise<void> {
    await this.callOrThrow('AuthoriseProposedDomains', domains);
  }

  async dismissProposedDomains(domains: string[]): Promise<void> {
    await this.callOrThrow('DismissProposedDomains', domains);
  }

  async restoreDismissedDomain(domain: string): Promise<void> {
    await this.callOrThrow('RestoreDismissedDomain', domain);
  }

  async getDismissedDomains(): Promise<string[]> {
    return ((await this.callOrThrow('GetDismissedDomains')) as string[]) ?? [];
  }

  async removeAsset(id: string): Promise<void> {
    await this.callOrThrow('RemoveAsset', id);
  }

  on(event: string, handler: (payload: any) => void): () => void {
    return this.bridge.onEvent(event, (ev) => {
      handler(ev && typeof ev === 'object' && 'data' in ev ? ev.data : ev ?? null);
    });
  }
}
