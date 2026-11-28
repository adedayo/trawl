import { AssetContactPanelUI, AssetSoftwareUI, CandidateRefreshSummaryUI, ChangeSet, DomainAssessment, EmailPostureUI, FeedStatusUI, FindingDetail, FindingFilter, FindingSummary, HistoryPoint, InstanceAggregationUI, ScanRunView, SoftwareCoverageUI } from '../models/types';
import { AssessOptionsUI, BuildInfo, CalibrationExperiment, CalibrationReportRow, CreateProfileRequestUI, DiscoveryOptions, DiscoveryResult, ScanProfileUI, Scope, TrawlTransport, UpdateProfileRequestUI, UpdateStatusUI } from './trawl-transport';

/**
 * HttpTransport speaks to the headless Trawl server over its REST API and
 * Server-Sent Events stream. It is what the container deployment uses, where
 * no Wails runtime exists.
 *
 * The base URL is relative by default because nginx proxies /api and the
 * event stream to the server, so the dashboard is same-origin and needs no
 * CORS configuration and no credentials in the browser.
 */
export class HttpTransport implements TrawlTransport {
  readonly kind = 'http' as const;

  private source?: EventSource;

  /**
   * Whether the stream is currently known to be down.
   *
   * Held so that `stream:down` and `stream:up` are edges rather than repeated
   * announcements. EventSource fires onerror on every failed retry, and a
   * subscriber that reloaded on each one would hammer the backend hardest at
   * exactly the moment it is least able to answer.
   */
  private streamDown = false;
  private readonly handlers = new Map<string, Set<(payload: any) => void>>();
  private profileId = 'default';

  constructor(private readonly baseUrl: string = '') {}

  setClientProfileId(id: string): void {
    this.profileId = (id || 'default').trim() || 'default';
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    return {
      Accept: 'application/json',
      'X-Trawl-Profile': this.profileId,
      ...(extra ?? {})
    };
  }

  private url(path: string): string {
    return `${this.baseUrl}${path}`;
  }

  private async get<T>(path: string, fallback: T): Promise<T> {
    try {
      const response = await fetch(this.url(path), {
        headers: this.headers()
      });
      if (!response.ok) {
        console.error(`Trawl: GET ${path} failed with ${response.status}`);
        return fallback;
      }
      return ((await response.json()) as T) ?? fallback;
    } catch (e) {
      console.error(`Trawl: GET ${path} failed:`, e);
      return fallback;
    }
  }

  private async send<T>(method: string, path: string, body?: unknown, fallback?: T): Promise<T | undefined> {
    try {
      const response = await fetch(this.url(path), {
        method,
        headers: this.headers({ 'Content-Type': 'application/json' }),
        body: body === undefined ? undefined : JSON.stringify(body)
      });
      if (!response.ok) {
        console.error(`Trawl: ${method} ${path} failed with ${response.status}`);
        return fallback;
      }
      if (response.status === 204) {
        return fallback;
      }
      return ((await response.json()) as T) ?? fallback;
    } catch (e) {
      console.error(`Trawl: ${method} ${path} failed:`, e);
      return fallback;
    }
  }

  getVersion(): Promise<BuildInfo | null> {
    return this.get<BuildInfo | null>('/api/v1/version', null);
  }

  checkForUpdate(): Promise<UpdateStatusUI | null> {
    return this.get<UpdateStatusUI | null>('/api/v1/update', null);
  }

  async openExternalUrl(url: string): Promise<void> {
    if (!url || typeof window === 'undefined' || typeof window.open !== 'function') {
      return;
    }
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  getProfiles(): Promise<ScanProfileUI[]> {
    return this.get<ScanProfileUI[]>('/api/v1/profiles', []);
  }

  getProfile(id: string): Promise<ScanProfileUI | null> {
    return this.get<ScanProfileUI | null>(`/api/v1/profiles/${encodeURIComponent(id)}`, null);
  }

  async createProfile(req: CreateProfileRequestUI): Promise<ScanProfileUI> {
    const response = await fetch(this.url('/api/v1/profiles'), {
      method: 'POST',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(req)
    });
    if (!response.ok) {
      const msg = await this.errorMessage(response, `creating profile failed with ${response.status}`);
      throw new Error(msg);
    }
    return (await response.json()) as ScanProfileUI;
  }

  async updateProfile(id: string, req: UpdateProfileRequestUI): Promise<ScanProfileUI> {
    const response = await fetch(this.url(`/api/v1/profiles/${encodeURIComponent(id)}`), {
      method: 'PUT',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(req)
    });
    if (!response.ok) {
      const msg = await this.errorMessage(response, `updating profile failed with ${response.status}`);
      throw new Error(msg);
    }
    return (await response.json()) as ScanProfileUI;
  }

  async duplicateProfile(id: string, newName = ''): Promise<ScanProfileUI> {
    const response = await fetch(this.url(`/api/v1/profiles/${encodeURIComponent(id)}/duplicate`), {
      method: 'POST',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ name: newName })
    });
    if (!response.ok) {
      const msg = await this.errorMessage(response, `duplicating profile failed with ${response.status}`);
      throw new Error(msg);
    }
    return (await response.json()) as ScanProfileUI;
  }

  async deleteProfile(id: string): Promise<void> {
    const response = await fetch(this.url(`/api/v1/profiles/${encodeURIComponent(id)}`), {
      method: 'DELETE',
      headers: this.headers()
    });
    if (!response.ok) {
      const msg = await this.errorMessage(response, `deleting profile failed with ${response.status}`);
      throw new Error(msg);
    }
  }

  async getActiveProfileId(): Promise<string> {
    const res = await this.get<{ profileId?: string } | null>('/api/v1/profiles/active', null);
    return res?.profileId || 'default';
  }

  async setActiveProfileId(id: string): Promise<void> {
    this.setClientProfileId(id);
    const response = await fetch(this.url('/api/v1/profiles/active'), {
      method: 'PUT',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ profileId: id })
    });
    if (!response.ok) {
      const msg = await this.errorMessage(response, `switching profile failed with ${response.status}`);
      throw new Error(msg);
    }
  }

  private async errorMessage(response: Response, fallback: string): Promise<string> {
    try {
      const data = (await response.json()) as { error?: string };
      if (data?.error) {
        return data.error;
      }
    } catch {
      // ignore non-JSON error bodies
    }
    return `Trawl: ${fallback}`;
  }

  getAssets(status = ''): Promise<any[]> {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    return this.get<any[]>(`/api/v1/assets${query}`, []);
  }

  getFindings(assetId: string): Promise<any[]> {
    const query = assetId ? `?assetId=${encodeURIComponent(assetId)}` : '';
    return this.get<any[]>(`/api/v1/findings${query}`, []);
  }

  getSecretFindings(repoUrl = ''): Promise<any[]> {
    const query = repoUrl ? `?repoUrl=${encodeURIComponent(repoUrl)}` : '';
    return this.get<any[]>(`/api/v1/secret-findings${query}`, []);
  }

  getEmailPostures(): Promise<EmailPostureUI[]> {
    return this.get<EmailPostureUI[]>('/api/v1/email-postures', []);
  }

  getRegressions(): Promise<any[]> {
    return this.get<any[]>('/api/v1/regressions', []);
  }

  getCalibrationReport(experimentId: string, confidence = 0.95): Promise<CalibrationReportRow[]> {
    return this.get<CalibrationReportRow[]>(`/api/v1/calibration/report?experiment=${encodeURIComponent(experimentId)}&confidence=${confidence}`, []);
  }

  getCalibrationExperiments(): Promise<CalibrationExperiment[]> {
    return this.get<CalibrationExperiment[]>('/api/v1/calibration/experiments', []);
  }

  async createCalibrationExperiment(label: string): Promise<CalibrationExperiment> {
    const response = await fetch(this.url('/api/v1/calibration/experiments'), {
      method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify({ label })
    });
    if (!response.ok) throw new Error(`Trawl: creating calibration experiment failed with ${response.status}`);
    return (await response.json()) as CalibrationExperiment;
  }

  getFeedStatuses(): Promise<FeedStatusUI[]> {
    return this.get<FeedStatusUI[]>('/api/v1/feeds', []);
  }

  getAssetSoftware(assetId = ''): Promise<AssetSoftwareUI[]> {
    const query = assetId ? `?assetId=${encodeURIComponent(assetId)}` : '';
    return this.get<AssetSoftwareUI[]>(`/api/v1/software${query}`, []);
  }

  getSoftwareCoverage(assetId = ''): Promise<SoftwareCoverageUI[]> {
    const query = assetId ? `?assetId=${encodeURIComponent(assetId)}` : '';
    return this.get<SoftwareCoverageUI[]>(`/api/v1/software/coverage${query}`, []);
  }

  async refreshCandidates(force = false): Promise<CandidateRefreshSummaryUI | null> {
    const response = await fetch(this.url('/api/v1/candidates/refresh'), {
      method: 'POST',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ force })
    });
    if (!response.ok) {
      throw new Error(`Trawl: refreshing software candidates failed with ${response.status}`);
    }
    return ((await response.json()) as CandidateRefreshSummaryUI) ?? null;
  }

  refreshFeeds(epssThreshold = 0): Promise<FeedStatusUI[]> {
    return this.postRefresh({ epssThreshold });
  }

  refreshFeed(feed: string, epssThreshold = 0): Promise<FeedStatusUI[]> {
    return this.postRefresh({ epssThreshold, feeds: [feed] });
  }

  private async postRefresh(body: { epssThreshold: number; feeds?: string[] }): Promise<FeedStatusUI[]> {
    const response = await fetch(this.url('/api/v1/feeds/refresh'), {
      method: 'POST',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(body)
    });
    if (!response.ok && response.status !== 207) {
      throw new Error(`Trawl: refreshing vulnerability feeds failed with ${response.status}`);
    }
    const payload = (await response.json()) as { feeds?: FeedStatusUI[]; error?: string };
    return payload.feeds ?? [];
  }

  getAssetContactPanel(assetId: string, excludedFactors: string[] = []): Promise<AssetContactPanelUI | null> {
    const query = excludedFactors.length > 0 ? `?exclude=${encodeURIComponent(excludedFactors.join(','))}` : '';
    return this.get<AssetContactPanelUI | null>(`/api/v1/contact/assets/${encodeURIComponent(assetId)}${query}`, null);
  }

  getWeaknessContactAggregations(): Promise<InstanceAggregationUI[]> {
    return this.get<InstanceAggregationUI[]>('/api/v1/contact/weaknesses', []);
  }

  /**
   * A read that rejects on failure instead of returning a fallback.
   *
   * `get` swallows errors and answers with an empty value, which is right for
   * the older views whose emptiness the operator can see for themselves. The
   * findings index, history and change views are different: "no findings" is a
   * strong statement, and it must never be the accidental result of a request
   * that failed.
   */
  private async getOrThrow<T>(path: string): Promise<T | undefined> {
    const response = await fetch(this.url(path), { headers: this.headers() });
    if (response.status === 404) {
      return undefined;
    }
    if (!response.ok) {
      throw new Error(`Trawl: GET ${path} failed with ${response.status}`);
    }
    return (await response.json()) as T;
  }

  private static query(params: Record<string, string | undefined>): string {
    const parts = Object.entries(params)
      .filter(([, value]) => !!value)
      .map(([name, value]) => `${name}=${encodeURIComponent(value as string)}`);
    return parts.length > 0 ? `?${parts.join('&')}` : '';
  }

  async getFindingIndex(filter: FindingFilter = {}): Promise<FindingSummary[]> {
    const query = HttpTransport.query({
      status: filter.status,
      severity: filter.severity,
      source: filter.source,
      assetId: filter.assetId,
      changedSince: filter.changedSince
    });
    return (await this.getOrThrow<FindingSummary[]>(`/api/v1/findings/index${query}`)) ?? [];
  }

  async getFindingDetail(key: string): Promise<FindingDetail | null> {
    // The key is URL-safe by contract; it is encoded anyway so an address typed
    // by hand cannot alter the path.
    return (await this.getOrThrow<FindingDetail>(`/api/v1/findings/${encodeURIComponent(key)}`)) ?? null;
  }

  async getFindingChanges(from = '', to = ''): Promise<ChangeSet> {
    const query = HttpTransport.query({ from, to });
    const changes = await this.getOrThrow<ChangeSet>(`/api/v1/findings/changes${query}`);
    return changes ?? { new: [], resolved: [], worsened: [], improved: [] };
  }

  async getScanRuns(): Promise<ScanRunView[]> {
    return (await this.getOrThrow<ScanRunView[]>('/api/v1/scans')) ?? [];
  }

  async getHistorySummary(since = ''): Promise<HistoryPoint[]> {
    return (await this.getOrThrow<HistoryPoint[]>(`/api/v1/history/summary${HttpTransport.query({ since })}`)) ?? [];
  }

  getAssessments(): Promise<DomainAssessment[]> {
    return this.get<DomainAssessment[]>('/api/v1/assessments', []);
  }

  getAssessment(domain: string): Promise<DomainAssessment | null> {
    return this.get<DomainAssessment | null>(`/api/v1/assessments/${encodeURIComponent(domain)}`, null);
  }

  async assessDomain(domain: string, opts?: AssessOptionsUI): Promise<DomainAssessment | null> {
    const result = await this.send<DomainAssessment>(
      'POST',
      `/api/v1/assessments/${encodeURIComponent(domain)}`,
      opts
    );
    return result ?? null;
  }

  async probeDiscoveredServices(profile: 'most-common' | 'extended'): Promise<void> {
    await this.send('POST', '/api/v1/service-probes', { profile });
  }

  getScope(): Promise<Scope | null> {
    return this.get<Scope | null>('/api/v1/scope', null);
  }

  async saveScope(scope: Scope): Promise<void> {
    await this.send('PUT', '/api/v1/scope', scope);
  }

  async triggerScan(domain: string, repoUrl: string): Promise<void> {
    await this.send('POST', '/api/v1/scans', { domain, repoUrl });
  }

  async cancelScan(): Promise<number> {
    const res = await this.send<{ cancelled?: number }>('POST', '/api/v1/scans/cancel', {});
    return res?.cancelled ?? 0;
  }

  /**
   * Unlike the other writes, this one propagates failure rather than logging
   * it and returning. The operator is about to be told their estate was
   * erased, and a console message they will never see is not an answer.
   */
  async eraseDiscoveredData(): Promise<void> {
    const response = await fetch(this.url('/api/v1/discovered-data'), {
      method: 'DELETE',
      headers: this.headers()
    });
    if (!response.ok) {
      throw new Error(`Trawl: erasing discovered data failed with ${response.status}`);
    }
  }

  removeAsset(id: string): Promise<void> {
    return this.mutate('DELETE', `/api/v1/assets/${encodeURIComponent(id)}`);
  }

  /**
   * Discovery propagates failure rather than swallowing it. An empty proposal
   * list and a failed search look identical in the UI, and the difference
   * matters: one means "nothing else is out there", the other means "we do not
   * know". Only an exception can tell them apart.
   */
  async discoverRelatedDomains(options: DiscoveryOptions): Promise<DiscoveryResult> {
    const response = await fetch(this.url('/api/v1/discovery/related'), {
      method: 'POST',
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(options)
    });
    if (!response.ok) {
      throw new Error(`Trawl: discovery failed with ${response.status}`);
    }
    return (await response.json()) as DiscoveryResult;
  }

  async authoriseProposedDomains(domains: string[]): Promise<void> {
    await this.sendOrThrow('POST', '/api/v1/discovery/authorise', { domains });
  }

  async dismissProposedDomains(domains: string[]): Promise<void> {
    await this.sendOrThrow('POST', '/api/v1/discovery/dismiss', { domains });
  }

  async restoreDismissedDomain(domain: string): Promise<void> {
    await this.sendOrThrow('POST', '/api/v1/discovery/restore', { domain });
  }

  getDismissedDomains(): Promise<string[]> {
    return this.get<string[]>('/api/v1/discovery/dismissed', []);
  }

  /**
   * A write that reports failure. The scope-changing calls above must not
   * silently do nothing: authorising a domain is the operator asserting
   * authority, and they have to know whether it took effect.
   */
  private async sendOrThrow(method: string, path: string, body: unknown): Promise<void> {
    const response = await fetch(this.url(path), {
      method,
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(body)
    });
    if (!response.ok) {
      throw new Error(`Trawl: ${method} ${path} failed with ${response.status}`);
    }
  }

  /**
   * Performs a write, throwing on failure.
   *
   * `send` logs and returns a fallback, which suits a fire-and-forget write
   * whose effect the operator will see reflected anyway. An action taken on a
   * specific record is not that: if it fails, the row stays as it was and the
   * only evidence is a console line nobody is reading.
   */
  private async mutate(method: string, path: string, body?: unknown): Promise<void> {
    const response = await fetch(this.url(path), {
      method,
      headers: this.headers({ 'Content-Type': 'application/json' }),
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    if (!response.ok) {
      throw new Error(`Trawl: ${method} ${path} failed with ${response.status}`);
    }
  }

  on(event: string, handler: (payload: any) => void): () => void {
    this.ensureStream();

    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
      // Named SSE events must be registered individually on the EventSource.
      this.source?.addEventListener(event, (e: MessageEvent) => this.dispatch(event, e));
    }
    set.add(handler);

    return () => set!.delete(handler);
  }

  /**
   * Opens the stream lazily and only once. The browser reconnects on its own
   * when the connection drops, which is why this is SSE rather than a socket
   * the application would have to babysit.
   */
  private ensureStream(): void {
    if (this.source || typeof EventSource === 'undefined') {
      return;
    }
    this.source = new EventSource(this.url('/api/v1/events'));
    this.source.onopen = () => {
      // Only announced as a recovery, so a subscriber does not treat the first
      // successful connection as a reconnection and reload needlessly.
      if (this.streamDown) {
        this.streamDown = false;
        this.handlers.get('stream:up')?.forEach(handler => handler(null));
      }
    };
    this.source.onerror = () => {
      // Reported, not repaired: EventSource retries by itself, and a manual
      // reconnect here would race with it and multiply the connections.
      //
      // Reporting it is not optional, though. The browser's retry is silent,
      // and a view that is not told has no way to distinguish a quiet estate
      // from a severed connection — the two look identical on screen, and one
      // of them means everything shown is stale.
      if (!this.streamDown) {
        this.streamDown = true;
        console.warn('Trawl: the event stream dropped; the browser will retry.');
        this.handlers.get('stream:down')?.forEach(handler => handler(null));
      }
    };
  }

  private dispatch(event: string, e: MessageEvent): void {
    let payload: any = null;
    try {
      // The server frames each event as the full bus record; components care
      // only about its payload, which is what Wails delivers too. Attach
      // profileId when present on the envelope so the UI can filter out live
      // events belonging to an inactive profile.
      const parsed = JSON.parse(e.data);
      const rawPayload = parsed?.payload ?? null;
      const profileId: string | undefined = parsed?.profileId;
      if (profileId) {
        if (rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)) {
          payload = { profileId, ...rawPayload };
        } else if (rawPayload === null) {
          payload = { profileId };
        } else {
          payload = rawPayload;
        }
      } else {
        payload = rawPayload;
      }
    } catch {
      payload = null;
    }
    this.handlers.get(event)?.forEach(handler => handler(payload));
  }
}
