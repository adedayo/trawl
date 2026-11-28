import { Component, computed, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { WailsIpcService } from '../../../wails-ipc.service';
import { findingKeyForFinding } from '../../../dashboard/findings';
import {
  coverageBreakdown,
  coverageLabel,
  DEFAULT_COVERAGE_FLOOR,
  estateCoverage,
  ExecutiveActionTarget,
  executiveActionQueue,
  headlinePosture,
  isSnapshotStale,
  kevEnrichmentSummary,
  rankFindings,
  severityBreakdown,
  unresolvedAssessments,
  withheldChecks
} from '../../../dashboard/estate';

/**
 * The executive area: what is exposed, how much of it we have actually looked
 * at, what became worse, and what to do first.
 *
 * Three rules govern this component, and each exists because the obvious
 * alternative is wrong in a way that is hard to detect afterwards.
 *
 * It computes nothing of its own. Every figure comes from the pure functions
 * in dashboard/estate.ts, over the same rows the detail tabs read, so an
 * executive number and its detail view cannot drift apart.
 *
 * Coverage is rendered inside the figure it qualifies, never beside it. A
 * number travels — into a board pack, an email, a screenshot — and a caveat
 * placed next to it does not travel with it. Any design where the reassurance
 * is separable from its qualification will, in practice, separate.
 *
 * It states no monetary value and no probability of compromise. Those require
 * the model packs and loss model of Changes 008-011, and a risk score invented
 * here would be a number with no calibration behind it — which is precisely
 * what the project's sixth guardrail forbids.
 */
@Component({
  selector: 'app-executive',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './executive.html'
})
export class ExecutiveComponent {
  wailsIpc = inject(WailsIpcService);
  theme = this.wailsIpc.theme;

  assets = this.wailsIpc.assets;
  findings = this.wailsIpc.findings;
  assessments = this.wailsIpc.assessments;
  regressions = this.wailsIpc.regressions;
  secretFindings = this.wailsIpc.secretFindings;
  isAuthorized = this.wailsIpc.isAuthorized;
  lastUpdatedAt = this.wailsIpc.lastUpdatedAt;
  streamHealthy = this.wailsIpc.streamHealthy;
  loadError = this.wailsIpc.loadError;

  /**
   * True only before the store has ever been read.
   *
   * Skeletons are shown on the first load and never afterwards. On a refresh
   * the previous figures stay on screen, because replacing a real number with
   * a shimmering placeholder tells the operator less than the slightly stale
   * number it replaced.
   */
  readonly isLoading = computed(
    () => this.wailsIpc.loadState() === 'loading' && this.lastUpdatedAt() === null
  );

  /** True when the last load failed, in whole or in part. */
  readonly hasLoadError = computed(() => this.wailsIpc.loadState() === 'error');

  /** The floor beneath which no headline figure is offered. */
  readonly coverageFloor = signal(DEFAULT_COVERAGE_FLOOR);

  /** How many ranked findings to show before the operator asks for more. */
  private readonly rankedLimit = signal(5);

  readonly floorPercent = computed(() => Math.round(this.coverageFloor() * 100));

  readonly posture = computed(() => headlinePosture(this.assessments(), this.coverageFloor()));

  readonly coverage = computed(() => estateCoverage(this.assessments()));

  readonly breakdown = computed(() => coverageBreakdown(this.assessments()));

  readonly severity = computed(() => severityBreakdown(this.findings()));

  readonly activeProfileName = this.wailsIpc.activeProfileName;

  /**
   * Four-state SVG donut ring segments around a circle of r = 42
   * (circumference ≈ 263.89). Each state gets its own distinct colour so
   * "could not tell" and "not checked" are always visually unmistakable.
   */
  readonly donutCircumference = 2 * Math.PI * 42;

  readonly donutSegments = computed(() => {
    const b = this.breakdown();
    const C = this.donutCircumference;
    if (b.total === 0) {
      return {
        ok: { len: 0, offset: 0 },
        notFound: { len: 0, offset: 0 },
        checkFailed: { len: 0, offset: 0 },
        notChecked: { len: C, offset: 0 }
      };
    }
    const okLen = (b.ok / b.total) * C;
    const nfLen = (b.notFound / b.total) * C;
    const cfLen = (b.checkFailed / b.total) * C;
    const ncLen = Math.max(0, C - okLen - nfLen - cfLen);
    return {
      ok: { len: okLen, offset: 0 },
      notFound: { len: nfLen, offset: -okLen },
      checkFailed: { len: cfLen, offset: -(okLen + nfLen) },
      notChecked: { len: ncLen, offset: -(okLen + nfLen + cfLen) }
    };
  });

  readonly coverageText = computed(() => coverageLabel(this.coverage()));

  readonly actionQueue = computed(() =>
    executiveActionQueue({
      assessments: this.assessments(),
      findings: this.findings(),
      regressions: this.recentRegressions(),
      verifiedSecrets: this.secretFindings().filter(s => s.verified),
      unconfirmedCandidatesCount: this.unconfirmedCandidates().length,
      unconfirmedKevCandidatesCount: this.unconfirmedKevCandidates(),
      feedStatuses: this.wailsIpc.feedStatuses(),
      coverageFloor: this.coverageFloor()
    })
  );

  readonly primaryAction = computed(() => this.actionQueue()[0] ?? null);

  readonly upNextActions = computed(() => this.actionQueue().slice(1, 5));

  readonly healthyCatalogues = computed(
    () => this.feedRows().filter(r => r.hasSnapshot && !r.stale && !r.error).length
  );

  readonly lastScanAt = computed(
    () =>
      this.wailsIpc.scanRuns()[0]?.finishedAt ??
      this.wailsIpc.activeProfile()?.lastScanAt ??
      null
  );

  readonly postureVerdict = computed(() => {
    const p = this.posture();
    const top = this.primaryAction();
    if (top?.urgency === 'urgent') {
      return { label: 'Action needed', tone: 'rose' as const };
    }
    if (!p.available) {
      return {
        label: p.reason === 'nothing-assessed' ? 'Not assessed' : 'Below floor',
        tone: 'amber' as const
      };
    }
    if (this.recentRegressions().length > 0 || p.band === 'weak') {
      return { label: 'Needs attention', tone: 'amber' as const };
    }
    if (p.band === 'adequate') {
      return { label: 'Adequate', tone: 'amber' as const };
    }
    return { label: 'Strong', tone: 'emerald' as const };
  });

  readonly domainCards = computed(() =>
    this.assessments()
      .slice()
      .sort((a, b) => a.domain.localeCompare(b.domain))
      .map(a => {
        const c = a.coverage;
        const total = c?.total ?? 0;
        const ok = c?.ok ?? 0;
        const notFound = c?.notFound ?? 0;
        const checkFailed = c?.checkFailed ?? 0;
        const notChecked = c?.notChecked ?? 0;
        const concluded = ok + notFound;
        const pct = total > 0 ? Math.round((concluded / total) * 100) : 0;
        let statusTone: 'rose' | 'amber' | 'emerald' | 'slate' = 'slate';
        let statusLabel = 'Not assessed';
        if (a.outcome && a.outcome !== 'completed') {
          statusTone = 'amber';
          statusLabel = a.outcome;
        } else if (concluded === 0) {
          statusTone = 'slate';
          statusLabel = 'Not checked';
        } else if (notFound > 0) {
          statusTone = 'rose';
          statusLabel = `${notFound} adverse`;
        } else if (checkFailed > 0 || notChecked > 0) {
          statusTone = 'amber';
          statusLabel = `${pct}% assessed`;
        } else {
          statusTone = 'emerald';
          statusLabel = 'Assessed';
        }
        return {
          assetId: a.assetId,
          domain: a.domain,
          total,
          ok,
          notFound,
          checkFailed,
          notChecked,
          concluded,
          pct,
          statusTone,
          statusLabel,
          assessedAt: a.assessedAt ?? null
        };
      })
  );

  readonly ranked = computed(() => rankFindings(this.findings()));

  readonly topRanked = computed(() => this.ranked().slice(0, this.rankedLimit()));

  readonly withheld = computed(() => withheldChecks(this.assessments()));

  readonly unresolved = computed(() => unresolvedAssessments(this.assessments()));

  readonly activeAssets = computed(() => this.assets().filter(a => a.status === 'active').length);

  readonly kevSummary = computed(() =>
    kevEnrichmentSummary(this.findings(), this.wailsIpc.feedStatuses())
  );

  /**
   * One row per external catalogue, for the "Vulnerability catalogues" list.
   * "Last refreshed" is the last successful consultation of the source;
   * "catalogue retrieved" is when the content in force arrived, and the two
   * differ whenever a refresh found nothing new.
   */
  readonly feedRows = computed(() => {
    const labels: Record<string, string> = {
      'cisa-kev': 'CISA Known Exploited Vulnerabilities',
      epss: 'EPSS exploit-likelihood scores',
      nvd: 'NVD vulnerability details'
    };
    const statuses = this.wailsIpc.feedStatuses();
    return ['cisa-kev', 'epss', 'nvd'].map(feed => {
      const status = statuses.find(s => s.feed === feed);
      return {
        feed,
        label: labels[feed],
        hasSnapshot: !!status?.snapshot,
        checkedAt: status?.lastCheckedAt ?? status?.snapshot?.retrievedAt ?? null,
        retrievedAt: status?.snapshot?.retrievedAt ?? null,
        entries: status?.snapshot?.recordCount ?? null,
        entriesStored: status?.recordsStored ?? false,
        stale: status?.stale ?? false,
        error: status?.lastError ?? null
      };
    });
  });

  readonly verifiedSecrets = computed(() => this.secretFindings().filter(s => s.verified).length);

  /**
   * Unconfirmed software-matched candidates, counted separately from confirmed
   * exposure so version-based matches never inflate confirmed headline figures.
   */
  readonly unconfirmedCandidates = computed(() =>
    this.wailsIpc.findingIndex().filter(f => f.source === 'candidate' && f.status !== 'resolved')
  );

  readonly unconfirmedKevCandidates = computed(() =>
    this.unconfirmedCandidates().filter(f => f.kev).length
  );

  /**
   * Regressions ordered by confirmation recency.
   *
   * Presented apart from new findings throughout, because "this became worse"
   * and "we found this" call for different responses: one is a change to
   * investigate, the other is a backlog item to schedule.
   */
  readonly recentRegressions = computed(() =>
    this.regressions()
      .slice()
      .sort((a, b) => (b.confirmedAt ?? '').localeCompare(a.confirmedAt ?? ''))
  );

  /**
   * True when the estate has been assessed at all.
   *
   * Distinguishes "we found nothing" from "we have not looked", which must
   * never share a rendering. Both present as an empty table, and only one of
   * them is good news.
   */
  readonly hasAssessed = computed(() => this.coverage().concluded > 0);

  /** Whether anything at all has been discovered yet. */
  readonly hasEstate = computed(() => this.assets().length > 0);

  readonly calibrationExperimentId = signal('');
  readonly calibrationExperimentLabel = signal('');

  constructor() {
    void this.wailsIpc.loadCalibrationExperiments();
  }

  loadCalibrationReport(): void {
    const experimentId = this.calibrationExperimentId().trim();
    if (!experimentId) {
      this.wailsIpc.calibrationReportError.set('Enter an experiment identifier first.');
      return;
    }
    void this.wailsIpc.loadCalibrationReport(experimentId);
  }

  async createCalibrationExperiment(): Promise<void> {
    const label = this.calibrationExperimentLabel().trim();
    if (!label) {
      this.wailsIpc.calibrationReportError.set('Enter a label for the new experiment.');
      return;
    }
    try {
      const experiment = await this.wailsIpc.createCalibrationExperiment(label);
      this.calibrationExperimentId.set(experiment.id);
      this.calibrationExperimentLabel.set('');
      await this.wailsIpc.loadCalibrationReport(experiment.id);
    } catch (error) {
      this.wailsIpc.calibrationReportError.set(error instanceof Error ? error.message : 'Experiment could not be created.');
    }
  }

  showAllRanked(): void {
    this.rankedLimit.set(Number.MAX_SAFE_INTEGER);
  }

  goToScope(): void {
    this.wailsIpc.activeTab.set('scope');
  }

  goToFindings(): void {
    this.wailsIpc.activeTab.set('findings');
  }

  openRankedFinding(finding: { id?: string; assetId?: string; title?: string }): void {
    const key = findingKeyForFinding(this.wailsIpc.findingIndex(), finding);
    if (key) {
      this.wailsIpc.openFinding(key);
    }
  }

  goToAssets(focus?: { assetIds?: string[]; domain?: string; showGapsOnly?: boolean }): void {
    this.wailsIpc.openAssetsWithFocus(focus ?? null);
  }

  goToEmail(): void {
    this.wailsIpc.activeTab.set('email');
  }

  goToSecrets(): void {
    this.wailsIpc.activeTab.set('secrets');
  }

  runAction(target: ExecutiveActionTarget): void {
    switch (target.kind) {
      case 'finding':
        this.openRankedFinding(target.finding);
        break;
      case 'findings':
        this.goToFindings();
        break;
      case 'regressions': {
        const el = typeof document !== 'undefined' ? document.getElementById('executive-regressions') : null;
        if (el) {
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } else {
          this.goToEmail();
        }
        break;
      }
      case 'secrets':
        this.goToSecrets();
        break;
      case 'assets':
        this.goToAssets(
          target.assetIds?.length || target.focusDomain || target.showGapsOnly
            ? {
                assetIds: target.assetIds,
                domain: target.focusDomain,
                showGapsOnly: target.showGapsOnly
              }
            : undefined
        );
        break;
      case 'scope':
        this.goToScope();
        break;
      case 'feeds':
        this.refreshFeeds();
        break;
    }
  }

  /** A relative time for the freshness line, so staleness is legible at a glance. */
  relativeTime(iso: string | null): string {
    if (!iso) {
      return 'never';
    }
    const then = new Date(iso).getTime();
    if (Number.isNaN(then)) {
      return 'unknown';
    }
    const seconds = Math.floor((Date.now() - then) / 1000);
    if (seconds < 60) {
      return 'just now';
    }
    if (seconds < 3600) {
      const m = Math.floor(seconds / 60);
      return `${m} minute${m === 1 ? '' : 's'} ago`;
    }
    if (seconds < 86400) {
      const h = Math.floor(seconds / 3600);
      return `${h} hour${h === 1 ? '' : 's'} ago`;
    }
    const d = Math.floor(seconds / 86400);
    return `${d} day${d === 1 ? '' : 's'} ago`;
  }

  /** Human phrasing for a regression's attribute, avoiding raw column names. */
  attributeLabel(attribute: string): string {
    const labels: Record<string, string> = {
      dmarc_policy: 'DMARC policy',
      tls_version: 'TLS version',
      open_ports: 'Open ports',
      http_scheme: 'HTTP scheme',
      spf_policy: 'SPF policy'
    };
    return labels[attribute] ?? attribute.replace(/_/g, ' ');
  }

  epssPercent(epss: number): string {
    return `${(epss * 100).toFixed(1)}%`;
  }

  enrichmentAgeLabel(finding: any, feed: string): { text: string; stale: boolean } {
    const enrichment = finding.enrichments?.find((e: any) => e.feed === feed);
    const retrievedAt =
      enrichment?.snapshot?.retrievedAt ??
      this.wailsIpc.feedStatuses().find(s => s.feed === feed)?.snapshot?.retrievedAt ??
      null;
    if (!retrievedAt) {
      if (enrichment?.state === 'check_failed') {
        return { text: 'check failed', stale: false };
      }
      return { text: 'not checked', stale: false };
    }
    return {
      text: `retrieved ${this.relativeTime(retrievedAt)}`,
      stale: isSnapshotStale(retrievedAt)
    };
  }

  refreshFeeds(): void {
    void this.wailsIpc.refreshFeeds();
  }

  refreshFeed(feed: string): void {
    void this.wailsIpc.refreshFeed(feed);
  }
}
