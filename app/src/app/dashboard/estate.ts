import { CoverageSummary, DomainAssessment, FeedStatusUI, FindingUI } from '../models/types';

/**
 * Estate-level derivation for the executive area.
 *
 * Everything here is a pure function over rows the detail views already read.
 * That is a deliberate constraint rather than a stylistic one: the executive
 * area must never become a second computation. The moment a summary figure is
 * derived its own way — by an analytics endpoint, or by arithmetic embedded in
 * a template — the board slide and the engineer's table can disagree by four,
 * nobody can say which is right, and the tool's credibility goes with it.
 *
 * Keeping the derivation pure also makes it testable without mounting a
 * component, which is what allows the coverage floor and the ranking to be
 * asserted directly rather than inferred from rendered markup.
 */

/** A regression as the backend records it: a tracked attribute that worsened. */
export interface RegressionUI {
  id: string;
  assetId: string;
  attributeType: string;
  previousValue: string;
  currentValue: string;
  consecutiveFails: number;
  confirmedAt: string;
}

/** A check the deployment's egress policy withheld, and why. */
export interface WithheldCheck {
  domain: string;
  checkId: string;
  reason: string;
}

/**
 * The headline posture figure, or the reason there isn't one.
 *
 * `available: false` is a first-class outcome, not an error. Below the
 * coverage floor the honest answer is that the estate has not been assessed
 * enough to summarise, and saying so is more actionable than a hedged number.
 */
export type HeadlinePosture =
  | {
      available: true;
      /** Percentage of assessed controls found sound, 0-100. */
      score: number;
      band: 'strong' | 'adequate' | 'weak';
      coverage: CoverageFigure;
    }
  | {
      available: false;
      reason: 'below-floor' | 'nothing-assessed';
      coverage: CoverageFigure;
      /** Checks that would have to conclude to reach the floor. */
      shortfall: number;
    };

export interface CoverageFigure {
  /** Checks that reached a conclusion. */
  concluded: number;
  /** Checks that were applicable. */
  applicable: number;
  /** concluded / applicable, 0-1. Zero when nothing was applicable. */
  fraction: number;
  /** Attempted but inconclusive — an assessment gap, not a clean result. */
  checkFailed: number;
  /** Never attempted, including everything withheld by policy. */
  notChecked: number;
}

/**
 * The default floor beneath which no headline figure is offered.
 *
 * Configuration rather than a constant in a component, because the right value
 * depends on the estate and because a figure-affecting threshold buried in
 * view code is unauditable. The value in force is displayed alongside the
 * refusal so a deployment cannot quietly lower it to make a number appear.
 */
export const DEFAULT_COVERAGE_FLOOR = 0.6;

const EMPTY_COVERAGE: CoverageFigure = {
  concluded: 0,
  applicable: 0,
  fraction: 0,
  checkFailed: 0,
  notChecked: 0
};

/** Sums per-domain coverage into one estate figure. */
export function estateCoverage(assessments: DomainAssessment[]): CoverageFigure {
  const totals = assessments.reduce(
    (acc, a) => {
      const c: CoverageSummary | undefined = a.coverage;
      if (!c) {
        return acc;
      }
      return {
        applicable: acc.applicable + (c.total ?? 0),
        concluded: acc.concluded + (c.ok ?? 0) + (c.notFound ?? 0),
        checkFailed: acc.checkFailed + (c.checkFailed ?? 0),
        notChecked: acc.notChecked + (c.notChecked ?? 0)
      };
    },
    { applicable: 0, concluded: 0, checkFailed: 0, notChecked: 0 }
  );

  return {
    ...totals,
    fraction: totals.applicable === 0 ? 0 : totals.concluded / totals.applicable
  };
}

/**
 * Derives the headline figure, refusing below the floor.
 *
 * The score is the proportion of *assessed* controls that were found sound.
 * Computing it over assessed controls only, and then gating the whole figure
 * on coverage, keeps the two questions separate: "how healthy is what we
 * looked at" and "how much did we look at". Folding unassessed checks into the
 * denominator would blend them into a single number that answers neither.
 */
export function headlinePosture(
  assessments: DomainAssessment[],
  floor: number = DEFAULT_COVERAGE_FLOOR
): HeadlinePosture {
  const coverage = estateCoverage(assessments);

  if (coverage.applicable === 0 || coverage.concluded === 0) {
    return { available: false, reason: 'nothing-assessed', coverage, shortfall: 0 };
  }

  if (coverage.fraction < floor) {
    const needed = Math.ceil(floor * coverage.applicable) - coverage.concluded;
    return {
      available: false,
      reason: 'below-floor',
      coverage,
      shortfall: Math.max(needed, 0)
    };
  }

  const ok = assessments.reduce((n, a) => n + (a.coverage?.ok ?? 0), 0);
  const score = Math.round((ok / coverage.concluded) * 100);

  return {
    available: true,
    score,
    band: score >= 85 ? 'strong' : score >= 60 ? 'adequate' : 'weak',
    coverage
  };
}

/**
 * Collects checks withheld by the deployment's egress policy.
 *
 * These are surfaced rather than filtered out. They are the operator's own
 * policy decisions made visible, and omitting them would reproduce in the
 * interface exactly the failure the fail-closed path exists to prevent: a
 * check that did not run and nobody was told.
 */
export function withheldChecks(assessments: DomainAssessment[]): WithheldCheck[] {
  const out: WithheldCheck[] = [];
  for (const a of assessments) {
    for (const control of a.controls ?? []) {
      for (const check of control.checks ?? []) {
        if (check.state === 'not_checked' && check.reason) {
          out.push({ domain: a.domain, checkId: check.checkId, reason: check.reason });
        }
      }
    }
  }
  return out.sort((x, y) => x.domain.localeCompare(y.domain) || x.checkId.localeCompare(y.checkId));
}

/** A finding with the deterministic inputs that placed it in the order. */
export interface RankedFinding {
  finding: FindingUI;
  /** Exploited in the wild, per CISA KEV. The strongest single input. */
  kev: boolean;
  /** Probability of exploitation in the next 30 days, per EPSS, 0-1. */
  epss: number;
  severity: FindingUI['severity'];
  /** Position in the order, 1-based, for display and for testing. */
  position: number;
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};

/**
 * Orders open findings by what should be done first.
 *
 * The ordering is deterministic and depends on nothing outside the rows: two
 * operators looking at the same data see the same order. That property is
 * worth more than any particular weighting, because an order that varies
 * between readers cannot be argued with, only trusted or dismissed.
 *
 * Known exploitation dominates, because it is the one input that reports what
 * is actually happening rather than what could. Everything else is a tie-break
 * beneath it.
 */
export function rankFindings(findings: FindingUI[]): RankedFinding[] {
  return findings
    .filter(f => f.status !== 'resolved')
    .slice()
    .sort((a, b) => {
      if (a.kev !== b.kev) {
        return a.kev ? -1 : 1;
      }
      const epssDelta = (b.epssScore ?? 0) - (a.epssScore ?? 0);
      if (Math.abs(epssDelta) > 1e-9) {
        return epssDelta;
      }
      const sevDelta = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (sevDelta !== 0) {
        return sevDelta;
      }
      // A total order, so the list cannot reshuffle between renders of
      // identical data.
      return (a.id ?? '').localeCompare(b.id ?? '');
    })
    .map((finding, i) => ({
      finding,
      kev: finding.kev,
      epss: finding.epssScore ?? 0,
      severity: finding.severity,
      position: i + 1
    }));
}

/** Domains whose last assessment did not complete, with the reason. */
export function unresolvedAssessments(
  assessments: DomainAssessment[]
): { domain: string; outcome: string; error?: string }[] {
  return assessments
    .filter(a => a.outcome && a.outcome !== 'completed')
    .map(a => ({ domain: a.domain, outcome: a.outcome, error: a.error }));
}

/** Formats a coverage fraction for display, always with its denominator. */
export function coverageLabel(c: CoverageFigure): string {
  if (c.applicable === 0) {
    return 'nothing assessed';
  }
  return `${Math.round(c.fraction * 100)}% assessed (${c.concluded}/${c.applicable} checks)`;
}

/**Default staleness window for external vulnerability catalogues (48 hours). */
export const DEFAULT_FEED_STALENESS_MS = 48 * 60 * 60 * 1000;

export interface KevAggregate {
  /** Whether any CISA KEV snapshot has been retrieved. */
  hasCatalogue: boolean;
  /** Open CVE findings confirmed listed in the active KEV snapshot. */
  exploited: number;
  /** Open CVE findings confirmed absent from the active KEV snapshot. */
  knownNotListed: number;
  /** Open CVE findings never checked against KEV — never folded into knownNotListed. */
  notChecked: number;
  /** Open CVE findings whose KEV lookup failed. */
  checkFailed: number;
  /** Total open CVE-bearing findings subject to catalogue enrichment. */
  totalCveFindings: number;
  /** Retrieved timestamp of the active KEV snapshot, if any. */
  retrievedAt: string | null;
  /**
   * When the KEV source was last successfully consulted. Later than
   * `retrievedAt` whenever a refresh found the catalogue unchanged.
   */
  lastCheckedAt: string | null;
  /** Number of entries in the catalogue in force, when known. */
  recordCount: number | null;
  /** True when the active snapshot exceeds the staleness threshold. */
  stale: boolean;
  /** Latest recorded fetch error when a refresh failed while leaving the prior snapshot in force. */
  lastError: string | null;
}

export function isSnapshotStale(
  retrievedAt: string | null | undefined,
  nowMs: number = Date.now(),
  thresholdMs: number = DEFAULT_FEED_STALENESS_MS
): boolean {
  if (!retrievedAt) {
    return false;
  }
  const parsed = new Date(retrievedAt).getTime();
  if (Number.isNaN(parsed)) {
    return false;
  }
  return nowMs - parsed > thresholdMs;
}

/**
 * Computes the four-state KEV enrichment aggregate over open CVE findings.
 *
 * Unchecked findings (`not_checked`) and failed lookups (`check_failed`) are
 * carried explicitly and never contribute to `knownNotListed` or permit a
 * zero `exploited` count to masquerade as full coverage.
 */
export function kevEnrichmentSummary(
  findings: FindingUI[],
  feedStatuses: FeedStatusUI[] = [],
  nowMs: number = Date.now(),
  thresholdMs: number = DEFAULT_FEED_STALENESS_MS
): KevAggregate {
  const kevStatus = feedStatuses.find(s => s.feed === 'cisa-kev');
  let snapshotRetrievedAt: string | null = kevStatus?.snapshot?.retrievedAt ?? null;

  let exploited = 0;
  let knownNotListed = 0;
  let notChecked = 0;
  let checkFailed = 0;
  let totalCveFindings = 0;

  for (const finding of findings) {
    if (finding.status === 'resolved') {
      continue;
    }
    if (!finding.cveId) {
      continue;
    }
    totalCveFindings++;
    const kevEnrichment = finding.enrichments?.find(e => e.feed === 'cisa-kev');
    if (kevEnrichment?.snapshot?.retrievedAt && !snapshotRetrievedAt) {
      snapshotRetrievedAt = kevEnrichment.snapshot.retrievedAt;
    }
    const state = kevEnrichment?.state ?? 'not_checked';
    if (state === 'ok') {
      if (kevEnrichment?.kevListed) {
        exploited++;
      } else {
        knownNotListed++;
      }
    } else if (state === 'not_found') {
      knownNotListed++;
    } else if (state === 'check_failed') {
      checkFailed++;
    } else {
      notChecked++;
    }
  }

  if (!snapshotRetrievedAt) {
    for (const finding of findings) {
      const snap = finding.enrichments?.find(e => e.feed === 'cisa-kev' && e.snapshot?.retrievedAt)?.snapshot;
      if (snap?.retrievedAt) {
        snapshotRetrievedAt = snap.retrievedAt;
        break;
      }
    }
  }

  const stale = kevStatus?.stale ?? isSnapshotStale(snapshotRetrievedAt, nowMs, thresholdMs);
  return {
    hasCatalogue: snapshotRetrievedAt !== null,
    exploited,
    knownNotListed,
    notChecked,
    checkFailed,
    totalCveFindings,
    retrievedAt: snapshotRetrievedAt,
    lastCheckedAt: kevStatus?.lastCheckedAt ?? snapshotRetrievedAt,
    recordCount: kevStatus?.snapshot?.recordCount ?? null,
    stale,
    lastError: kevStatus?.lastError || null
  };
}

/** Four-state check totals across all assessed domains for the posture ring. */
export interface CoverageBreakdown {
  ok: number;
  notFound: number;
  checkFailed: number;
  notChecked: number;
  total: number;
}

export function coverageBreakdown(assessments: DomainAssessment[]): CoverageBreakdown {
  return assessments.reduce<CoverageBreakdown>(
    (acc, a) => {
      const c = a.coverage;
      if (!c) {
        return acc;
      }
      return {
        ok: acc.ok + (c.ok ?? 0),
        notFound: acc.notFound + (c.notFound ?? 0),
        checkFailed: acc.checkFailed + (c.checkFailed ?? 0),
        notChecked: acc.notChecked + (c.notChecked ?? 0),
        total: acc.total + (c.total ?? 0)
      };
    },
    { ok: 0, notFound: 0, checkFailed: 0, notChecked: 0, total: 0 }
  );
}

/** Open confirmed finding counts by severity for the telemetry strip. */
export interface SeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export function severityBreakdown(findings: FindingUI[]): SeverityBreakdown {
  const out: SeverityBreakdown = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  for (const f of findings) {
    if (f.status === 'resolved') {
      continue;
    }
    out.total++;
    switch (f.severity) {
      case 'critical':
        out.critical++;
        break;
      case 'high':
        out.high++;
        break;
      case 'medium':
        out.medium++;
        break;
      case 'low':
        out.low++;
        break;
      default:
        out.info++;
        break;
    }
  }
  return out;
}

export type ActionUrgency = 'urgent' | 'attention' | 'watch' | 'calm';
export type ActionVerb = 'ACT NOW' | 'INVESTIGATE' | 'PATCH' | 'VERIFY' | 'COVERAGE' | 'REFRESH' | 'MONITOR';

export interface ActionChip {
  label?: string;
  value: string;
}

export type ExecutiveActionTarget =
  | { kind: 'finding'; finding: FindingUI }
  | { kind: 'findings' }
  | { kind: 'regressions' }
  | { kind: 'secrets' }
  | { kind: 'assets'; assetIds?: string[]; focusDomain?: string; showGapsOnly?: boolean }
  | { kind: 'scope' }
  | { kind: 'feeds' };

/**
 * One prioritised operator action derived purely from observed estate state.
 * The top item anchors the command hero; subsequent items populate "Up next".
 */
export interface ExecutiveAction {
  id: string;
  position: number;
  urgency: ActionUrgency;
  verb: ActionVerb;
  title: string;
  summary: string;
  chips: ActionChip[];
  primaryCta: string;
  secondaryCta?: string;
  secondaryTarget?: ExecutiveActionTarget;
  target: ExecutiveActionTarget;
}

export interface ExecutiveActionInputs {
  assessments: DomainAssessment[];
  findings: FindingUI[];
  regressions: RegressionUI[];
  verifiedSecrets: Array<{ repoUrl?: string; secretType?: string; filePath?: string }>;
  unconfirmedCandidatesCount: number;
  unconfirmedKevCandidatesCount: number;
  feedStatuses: FeedStatusUI[];
  coverageFloor?: number;
}

/**
 * Derives a deterministic, priority-ordered action queue over observed estate
 * evidence. Never fabricates risk scores, monetary values, or compromise
 * probabilities, and always qualifies calm states with actual coverage.
 */
export function executiveActionQueue(inputs: ExecutiveActionInputs): ExecutiveAction[] {
  const floor = inputs.coverageFloor ?? DEFAULT_COVERAGE_FLOOR;
  const posture = headlinePosture(inputs.assessments, floor);
  const coverage = posture.coverage;
  const ranked = rankFindings(inputs.findings);
  const unresolved = unresolvedAssessments(inputs.assessments);
  const actions: Omit<ExecutiveAction, 'position'>[] = [];

  // 1. Live verified secrets in public history demand immediate revocation.
  if (inputs.verifiedSecrets.length > 0) {
    const n = inputs.verifiedSecrets.length;
    const repos = Array.from(
      new Set(inputs.verifiedSecrets.map(s => s.repoUrl).filter((r): r is string => Boolean(r)))
    );
    const chips: ActionChip[] = repos.slice(0, 3).map(repo => ({
      label: 'REPO',
      value: repo.replace(/^https?:\/\//, '')
    }));
    if (inputs.verifiedSecrets[0]?.secretType) {
      chips.unshift({ label: 'TYPE', value: inputs.verifiedSecrets[0].secretType });
    }
    actions.push({
      id: 'verified-secrets',
      urgency: 'urgent',
      verb: 'ACT NOW',
      title:
        n === 1
          ? '1 verified secret is live in a public repository'
          : `${n} verified secrets are live in public repositories`,
      summary:
        'CheckMate confirmed active credential material in operator-declared public repository history. Revoke and rotate affected credentials before cleaning git history.',
      chips,
      primaryCta: 'Inspect secrets',
      secondaryCta: 'All findings',
      secondaryTarget: { kind: 'findings' },
      target: { kind: 'secrets' }
    });
  }

  // 2. Confirmed findings listed in CISA KEV (exploited in the wild).
  const kevFindings = ranked.filter(r => r.kev);
  if (kevFindings.length > 0) {
    const top = kevFindings[0];
    const n = kevFindings.length;
    const chips: ActionChip[] = [];
    if (top.finding.assetValue) {
      chips.push({ label: 'ASSET', value: top.finding.assetValue });
    }
    if (top.finding.cveId) {
      chips.push({ label: 'CVE', value: top.finding.cveId });
    }
    chips.push({ label: 'KEV', value: 'Exploited in the wild' });
    if (top.epss > 0) {
      chips.push({ label: 'EPSS 30D', value: `${(top.epss * 100).toFixed(1)}%` });
    }
    actions.push({
      id: `kev-${top.finding.id}`,
      urgency: 'urgent',
      verb: 'ACT NOW',
      title:
        n === 1
          ? top.finding.title
          : `${n} KEV-listed exposures are open across your estate`,
      summary:
        n === 1
          ? `Confirmed open on ${top.finding.assetValue || 'the affected asset'} and listed in CISA KEV as actively exploited in the wild.`
          : `Top item: ${top.finding.title} on ${top.finding.assetValue || 'the affected asset'}. Confirmed open findings listed in CISA KEV take precedence over static severity.`,
      chips,
      primaryCta: 'Open finding',
      secondaryCta: 'All findings',
      secondaryTarget: { kind: 'findings' },
      target: { kind: 'finding', finding: top.finding }
    });
  }

  // 3. Confirmed posture regressions (something that used to be fine worsened).
  if (inputs.regressions.length > 0) {
    const latest = inputs.regressions
      .slice()
      .sort((a, b) => (b.confirmedAt ?? '').localeCompare(a.confirmedAt ?? ''))[0];
    const n = inputs.regressions.length;
    const attr = latest.attributeType.replace(/_/g, ' ');
    actions.push({
      id: `regression-${latest.id}`,
      urgency: 'attention',
      verb: 'INVESTIGATE',
      title:
        n === 1
          ? `Confirmed ${attr} regression on ${latest.assetId}`
          : `${n} confirmed posture regressions need investigation`,
      summary:
        `Tracked attribute ${attr} moved from ${latest.previousValue || 'unset'} to ${latest.currentValue || 'unset'}. Regressions are kept apart from new findings because something that used to hold has degraded.`,
      chips: [
        { label: 'ASSET', value: latest.assetId },
        { label: 'PREVIOUS', value: latest.previousValue || 'unset' },
        { label: 'CURRENT', value: latest.currentValue || 'unset' }
      ],
      primaryCta: 'Review regressions',
      secondaryCta: 'View assets',
      secondaryTarget: { kind: 'assets' },
      target: { kind: 'regressions' }
    });
  }

  // 4. Highest-ranked non-KEV critical or high confirmed findings.
  const nonKevSevere = ranked.filter(r => !r.kev && (r.severity === 'critical' || r.severity === 'high'));
  if (nonKevSevere.length > 0) {
    const top = nonKevSevere[0];
    const chips: ActionChip[] = [];
    if (top.finding.assetValue) {
      chips.push({ label: 'ASSET', value: top.finding.assetValue });
    }
    if (top.finding.cveId) {
      chips.push({ label: 'CVE', value: top.finding.cveId });
    }
    chips.push({ label: 'SEVERITY', value: top.severity.toUpperCase() });
    if (top.epss > 0) {
      chips.push({ label: 'EPSS 30D', value: `${(top.epss * 100).toFixed(1)}%` });
    }
    actions.push({
      id: `finding-${top.finding.id}`,
      urgency: top.severity === 'critical' ? 'urgent' : 'attention',
      verb: 'PATCH',
      title: top.finding.title,
      summary:
        nonKevSevere.length === 1
          ? `Confirmed ${top.severity} finding on ${top.finding.assetValue || 'the affected asset'}.`
          : `Highest-ranked of ${nonKevSevere.length} open critical/high confirmed findings on ${top.finding.assetValue || 'the affected asset'}.`,
      chips,
      primaryCta: 'Open finding',
      secondaryCta: 'All findings',
      secondaryTarget: { kind: 'findings' },
      target: { kind: 'finding', finding: top.finding }
    });
  }

  // 5. Coverage below floor or inconclusive / failed checks.
  const gapAssessments = inputs.assessments
    .filter(
      a =>
        (a.coverage?.checkFailed ?? 0) > 0 ||
        (a.coverage?.notChecked ?? 0) > 0 ||
        (a.outcome && a.outcome !== 'completed')
    )
    .slice()
    .sort((a, b) => {
      const failDelta = (b.coverage?.checkFailed ?? 0) - (a.coverage?.checkFailed ?? 0);
      if (failDelta !== 0) return failDelta;
      return a.domain.localeCompare(b.domain);
    });
  const gapAssetIds = gapAssessments.map(a => a.assetId).filter(Boolean);
  const gapDomainChips: ActionChip[] = gapAssessments.slice(0, 3).map(a => ({
    label: 'DOMAIN',
    value: a.domain
  }));

  if (!posture.available) {
    actions.push({
      id: 'coverage-floor',
      urgency: 'attention',
      verb: 'COVERAGE',
      title:
        posture.reason === 'nothing-assessed'
          ? 'No domain checks have concluded yet'
          : `Assessment coverage is below the ${Math.round(floor * 100)}% reporting floor`,
      summary:
        posture.reason === 'nothing-assessed'
          ? 'Run a scan against your authorised scope to establish a measured baseline. An unassessed estate must not be read as clean.'
          : `Only ${coverageLabel(coverage)}. ${posture.shortfall} more ${posture.shortfall === 1 ? 'check needs' : 'checks need'} to conclude before a headline control posture can be reported.`,
      chips: [
        { label: 'COVERAGE', value: `${coverage.concluded}/${coverage.applicable}` },
        ...(coverage.checkFailed > 0 ? [{ label: 'COULD NOT TELL', value: String(coverage.checkFailed) }] : []),
        ...(coverage.notChecked > 0 ? [{ label: 'NOT CHECKED', value: String(coverage.notChecked) }] : []),
        ...gapDomainChips
      ],
      primaryCta: 'Review assets',
      secondaryCta: 'Profiles & scope',
      secondaryTarget: { kind: 'scope' },
      target:
        gapAssetIds.length > 0
          ? { kind: 'assets', assetIds: gapAssetIds, showGapsOnly: true }
          : { kind: 'assets' }
    });
  } else if (coverage.checkFailed > 0 || unresolved.length > 0) {
    actions.push({
      id: 'coverage-gaps',
      urgency: 'watch',
      verb: 'COVERAGE',
      title:
        coverage.checkFailed > 0
          ? `${coverage.checkFailed} assessment ${coverage.checkFailed === 1 ? 'check' : 'checks'} could not conclude`
          : `${unresolved.length} domain ${unresolved.length === 1 ? 'assessment' : 'assessments'} did not finish cleanly`,
      summary:
        'Inconclusive checks represent blind spots rather than passes. Re-run assessment or review network reachability for the affected domains.',
      chips: [
        { label: 'ASSESSED', value: `${coverage.concluded}/${coverage.applicable}` },
        ...(coverage.checkFailed > 0 ? [{ label: 'COULD NOT TELL', value: String(coverage.checkFailed) }] : []),
        ...gapDomainChips
      ],
      primaryCta: 'Review assets',
      target:
        gapAssetIds.length > 0
          ? { kind: 'assets', assetIds: gapAssetIds, showGapsOnly: true }
          : { kind: 'assets' }
    });
  }

  // 6. Unconfirmed KEV-listed software candidates (explicitly labelled unconfirmed).
  if (inputs.unconfirmedKevCandidatesCount > 0) {
    const n = inputs.unconfirmedKevCandidatesCount;
    actions.push({
      id: 'unconfirmed-kev-candidates',
      urgency: 'watch',
      verb: 'VERIFY',
      title: `${n} unconfirmed KEV-listed software ${n === 1 ? 'candidate' : 'candidates'}`,
      summary:
        'Version-matched from observed software banners against NVD and present in CISA KEV. Excluded from confirmed exposure until verified on the target.',
      chips: [
        { label: 'TOTAL CANDIDATES', value: String(inputs.unconfirmedCandidatesCount) },
        { label: 'STATUS', value: 'Unconfirmed' }
      ],
      primaryCta: 'Review candidates',
      target: { kind: 'findings' }
    });
  }

  // 7. Stale or missing external vulnerability catalogues.
  const staleFeeds = inputs.feedStatuses.filter(s => s.stale || !s.snapshot);
  if (inputs.feedStatuses.length > 0 && staleFeeds.length > 0) {
    actions.push({
      id: 'feed-refresh',
      urgency: 'watch',
      verb: 'REFRESH',
      title:
        staleFeeds.length === inputs.feedStatuses.length
          ? 'External vulnerability catalogues have not been refreshed'
          : `${staleFeeds.length} vulnerability ${staleFeeds.length === 1 ? 'catalogue needs' : 'catalogues need'} refresh`,
      summary:
        'CISA KEV, EPSS, and NVD catalogues enrich confirmed findings deterministically. Refresh catalogues so priority ordering reflects current exploitation status.',
      chips: staleFeeds.slice(0, 3).map(f => ({
        label: f.feed.toUpperCase(),
        value: f.snapshot ? 'Stale' : 'Not retrieved'
      })),
      primaryCta: 'Refresh catalogues',
      target: { kind: 'feeds' }
    });
  }

  // 8. Calm state when assessed above floor and no urgent/attention items exist.
  if (actions.length === 0) {
    actions.push({
      id: 'estate-monitored',
      urgency: 'calm',
      verb: 'MONITOR',
      title: 'No open confirmed exposures across assessed controls',
      summary: `Measured across ${coverageLabel(coverage)}. Anything not checked or inconclusive is outside this statement and remains visible in the coverage ring.`,
      chips: [
        { label: 'COVERAGE', value: `${coverage.concluded}/${coverage.applicable}` },
        ...(posture.available ? [{ label: 'SOUND', value: `${posture.score}%` }] : [])
      ],
      primaryCta: 'View assets',
      secondaryCta: 'All findings',
      secondaryTarget: { kind: 'findings' },
      target: { kind: 'assets' }
    });
  }

  return actions.map((action, index) => ({
    ...action,
    position: index + 1
  }));
}
