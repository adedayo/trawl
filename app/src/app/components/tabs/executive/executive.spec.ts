import { ComponentFixture, TestBed } from '@angular/core/testing';
import axe from 'axe-core';
import { vi } from 'vitest';

import { ExecutiveComponent } from './executive';
import { WailsIpcService } from '../../../wails-ipc.service';
import { DomainAssessment } from '../../../models/types';
import { encodeFindingKey, explanationText, unsupportedClaims } from '../../../dashboard/findings';
import { detail } from '../../../dashboard/findings.fixtures';

/**
 * The derivation is proven in dashboard/estate.spec.ts. What is proven here is
 * narrower and, for this component, more important: that the suppression
 * survives rendering.
 *
 * A pure function returning `available: false` is worth nothing if the
 * template goes on to print a score anyway from some other expression. That is
 * a plausible regression — someone adds a "just show it greyed out" branch —
 * and it is invisible to a unit test of the function alone. So this asserts on
 * the DOM.
 */
describe('ExecutiveComponent', () => {
  let fixture: ComponentFixture<ExecutiveComponent>;
  let ipc: WailsIpcService;

  function assessment(over: Partial<DomainAssessment>): DomainAssessment {
    return {
      domain: 'example.com',
      outcome: 'completed',
      controls: [],
      ...over
    } as unknown as DomainAssessment;
  }

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [ExecutiveComponent]
    }).compileComponents();

    fixture = TestBed.createComponent(ExecutiveComponent);
    ipc = TestBed.inject(WailsIpcService);
    ipc.isAuthorized.set(true);
    // An estate must exist, or the component correctly shows its empty state
    // instead of any figure at all.
    ipc.assets.set([
      { id: 'a-1', value: 'example.com', status: 'active' } as unknown as never
    ]);
    // The store has been read. Left at its default the component would
    // correctly show skeletons instead of any figure.
    ipc.loadState.set('ready');
    ipc.lastUpdatedAt.set(new Date().toISOString());
    ipc.streamHealthy.set(true);
  });

  it('renders no headline score when coverage is below the floor', async () => {
    ipc.assessments.set([
      assessment({
        coverage: { total: 100, ok: 10, notFound: 0, notChecked: 90, checkFailed: 0 }
      } as unknown as Partial<DomainAssessment>)
    ]);
    fixture.detectChanges();
    await fixture.whenStable();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';

    expect(fixture.componentInstance.posture().available).toBe(false);
    // The refusal must be stated, and the reason with it.
    expect(text).toContain('Not enough coverage to report');
    // And the denominator must be present wherever the shortfall is quoted.
    expect(text).toContain('10/100');
  });

  it('shows the figure with its coverage once the floor is met', async () => {
    ipc.assessments.set([
      assessment({
        coverage: { total: 10, ok: 6, notFound: 2, notChecked: 2, checkFailed: 0 }
      } as unknown as Partial<DomainAssessment>)
    ]);
    fixture.detectChanges();
    await fixture.whenStable();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';

    expect(fixture.componentInstance.posture().available).toBe(true);
    expect(text).toContain('75');
    // Coverage travels with the score rather than beside it.
    expect(text).toContain('80% assessed (8/10 checks)');
  });

  it('states no monetary value and no probability of compromise', async () => {
    ipc.assessments.set([
      assessment({
        coverage: { total: 10, ok: 9, notFound: 1, notChecked: 0, checkFailed: 0 }
      } as unknown as Partial<DomainAssessment>)
    ]);
    fixture.detectChanges();
    await fixture.whenStable();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';

    // Guardrail 6: those figures need the loss model of Changes 008-011, and
    // inventing them here would be a number with no calibration behind it.
    // Asserting on the absence of a *quantity* rather than of the words,
    // because the boundary note has to be free to name what it is denying.
    expect(text).not.toMatch(/[£$€]\s?[\d,]+/);
    expect(text).not.toMatch(/\d+(\.\d+)?\s?%\s*(likelihood|chance|probability|risk of)/i);
    expect(text).toContain('It states no expected loss and no probability of compromise');
  });

  /**
   * Change 025 extends the same boundary to the finding explanation.
   *
   * The test above checks the executive view with two patterns written inline.
   * The finding detail renders prose authored elsewhere, so the check lives in
   * one shared detector, `unsupportedClaims`, and these assertions pin it
   * against fixtures: it must pass clean text, and it must catch the claims
   * the inline patterns catch, wherever in an explanation they appear.
   */
  describe('narrative boundary', () => {
    it('finds nothing to object to in the executive view, under the shared detector', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 9, notFound: 1, notChecked: 0, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      expect(unsupportedClaims((fixture.nativeElement as HTMLElement).textContent ?? '')).toEqual([]);
    });

    it('passes the fixture explanation, whose prose names no figure', () => {
      expect(unsupportedClaims(explanationText(detail().explanation))).toEqual([]);
    });

    it('catches every claim the executive view test is written to catch', () => {
      for (const claim of ['Expected loss of $1,200', 'about £3,000', '€40,000 at stake', '35% chance of compromise', '12% likelihood of attack']) {
        expect(unsupportedClaims(claim), claim).not.toEqual([]);
      }
    });

    it('catches a claim planted in any section of an explanation', () => {
      const base = detail().explanation;
      const planted = 'Expect to lose $75,000, a 20% chance of compromise.';
      const sections = [
        'whatWeFound', 'whyItMatters', 'howItCouldBeAbused', 'whatGoodLooksLike',
        'howRescanConfirms', 'exploitationStatus', 'coverageNote'
      ] as const;
      for (const section of sections) {
        expect(unsupportedClaims(explanationText({ ...base, [section]: planted })), section).not.toEqual([]);
      }
      expect(unsupportedClaims(explanationText({ ...base, whatToDo: [planted] }))).not.toEqual([]);
      expect(unsupportedClaims(explanationText({ ...base, references: [planted] }))).not.toEqual([]);
    });
  });

  describe('four-state coverage', () => {
    /**
     * The interface counterpart to the store-level test in 006 Phase 5.
     *
     * "We tried and could not tell" is the state most likely to be quietly
     * rendered as a pass, because it produced no adverse result. It carries
     * the same styling vocabulary as a healthy control unless someone stops
     * it, and nobody notices, because the screen looks fine.
     */
    it('never renders check_failed in passing styling', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 7, notFound: 0, notChecked: 0, checkFailed: 3 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      const el = fixture.nativeElement as HTMLElement;
      const chip = Array.from(el.querySelectorAll('span')).find(s =>
        (s.textContent ?? '').includes('could not tell')
      );

      expect(chip).toBeTruthy();
      const cls = chip!.className;
      // Emerald is this view's vocabulary for "sound". An inconclusive check
      // must never borrow it.
      expect(cls).not.toContain('emerald');
      expect(cls).not.toContain('green');
      expect(cls).toContain('amber');
    });

    it('shows unattempted and inconclusive checks even when a score is displayed', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 6, notFound: 1, notChecked: 2, checkFailed: 1 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      const text = (fixture.nativeElement as HTMLElement).textContent ?? '';

      // A score is on screen — which is precisely when a gap left unstated
      // would flatter it.
      expect(fixture.componentInstance.posture().available).toBe(true);
      expect(text).toContain('1 could not tell');
      expect(text).toContain('2 not checked');
    });

    it('distinguishes coverage states by more than colour', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 6, notFound: 1, notChecked: 2, checkFailed: 1 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      const el = fixture.nativeElement as HTMLElement;
      const spans = Array.from(el.querySelectorAll('span'));
      const failed = spans.find(s => (s.textContent ?? '').includes('could not tell'));
      const unchecked = spans.find(s => (s.textContent ?? '').includes('not checked'));

      // Each state names itself in words, so it survives greyscale printing
      // and colour-blindness. A board pack is very often printed.
      expect(failed!.textContent).toContain('could not tell');
      expect(unchecked!.textContent).toContain('not checked');
      // And the two differ in border treatment as well as hue.
      expect(unchecked!.className).toContain('border-dashed');
      expect(failed!.className).not.toContain('border-dashed');
    });

    it('gives the coverage bar a text alternative, since a bar has no accessible value', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 8, notFound: 0, notChecked: 2, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      const bar = (fixture.nativeElement as HTMLElement).querySelector('[role="img"]');
      expect(bar?.getAttribute('aria-label')).toContain('80% assessed (8/10 checks)');
    });
  });

  describe('freshness', () => {
    /**
     * A dashboard that stops updating without saying so is worse than one that
     * is obviously broken: it goes on looking authoritative while describing a
     * past that no longer holds.
     */
    it('says the figures may be stale once the stream drops', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 8, notFound: 1, notChecked: 1, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      let text = (fixture.nativeElement as HTMLElement).textContent ?? '';
      expect(text).toContain('Live');
      expect(text).not.toContain('may be out of date');

      ipc.streamHealthy.set(false);
      fixture.detectChanges();
      await fixture.whenStable();

      text = (fixture.nativeElement as HTMLElement).textContent ?? '';
      expect(text).toContain('Not live');
      expect(text).toContain('Figures below may be out of date');
    });
  });

  describe('load states', () => {
    it('shows skeletons before the store has ever been read, not an empty estate', async () => {
      ipc.loadState.set('loading');
      ipc.lastUpdatedAt.set(null);
      fixture.detectChanges();
      await fixture.whenStable();

      const el = fixture.nativeElement as HTMLElement;
      const text = el.textContent ?? '';

      expect(el.querySelector('[aria-busy="true"]')).toBeTruthy();
      // "We have not looked yet" must not be dressed as "we looked and found
      // nothing".
      expect(text).not.toContain('No estate discovered yet');
      expect(text).not.toContain('Not enough coverage to report');
    });

    it('keeps figures on screen during a later refresh rather than reverting to skeletons', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 8, notFound: 1, notChecked: 1, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      ipc.loadState.set('loading');
      fixture.detectChanges();
      await fixture.whenStable();

      // `lastUpdatedAt` is set, so this is a refresh, not a first load. A
      // slightly stale number tells the reader more than a shimmer does.
      expect(fixture.componentInstance.isLoading()).toBe(false);
      expect((fixture.nativeElement as HTMLElement).textContent).toContain('89');
    });

    it('reports a failed load distinctly from an empty one', async () => {
      ipc.loadState.set('error');
      ipc.loadError.set('Could not reach the engine.');
      fixture.detectChanges();
      await fixture.whenStable();

      const el = fixture.nativeElement as HTMLElement;
      const text = el.textContent ?? '';

      expect(el.querySelector('[role="alert"]')).toBeTruthy();
      expect(text).toContain('Some figures could not be loaded');
      // The distinction that matters: a failure must never read as an
      // all-clear.
      expect(text).toContain('incomplete rather than as an all-clear');
    });
  });

  it('renders completely with no AI provider configured', async () => {
    ipc.assessments.set([
      assessment({
        coverage: { total: 10, ok: 8, notFound: 1, notChecked: 1, checkFailed: 0 }
      } as unknown as Partial<DomainAssessment>)
    ]);
    fixture.detectChanges();
    await fixture.whenStable();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';

    // No provider is configured in this fixture, and every section is still
    // present. AI annotation is advisory throughout; nothing load-bearing may
    // depend on it.
    expect(text).toContain('Assessed control posture');
    expect(text).toContain('What to deal with first');
    expect(text).toContain('What changed for the worse');
    expect(text).not.toMatch(/undefined|\[object Object\]/);
  });

  it('drills down into a finding detail when clicking a row in What to deal with first', async () => {
    ipc.findings.set([
      {
        id: 'scan:kev-1',
        assetId: 'a-1',
        assetValue: 'api.example.com',
        title: 'HTTP/2 Rapid Reset Vulnerability',
        cveId: 'CVE-2023-44487',
        severity: 'high',
        status: 'open',
        kev: true,
        epssScore: 0.892
      } as unknown as never
    ]);
    const openSpy = vi.spyOn(ipc, 'openFinding');
    fixture.detectChanges();
    await fixture.whenStable();

    const btn = (fixture.nativeElement as HTMLElement).querySelector('[data-testid="ranked-finding-link"]') as HTMLButtonElement | null;
    expect(btn).not.toBeNull();
    expect(btn!.textContent).toContain('HTTP/2 Rapid Reset Vulnerability');
    btn!.click();

    expect(openSpy).toHaveBeenCalledWith(encodeFindingKey('finding', 'scan:kev-1'));
  });

  it('passes all affected domains when clicking Review assets on inconclusive checks', async () => {
    ipc.assessments.set([
      assessment({
        assetId: 'glg.com',
        domain: 'glg.com',
        outcome: 'partial',
        coverage: { total: 18, ok: 5, notFound: 9, checkFailed: 3, notChecked: 1 }
      } as unknown as Partial<DomainAssessment>),
      assessment({
        assetId: 'glgroup.com',
        domain: 'glgroup.com',
        outcome: 'partial',
        coverage: { total: 18, ok: 6, notFound: 9, checkFailed: 3, notChecked: 0 }
      } as unknown as Partial<DomainAssessment>)
    ]);
    const focusSpy = vi.spyOn(ipc, 'openAssetsWithFocus');
    fixture.detectChanges();
    await fixture.whenStable();

    const action = fixture.componentInstance.primaryAction();
    expect(action?.id).toBe('coverage-gaps');
    expect(action?.chips.filter(c => c.label === 'DOMAIN').map(c => c.value)).toEqual(['glg.com', 'glgroup.com']);

    fixture.componentInstance.runAction(action!.target);
    expect(focusSpy).toHaveBeenCalledWith({
      assetIds: ['glg.com', 'glgroup.com'],
      domain: undefined,
      showGapsOnly: true
    });
  });

  describe('candidate separation and boundary', () => {
    it('excludes candidates from confirmed exposure counts and labels them separately without asserting vulnerability', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 8, notFound: 1, notChecked: 1, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      ipc.findings.set([]);
      ipc.findingIndex.set([
        {
          key: 'cand-1',
          source: 'candidate',
          assetId: 'a-1',
          assetValue: 'example.com',
          title: 'CVE-2021-23017 (nginx 1.18.0, unconfirmed)',
          severity: 'high',
          priority: 'critical',
          status: 'open',
          notReassessed: false,
          category: 'software-candidate',
          cve: 'CVE-2021-23017',
          kev: true,
          unconfirmed: true,
          firstSeen: '2026-11-20T00:00:00Z',
          lastSeen: '2026-11-20T00:00:00Z',
          ageDays: 0,
          lastChange: '2026-11-20T00:00:00Z',
          lastChangeType: 'first_seen'
        }
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      expect(fixture.componentInstance.ranked()).toHaveLength(0);
      expect(fixture.componentInstance.unconfirmedCandidates()).toHaveLength(1);
      expect(fixture.componentInstance.unconfirmedKevCandidates()).toBe(1);

      const card = (fixture.nativeElement as HTMLElement).querySelector('[data-testid="unconfirmed-candidates-card"]');
      const cardText = card?.textContent ?? '';
      expect(cardText).toContain('Unconfirmed software candidates (excluded from confirmed exposure)');
      expect(cardText).toContain('1 unconfirmed candidate (1 KEV-listed, unconfirmed)');
      expect(cardText).not.toMatch(/[$£€¥]|probability|is vulnerable/i);
    });
  });

  describe('accessibility', () => {
    /**
     * Automated WCAG 2.1 AA scanning.
     *
     * This catches the structural half of accessibility — unlabelled
     * controls, broken heading order, missing text alternatives — which is the
     * half that regresses silently as markup is edited. It does not catch the
     * judgement half, and passing it is not a claim that the view is
     * accessible, only that it has not acquired a defect a machine can see.
     *
     * Colour contrast is excluded because jsdom has no layout or paint: axe
     * cannot compute a contrast ratio here and would report false passes,
     * which is worse than reporting nothing. Contrast needs a real browser.
     */
    it('has no detectable WCAG 2.1 AA violations', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 6, notFound: 1, notChecked: 2, checkFailed: 1 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      fixture.detectChanges();
      await fixture.whenStable();

      const results = await axe.run(fixture.nativeElement as HTMLElement, {
        runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
        rules: { 'color-contrast': { enabled: false } }
      });

      expect(
        results.violations.map(v => `${v.id}: ${v.nodes.length} node(s)`)
      ).toEqual([]);
    });
  });

  describe('priority action hero and up-next queue', () => {
    it('elevates a KEV-listed confirmed exposure to Priority Action #1 and places regressions in Up next', async () => {
      ipc.assessments.set([
        assessment({
          domain: 'api.example.com',
          coverage: { total: 10, ok: 7, notFound: 1, notChecked: 1, checkFailed: 1 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      ipc.findings.set([
        {
          id: 'scan:kev-1',
          assetId: 'a-1',
          assetValue: 'api.example.com',
          title: 'HTTP/2 Rapid Reset Vulnerability',
          cveId: 'CVE-2023-44487',
          severity: 'high',
          status: 'open',
          kev: true,
          epssScore: 0.892
        } as unknown as never
      ]);
      ipc.regressions.set([
        {
          id: 'reg-1',
          assetId: 'api.example.com',
          attributeType: 'dmarc_policy',
          previousValue: 'reject',
          currentValue: 'none',
          consecutiveFails: 2,
          confirmedAt: new Date().toISOString()
        }
      ]);

      fixture.detectChanges();
      await fixture.whenStable();

      const el = fixture.nativeElement as HTMLElement;
      const hero = el.querySelector('[data-testid="priority-action-hero"]');
      const upNext = el.querySelector('[data-testid="up-next-queue"]');

      expect(hero?.textContent).toContain('PRIORITY ACTION · ACT NOW · 1 OF');
      expect(hero?.textContent).toContain('HTTP/2 Rapid Reset Vulnerability');
      expect(hero?.textContent).toContain('CVE-2023-44487');
      expect(upNext?.textContent).toContain('Up next');
      expect(upNext?.textContent).toContain('INVESTIGATE');
      expect(upNext?.textContent).toContain('dmarc policy');
    });

    it('qualifies the calm priority action with actual coverage when no open exposures exist', async () => {
      ipc.assessments.set([
        assessment({
          coverage: { total: 10, ok: 8, notFound: 0, notChecked: 2, checkFailed: 0 }
        } as unknown as Partial<DomainAssessment>)
      ]);
      ipc.findings.set([]);
      ipc.regressions.set([]);

      fixture.detectChanges();
      await fixture.whenStable();

      const hero = (fixture.nativeElement as HTMLElement).querySelector('[data-testid="priority-action-hero"]');
      expect(hero?.textContent).toContain('No open confirmed exposures across assessed controls');
      expect(hero?.textContent).toContain('80% assessed (8/10 checks)');
    });
  });
});
