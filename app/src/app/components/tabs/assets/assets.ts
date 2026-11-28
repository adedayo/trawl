import { Component, computed, effect, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { WailsIpcService } from '../../../wails-ipc.service';
import {
  AssetAttribution,
  AssetContactPanelUI,
  AssetSoftwareUI,
  CheckView,
  DomainAssessment,
  IntervalUI,
  SoftwareCoverageUI
} from '../../../models/types';
import { byHost, HostingSummary, noHosting, summariseHosting } from './hosting';

export type AssetFilterMode = 'all' | 'gaps' | 'assessed' | 'software';

export interface CheckDetailRow {
  control: string;
  checkId: string;
  state: CheckView['state'];
  reason?: string;
}

@Component({
  selector: 'app-assets',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './assets.html'
})
export class AssetsComponent {
  wailsIpc = inject(WailsIpcService);
  theme = this.wailsIpc.theme;
  assets = this.wailsIpc.assets;

  /**
   * Hosting, indexed by asset. Built once per change rather than per row, so
   * that a portfolio of any size costs one pass instead of one per asset per
   * render.
   */
  private hostingIndex = computed(() => {
    const index = new Map<string, HostingSummary>();
    for (const a of this.wailsIpc.assessments()) {
      index.set(a.assetId, summariseHosting(a));
    }
    return index;
  });

  private attributionIndex = computed(() => {
    const index = new Map<string, AssetAttribution[]>();
    for (const a of this.wailsIpc.assessments()) {
      index.set(a.assetId, a.attribution ?? []);
    }
    return index;
  });

  /** The asset whose hosting detail is open, if any. */
  readonly expandedId = signal<string>('');

  /** The asset whose contact-prior panel is open, if any. */
  readonly contactAssetId = signal<string>('');
  readonly contactPanel = signal<AssetContactPanelUI | null>(null);
  readonly contactLoading = signal<boolean>(false);
  readonly excludedFactors = signal<string[]>([]);

  /** The asset whose software inventory panel is open, if any. */
  readonly softwareAssetId = signal<string>('');

  /** Assets whose assessment-check breakdown panel is open. */
  readonly expandedAssessmentIds = signal<Set<string>>(new Set());

  /** Local search & quick filter bar for large inventories. */
  readonly searchQuery = signal<string>('');
  readonly filterMode = signal<AssetFilterMode>('all');

  /** Active drill-down focus from Executive (e.g. "Review assets" or a domain card). */
  readonly assetFocus = this.wailsIpc.assetFocus;

  private assessmentByAsset = computed(() => {
    const map = new Map<string, DomainAssessment>();
    for (const a of this.wailsIpc.assessments()) {
      map.set(a.assetId, a);
    }
    return map;
  });

  constructor() {
    effect(() => {
      const focus = this.assetFocus();
      if (!focus) return;
      const expand = new Set<string>();
      for (const id of focus.assetIds ?? []) {
        expand.add(id);
      }
      if (focus.domain && expand.size === 0) {
        const match = this.wailsIpc.assessments().find(a => a.domain === focus.domain);
        if (match) expand.add(match.assetId);
      }
      if (expand.size > 0) {
        this.expandedAssessmentIds.set(expand);
      }
      if (focus.showGapsOnly) {
        this.filterMode.set('all');
      }
    });
  }

  assessmentFor(assetId: string): DomainAssessment | null {
    return this.assessmentByAsset().get(assetId) ?? null;
  }

  hasAssessmentGap(assetId: string): boolean {
    const a = this.assessmentFor(assetId);
    if (!a) return false;
    return (
      (a.coverage?.checkFailed ?? 0) > 0 ||
      (a.coverage?.notChecked ?? 0) > 0 ||
      (!!a.outcome && a.outcome !== 'completed')
    );
  }

  assessmentChecksFor(assetId: string): { gaps: CheckDetailRow[]; concluded: CheckDetailRow[] } {
    const a = this.assessmentFor(assetId);
    if (!a) return { gaps: [], concluded: [] };
    const gaps: CheckDetailRow[] = [];
    const concluded: CheckDetailRow[] = [];
    for (const ctrl of a.controls ?? []) {
      for (const chk of ctrl.checks ?? []) {
        const row: CheckDetailRow = {
          control: ctrl.control,
          checkId: chk.checkId,
          state: chk.state,
          reason: chk.reason
        };
        if (chk.state === 'check_failed' || chk.state === 'not_checked') {
          gaps.push(row);
        } else {
          concluded.push(row);
        }
      }
    }
    gaps.sort((x, y) => {
      if (x.state !== y.state) return x.state === 'check_failed' ? -1 : 1;
      return x.checkId.localeCompare(y.checkId);
    });
    return { gaps, concluded };
  }

  isAssessmentExpanded(assetId: string): boolean {
    return this.expandedAssessmentIds().has(assetId);
  }

  toggleAssessmentPanel(assetId: string): void {
    this.expandedAssessmentIds.update(set => {
      const next = new Set(set);
      if (next.has(assetId)) {
        next.delete(assetId);
      } else {
        next.add(assetId);
      }
      return next;
    });
  }

  clearAssetFocus(): void {
    this.wailsIpc.assetFocus.set(null);
    this.filterMode.set('all');
    this.searchQuery.set('');
  }

  readonly assessmentGapCount = computed(
    () => this.assets().filter((a: any) => this.hasAssessmentGap(a.id)).length
  );

  readonly assessedDomainCount = computed(
    () => this.assets().filter((a: any) => this.assessmentFor(a.id) !== null).length
  );

  readonly softwareIdentifiedCount = computed(
    () => this.assets().filter((a: any) => this.softwareCoverageFor(a.id).state !== 'not_assessed').length
  );

  readonly focusedDomainNames = computed(() => {
    const focus = this.assetFocus();
    if (!focus) return [] as string[];
    const ids = new Set(focus.assetIds ?? []);
    const names = this.assets()
      .filter((a: any) => ids.has(a.id) || (focus.domain && a.value === focus.domain))
      .map((a: any) => a.value as string);
    if (names.length > 0) return names;
    return focus.domain ? [focus.domain] : [];
  });

  readonly filteredAssets = computed(() => {
    let list = this.assets();
    const focus = this.assetFocus();
    if (focus) {
      const ids = new Set(focus.assetIds ?? []);
      list = list.filter((a: any) => {
        if (ids.size > 0 && ids.has(a.id)) return true;
        if (focus.domain && (a.value === focus.domain || a.id === focus.domain)) return true;
        return false;
      });
    } else {
      const mode = this.filterMode();
      if (mode === 'gaps') {
        list = list.filter((a: any) => this.hasAssessmentGap(a.id));
      } else if (mode === 'assessed') {
        list = list.filter((a: any) => this.assessmentFor(a.id) !== null);
      } else if (mode === 'software') {
        list = list.filter((a: any) => this.softwareCoverageFor(a.id).state !== 'not_assessed');
      }
    }

    const q = this.searchQuery().trim().toLowerCase();
    if (q) {
      list = list.filter((a: any) => {
        const val = String(a.value ?? '').toLowerCase();
        const src = String(a.source ?? '').toLowerCase();
        return val.includes(q) || src.includes(q);
      });
    }
    return list;
  });

  private softwareByAsset = computed(() => {
    const map = new Map<string, AssetSoftwareUI[]>();
    for (const item of this.wailsIpc.assetSoftware()) {
      const list = map.get(item.assetId) ?? [];
      list.push(item);
      map.set(item.assetId, list);
    }
    return map;
  });

  private softwareCoverageByAsset = computed(() => {
    const map = new Map<string, SoftwareCoverageUI>();
    for (const cov of this.wailsIpc.softwareCoverage()) {
      map.set(cov.assetId, cov);
    }
    return map;
  });

  softwareFor(assetId: string): AssetSoftwareUI[] {
    return this.softwareByAsset().get(assetId) ?? [];
  }

  softwareCoverageFor(assetId: string): SoftwareCoverageUI {
    return (
      this.softwareCoverageByAsset().get(assetId) ?? {
        assetId,
        state: 'not_assessed',
        identified: 0,
        versionUnknown: 0,
        unmapped: 0,
        superseded: 0
      }
    );
  }

  softwareCoverageLabel(cov: SoftwareCoverageUI): string {
    switch (cov.state) {
      case 'identified':
        return `${cov.identified} identified`;
      case 'version_unknown':
        return `${cov.versionUnknown} version unknown`;
      case 'seen_unmapped':
        return `${cov.unmapped} unmapped`;
      default: {
        const reason = (cov.reason ?? '').toLowerCase();
        if (reason.includes('no service probe has run')) {
          return 'Not assessed · not probed';
        }
        if (reason.includes('none responded')) {
          return 'Not assessed · no open ports';
        }
        if (reason.includes('disclosed no software')) {
          return 'Not assessed · no banner';
        }
        if (reason.includes('inconclusive')) {
          return 'Not assessed · inconclusive';
        }
        if (reason.includes('repository asset')) {
          return 'Not assessed · repo';
        }
        return 'Not assessed';
      }
    }
  }

  toggleSoftwarePanel(assetId: string): void {
    this.softwareAssetId.update(current => (current === assetId ? '' : assetId));
  }

  hosting(assetId: string): HostingSummary {
    return this.hostingIndex().get(assetId) ?? noHosting;
  }

  hostGroups(assetId: string): { host: string; rows: AssetAttribution[] }[] {
    return byHost(this.attributionIndex().get(assetId) ?? []);
  }

  toggleHosting(assetId: string): void {
    this.expandedId.update(current => (current === assetId ? '' : assetId));
  }

  async toggleContactPanel(assetId: string): Promise<void> {
    if (this.contactAssetId() === assetId) {
      this.contactAssetId.set('');
      this.contactPanel.set(null);
      this.excludedFactors.set([]);
      return;
    }
    this.contactAssetId.set(assetId);
    this.excludedFactors.set([]);
    await this.reloadContactPanel(assetId, []);
  }

  async toggleExcludedFactor(factorId: string): Promise<void> {
    const assetId = this.contactAssetId();
    if (!assetId || factorId === 'reachability' || factorId.startsWith('ambient:') || factorId === 'time-at-risk') {
      return;
    }
    const current = new Set(this.excludedFactors());
    if (current.has(factorId)) {
      current.delete(factorId);
    } else {
      current.add(factorId);
    }
    const next = Array.from(current);
    this.excludedFactors.set(next);
    await this.reloadContactPanel(assetId, next);
  }

  isFactorExcluded(factorId: string): boolean {
    return this.excludedFactors().includes(factorId);
  }

  canRemoveFactor(factorId: string): boolean {
    return factorId.startsWith('discoverability:') || factorId.startsWith('barrier:');
  }

  formatProbInterval(iv: IntervalUI): string {
    const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
    return `${pct(iv.low)} - ${pct(iv.high)} (central ${pct(iv.point)})`;
  }

  formatRateInterval(iv: IntervalUI): string {
    return `${iv.low.toFixed(2)} - ${iv.high.toFixed(2)} / day (central ${iv.point.toFixed(2)})`;
  }

  private async reloadContactPanel(assetId: string, excluded: string[]): Promise<void> {
    this.contactLoading.set(true);
    try {
      this.contactPanel.set(await this.wailsIpc.getAssetContactPanel(assetId, excluded));
    } finally {
      this.contactLoading.set(false);
    }
  }

  /** Assets with an action in flight, so their buttons can be disabled. */
  private pending = signal<Set<string>>(new Set());

  /** The last failure, shown in the row rather than swallowed to the console. */
  readonly actionError = signal<string>('');

  /** The asset awaiting an in-row confirmation, if any. */
  readonly confirmingId = signal<string>('');

  isPending(id: string): boolean {
    return this.pending().has(id);
  }

  /** The display name of an asset, used in the confirmation prompt. */
  assetName(id: string): string {
    return this.assets().find((a: any) => a.id === id)?.value ?? id;
  }

  /**
   * Asks for confirmation in the row rather than through window.confirm.
   *
   * The desktop build runs in a WKWebView with no native JavaScript dialogs,
   * so confirm() returned falsy and the removal was abandoned without a word.
   */
  requestRemove(id: string): void {
    this.actionError.set('');
    this.confirmingId.set(id);
  }

  cancelRemove(): void {
    this.confirmingId.set('');
  }

  removeAsset(id: string): Promise<void> {
    this.confirmingId.set('');
    return this.run(id, () => this.wailsIpc.removeAsset(id));
  }

  /**
   * Runs an action, surfacing failure rather than leaving the row unchanged
   * with no explanation. A button that silently does nothing is
   * indistinguishable from one that worked and had no effect.
   */
  private async run(id: string, action: () => Promise<void>): Promise<void> {
    this.pending.set(new Set(this.pending()).add(id));
    this.actionError.set('');
    try {
      await action();
    } catch (e) {
      console.error('Trawl: the asset action failed:', e);
      this.actionError.set(
        `That action failed and nothing was changed: ${e instanceof Error ? e.message : e}`
      );
    } finally {
      const next = new Set(this.pending());
      next.delete(id);
      this.pending.set(next);
    }
  }
}
