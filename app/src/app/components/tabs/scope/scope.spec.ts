import { ComponentFixture, TestBed } from '@angular/core/testing';
import { vi } from 'vitest';

import { ScopeComponent } from './scope';
import { WailsIpcService } from '../../../wails-ipc.service';
import { DEFAULT_SCAN_CONFIG, ScanProfileUI } from '../../../transport';

const sampleProfiles = (): ScanProfileUI[] => [
  {
    id: 'default',
    name: 'Default',
    description: 'Primary estate',
    scope: {
      seedDomainsList: ['prod.example'],
      seedCidrsList: [],
      seedReposList: [],
      consentedEndpoints: [],
      isAuthorized: true,
      signerName: 'Ada',
      signerTitle: 'CISO',
      authorizationDate: '2026-10-01'
    },
    scanConfig: { ...DEFAULT_SCAN_CONFIG },
    assetCount: 3,
    openFindingCount: 1,
    createdAt: '2026-10-01T00:00:00Z',
    updatedAt: '2026-10-01T00:00:00Z'
  },
  {
    id: 'prof-stg',
    name: 'Staging',
    description: 'Pre-production estate',
    scope: {
      seedDomainsList: ['stg.example'],
      seedCidrsList: [],
      seedReposList: [],
      consentedEndpoints: [],
      isAuthorized: false,
      signerName: '',
      signerTitle: '',
      authorizationDate: ''
    },
    scanConfig: { ...DEFAULT_SCAN_CONFIG, enableServiceProbe: false },
    assetCount: 0,
    openFindingCount: 0,
    createdAt: '2026-10-02T00:00:00Z',
    updatedAt: '2026-10-02T00:00:00Z'
  }
];

describe('Scope', () => {
  let component: ScopeComponent;
  let fixture: ComponentFixture<ScopeComponent>;
  let ipc: WailsIpcService;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [ScopeComponent],
    }).compileComponents();

    fixture = TestBed.createComponent(ScopeComponent);
    component = fixture.componentInstance;
    ipc = TestBed.inject(WailsIpcService);
    await fixture.whenStable();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });

  it('renders profile cards and switches profile on selection', async () => {
    const list = sampleProfiles();
    ipc.profiles.set(list);
    ipc.activeProfileId.set('default');
    const switchSpy = vi.spyOn(ipc, 'switchProfile').mockResolvedValue();

    fixture.detectChanges();
    await fixture.whenStable();

    const text = fixture.nativeElement.textContent as string;
    expect(text).toContain('Default');
    expect(text).toContain('Staging');
    expect(component.canDeleteActiveProfile()).toBe(true);

    await component.selectProfile('prof-stg');
    expect(switchSpy).toHaveBeenCalledWith('prof-stg');
  });

  it('disables profile deletion when only one profile exists', () => {
    ipc.profiles.set([sampleProfiles()[0]]);
    ipc.activeProfileId.set('default');

    expect(component.canDeleteActiveProfile()).toBe(false);
    component.requestDeleteProfile();
    expect(component.confirmingDeleteProfile()).toBe(false);
  });

  it('persists updated scan configuration for the active profile', async () => {
    const list = sampleProfiles();
    ipc.profiles.set(list);
    ipc.activeProfileId.set('default');
    fixture.detectChanges();

    const updateSpy = vi.spyOn(ipc, 'updateProfile').mockResolvedValue(list[0]);
    component.patchScanConfig('enableServiceProbe', false);
    component.patchScanConfig('serviceProbeProfile', 'extended');
    await component.saveScanConfig();

    expect(updateSpy).toHaveBeenCalledWith(
      'default',
      expect.objectContaining({
        scanConfig: expect.objectContaining({
          enableServiceProbe: false,
          serviceProbeProfile: 'extended'
        })
      })
    );
    expect(component.scanConfigFailed()).toBe(false);
  });

  it('keeps Balanced or Exhaustive breadth selected when profile refreshes during related-domain search', async () => {
    const list = sampleProfiles();
    ipc.profiles.set(list);
    ipc.activeProfileId.set('default');
    ipc.isAuthorized.set(true);
    ipc.seedDomainsList.set(['prod.example']);
    fixture.detectChanges();
    await fixture.whenStable();

    component.applyPreset('balanced');
    expect(component.activePreset()).toBe('balanced');

    vi.spyOn(ipc, 'discoverRelatedDomains').mockImplementation(async () => {
      // Simulate the backend SaveScope emitting profile:updated and refreshing
      // the active profile with its previously saved Conservative scanConfig.
      ipc.profiles.set(sampleProfiles());
      return {
        proposals: [],
        searched: ['prod.example'],
        budgetExhausted: false,
        errors: []
      };
    });

    await component.runDiscovery();
    fixture.detectChanges();
    await fixture.whenStable();

    expect(component.activePreset()).toBe('balanced');
    expect(component.depth()).toBe(2);
    expect(component.budget()).toBe(75);
    expect(component.lastDiscoverySummary()?.breadthLabel).toBe('Balanced');
    expect(component.discoveryOutcome()).toBe('empty');
  });

  it('surfaces certificate log errors instead of claiming no related domains exist', async () => {
    const list = sampleProfiles();
    ipc.profiles.set(list);
    ipc.activeProfileId.set('default');
    ipc.isAuthorized.set(true);
    ipc.seedDomainsList.set(['prod.example']);
    fixture.detectChanges();

    component.applyPreset('exhaustive');
    vi.spyOn(ipc, 'discoverRelatedDomains').mockResolvedValue({
      proposals: [],
      searched: ['prod.example'],
      budgetExhausted: false,
      errors: ['prod.example: crt.sh returned HTTP 429']
    });

    await component.runDiscovery();
    fixture.detectChanges();

    expect(component.discoveryFailed()).toBe(true);
    expect(component.discoveryOutcome()).toBe('error');
    expect(component.discoveryErrors()).toEqual(['prod.example: crt.sh returned HTTP 429']);
    expect(component.activePreset()).toBe('exhaustive');

    const status = fixture.nativeElement.querySelector('[data-testid="discovery-status"]');
    expect(status?.textContent).toContain('crt.sh returned HTTP 429');
    expect(status?.textContent).not.toContain('No additional related domains were found');
  });
});
