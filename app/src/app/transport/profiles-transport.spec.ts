import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

import { DEFAULT_SCAN_CONFIG, HttpTransport, ScanProfileUI, WailsTransport } from './index';

describe('Scan profile transport parity', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    delete (window as any)._wails;
    delete (window as any).webkit;
    delete (window as any).chrome;
  });

  it('HttpTransport stamps X-Trawl-Profile on every request after setClientProfileId', async () => {
    const seenHeaders: Record<string, string>[] = [];
    globalThis.fetch = vi.fn(async (_url: any, init?: RequestInit) => {
      seenHeaders.push((init?.headers as Record<string, string>) ?? {});
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }) as any;

    const transport = new HttpTransport('http://localhost:8080');
    transport.setClientProfileId('prof-eu');
    await transport.getAssets();
    await transport.getFindingIndex();

    expect(seenHeaders.length).toBe(2);
    expect(seenHeaders[0]['X-Trawl-Profile']).toBe('prof-eu');
    expect(seenHeaders[1]['X-Trawl-Profile']).toBe('prof-eu');
  });

  it('HttpTransport surfaces backend error message when deleting last profile fails', async () => {
    globalThis.fetch = vi.fn(async () =>
      new Response(JSON.stringify({ error: 'cannot delete the last remaining scan profile' }), {
        status: 409,
        headers: { 'Content-Type': 'application/json' }
      })
    ) as any;

    const transport = new HttpTransport('http://localhost:8080');
    await expect(transport.deleteProfile('default')).rejects.toThrow(
      'cannot delete the last remaining scan profile'
    );
  });

  it('WailsTransport forwards profile operations via Wails v3 runtime and unwraps event envelopes', async () => {
    const sample: ScanProfileUI = {
      id: 'prof-1',
      name: 'Staging',
      description: 'Staging estate',
      scope: {
        seedDomainsList: ['staging.example'],
        seedCidrsList: [],
        seedReposList: [],
        consentedEndpoints: [],
        isAuthorized: false,
        signerName: '',
        signerTitle: '',
        authorizationDate: ''
      },
      scanConfig: { ...DEFAULT_SCAN_CONFIG },
      assetCount: 0,
      openFindingCount: 0,
      createdAt: '2026-11-26T00:00:00Z',
      updatedAt: '2026-11-26T00:00:00Z'
    };

    const calls: Array<{ method: string; args: any[] }> = [];
    let registeredCb: ((ev: { name?: string; data?: any }) => void) | undefined;
    const transport = new WailsTransport({
      callByName: vi.fn(async (method: string, ...args: any[]) => {
        calls.push({ method, args });
        switch (method) {
          case 'main.App.GetProfiles':
            return [sample];
          case 'main.App.CreateProfile':
            return sample;
          case 'main.App.SetActiveProfileID':
            return undefined;
          case 'main.App.GetActiveProfileID':
            return 'prof-1';
          default:
            throw new ReferenceError(`unknown ${method}`);
        }
      }),
      onEvent: (_name, cb) => {
        registeredCb = cb;
        return () => {
          registeredCb = undefined;
        };
      }
    });

    expect(await transport.getProfiles()).toEqual([sample]);
    expect(await transport.createProfile({ name: 'Staging' })).toEqual(sample);
    await transport.setActiveProfileId('prof-1');
    expect(await transport.getActiveProfileId()).toBe('prof-1');
    expect(calls.map(c => c.method)).toEqual([
      'main.App.GetProfiles',
      'main.App.CreateProfile',
      'main.App.SetActiveProfileID',
      'main.App.GetActiveProfileID'
    ]);

    const received: any[] = [];
    const off = transport.on('scan:progress', p => received.push(p));
    registeredCb?.({ name: 'scan:progress', data: { profileId: 'prof-1', domain: 'staging.example' } });
    expect(received).toEqual([{ profileId: 'prof-1', domain: 'staging.example' }]);
    off();

    expect(WailsTransport.available()).toBe(false);
    (window as any)._wails = { environment: { OS: 'darwin' } };
    expect(WailsTransport.available()).toBe(true);
    delete (window as any)._wails;
    (window as any).webkit = { messageHandlers: { external: { postMessage: vi.fn() } } };
    expect(WailsTransport.available()).toBe(true);
  });
});
