/**
 * MOBI-WAF: the Botnet (CrowdSec) whitelists are part of the sync fingerprint
 * (src/lib/instance-sync-fingerprint.ts). Pull replicas get a payload only
 * when the fingerprint changes, and drift detection compares it, so a
 * whitelist change on the master has to change it. Unused, the group stays
 * out of the canonical content, so masters without whitelists keep the
 * fingerprints they had.
 */
import { describe, expect, it } from 'vitest';
import { canonicalSyncContent, syncContentFingerprint } from '@/src/lib/instance-sync-fingerprint';

const TOKEN = 'fingerprint-token-0123456789abcdef0123456789';

function content(whitelists?: unknown) {
  return {
    settings: {
      general: { primaryDomain: 'example.com' },
      ...(whitelists === undefined ? {} : { crowdsec_whitelists: whitelists }),
    },
    data: { proxyHosts: [{ id: 1, name: 'a' }] },
  };
}

const office = (values: string[], generation: number) => ({
  nextId: 2,
  generation,
  entries: [{ id: 1, name: 'Office', kind: 'cidr', values, reason: '', enabled: true }],
});

describe('crowdsec whitelists in the sync fingerprint', () => {
  it('changes the fingerprint when the whitelists change', () => {
    const before = syncContentFingerprint(content(office(['10.0.0.0/8'], 1)), TOKEN);
    const after = syncContentFingerprint(content(office(['10.0.0.0/8', '192.168.0.0/16'], 2)), TOKEN);
    expect(after).not.toBe(before);
  });

  it('leaves the fingerprint as it was while no whitelist is stored', () => {
    expect(canonicalSyncContent(content(null))).toBe(canonicalSyncContent(content()));
    expect(canonicalSyncContent(content())).not.toContain('crowdsec_whitelists');
    expect(canonicalSyncContent(content(office(['10.0.0.0/8'], 1)))).toContain('crowdsec_whitelists');
  });
});
