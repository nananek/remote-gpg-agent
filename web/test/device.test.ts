import { describe, expect, it } from 'vitest';
import { sealForDevice } from '../src/device';
import { state } from '../src/state';

const INFO = new TextEncoder().encode('rga-device-wrap:v1');
const SALT = new Uint8Array(32);

function unb64url(s: string): Uint8Array {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t.padEnd(Math.ceil(t.length / 4) * 4, '='));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** アプリ側の復号（Keystore の P-256 秘密鍵 + HKDF + AES-GCM と同じ手順）。 */
async function openOnDeviceSide(blobB64: string, privateKey: CryptoKey): Promise<string> {
  const box = JSON.parse(new TextDecoder().decode(unb64url(blobB64))) as {
    v: number;
    eph: string;
    iv: string;
    ct: string;
  };
  expect(box.v).toBe(1);
  const eph = await crypto.subtle.importKey(
    'spki',
    unb64url(box.eph) as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: eph }, privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', bits as BufferSource, 'HKDF', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: SALT as BufferSource, info: INFO as BufferSource },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64url(box.iv) as BufferSource },
    aes,
    unb64url(box.ct) as BufferSource,
  );
  return new TextDecoder().decode(pt);
}

describe('device enrolment', () => {
  it('wraps the unlocked keys so only the device key can open them', async () => {
    state.set('cred-a', [
      {
        fingerprint: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        label: 'personal',
        armoredSecret: '-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----',
        revocation: '-----BEGIN PGP PUBLIC KEY BLOCK-----\ny\n-----END PGP PUBLIC KEY BLOCK-----',
      },
    ], new Uint8Array(32));

    const device = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits',
    ]);
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', device.publicKey));

    const blob = await sealForDevice(spki, 'test-device-token');
    const plain = JSON.parse(await openOnDeviceSide(blob, device.privateKey)) as {
      v: number;
      token: string;
      keys: { fingerprint: string; secret: string }[];
    };

    expect(plain.v).toBe(1);
    expect(plain.token).toBe('test-device-token');
    expect(plain.keys).toHaveLength(1);
    expect(plain.keys[0].fingerprint).toContain('AAAA');
    expect(plain.keys[0].secret).toContain('PRIVATE KEY BLOCK');

    state.clear();
  });

  it('does not open with a different device key', async () => {
    state.set('cred-a', [
      { fingerprint: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', label: 'x', armoredSecret: 's', revocation: '' },
    ], new Uint8Array(32));

    const device = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const other = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', device.publicKey));
    const blob = await sealForDevice(spki, 'test-device-token');

    await expect(openOnDeviceSide(blob, other.privateKey)).rejects.toThrow();
    state.clear();
  });
});
