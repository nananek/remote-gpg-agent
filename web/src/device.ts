import { api } from './api';
import { b64url, unb64url } from './b64';
import { state } from './state';

/**
 * 端末（Android アプリ）への鍵の受け渡し。
 *
 * アプリは PRF の代わりにデバイス鍵（Keystore の EC P-256）を持つ。ここでは
 * その公開鍵（SPKI）へ ECDH → HKDF-SHA256 → AES-256-GCM で「解錠中の鍵」を包み、
 * 短命のブロブとしてサーバに預ける。サーバは中身を復号できない。
 *
 * 戻り先はアプリのカスタムスキーム（Custom Tab のコールバック）。
 */

const INFO = new TextEncoder().encode('rga-device-wrap:v1');
// HKDF の salt は両側で固定（空 salt は実装によっては弾かれる）。
const SALT = new Uint8Array(32);

export interface DeviceRequest {
  spki: Uint8Array;
}

/** `#device=<base64url(SPKI)>` を読む。フラグメントなのでサーバには送られない。 */
export function parseDeviceHash(hash: string): DeviceRequest | null {
  const m = /^#device=([A-Za-z0-9_-]+)$/.exec(hash);
  if (!m) return null;
  const spki = unb64url(m[1]);
  if (spki.length < 60) return null;
  return { spki };
}

export function deviceReturnUrl(deviceId: string, fetchToken: string): string {
  // カスタムスキームは authority の形（//host）でないと Android の intent-filter に
  // 一致しない。`scheme:/paired` だと host が無く、android:host="paired" に当たらない。
  // ここに載せるのは短命で 1 回だけ使える fetchToken で、承認 API の
  // デバイストークンは封印済み blob の中だけに入れる。
  return `work.chromoly.rga://paired#${deviceId}.${fetchToken}`;
}

export async function sealForDevice(spki: Uint8Array, token: string): Promise<string> {
  const peer = await crypto.subtle.importKey(
    'spki',
    spki as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, eph.privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', bits as BufferSource, 'HKDF', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: SALT as BufferSource, info: INFO as BufferSource },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const payload = {
    v: 1,
    token,
    keys: state.keys.map((k) => ({
      fingerprint: k.fingerprint,
      label: k.label,
      secret: k.armoredSecret,
      revocation: k.revocation,
    })),
  };
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aes,
    new TextEncoder().encode(JSON.stringify(payload)),
  );
  const ephSpki = await crypto.subtle.exportKey('spki', eph.publicKey);

  return b64url(
    new TextEncoder().encode(
      JSON.stringify({
        v: 1,
        eph: b64url(new Uint8Array(ephSpki)),
        iv: b64url(iv),
        ct: b64url(new Uint8Array(ct)),
      }),
    ),
  );
}

/** 鍵を包んで預け、アプリへ戻る URL を返す。 */
export async function enrollDevice(spki: Uint8Array): Promise<string> {
  if (state.keys.length === 0) throw new Error('解錠してから端末を追加してください');
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const blobB64 = await sealForDevice(spki, token);
  const keyIds = state.keys.map((k) => k.fingerprint.slice(-16).toUpperCase());
  const res = await api.enrollDevice({ label: 'android', blobB64, keyIds, token });
  return deviceReturnUrl(res.deviceId, res.fetchToken);
}
