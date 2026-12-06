import './styles.css';
import { api, type PendingRequest } from './api';
import { state } from './state';
import * as flows from './flows';
import {
  busy,
  clearError,
  renderApprove,
  renderDeviceConfirm,
  renderDeviceDone,
  renderPairingConfirm,
  renderPairingDone,
  renderPairingError,
  renderPairingQR,
  renderPairingWait,
  renderSettings,
  renderSetup,
  renderUnlock,
  removeRequestCard,
  root,
  setError,
  setPushMessage,
  setRequestBusy,
} from './views';
import { parsePairHash, receiveFromNewDevice, sendToNewDevice } from './pairing/flow';
import { enrollDevice, parseDeviceHash, type DeviceRequest } from './device';
import { renderQrSvg } from './pairing/qr';
import { pushPermission, subscribePush, testPush, unsubscribePush } from './push';
import { playRequestChime, primeSound, setSoundEnabled, soundEnabled } from './sound';

let polling = 0;
let renderedKey = '';
/** いま画面に出ている要求。署名後にその 1 件だけを取り除くために持つ。 */
let currentRequests: PendingRequest[] = [];
/** Face ID 中に別のカードを押しても、二重に署名しない。 */
let actionInFlight = false;
/** この画面で署名・拒否済みの要求。遅れて返ったポーリング結果で戻さない。 */
const resolvedIds = new Set<string>();
/** アプリから渡されたデバイス公開鍵（解錠後に確認画面を出す）。 */
let pendingDevice: DeviceRequest | null = null;

/** 直前に描画した要求 ID。解錠直後の一覧（null）では鳴らさない。 */
let knownRequestIds: Set<string> | null = null;

function announceArrivals(requests: PendingRequest[]): void {
  const previous = knownRequestIds;
  knownRequestIds = new Set(requests.map((r) => r.id));
  if (previous && requests.some((r) => !previous.has(r.id))) playRequestChime();
}

function stopPolling(): void {
  if (polling) {
    clearInterval(polling);
    polling = 0;
  }
}

function startPolling(): void {
  stopPolling();
  polling = window.setInterval(() => {
    if (!document.hidden && state.unlocked) void refresh(false);
  }, 3000);
}

/** 同じ内容の再描画でカウントダウンやスクロールを壊さないための比較キー。 */
function requestsKey(requests: PendingRequest[]): string {
  return JSON.stringify({
    requests: requests.map((r) => [r.id, r.expiresAt, r.dataSha256]),
    keys: state.keys.map((k) => [k.fingerprint, k.label]),
  });
}

async function refresh(force = true): Promise<void> {
  if (!state.unlocked) return;
  try {
    const { requests, serverNow } = await api.pending();
    const active = requests.filter((r) => !resolvedIds.has(r.id));
    currentRequests = active;
    announceArrivals(active);
    const key = requestsKey(active);
    if (!force && key === renderedKey) return;
    renderedKey = key;
    renderApprove({
      requests: active,
      serverNow,
      keys: state.keys,
      onSign: (r) => void sign(r),
      onDeny: (r) => void deny(r),
      onSettings: () => void showSettings(),
    });
  } catch (err) {
    setError((err as Error).message);
  }
}

async function sign(request: PendingRequest): Promise<void> {
  if (actionInFlight) return;
  actionInFlight = true;
  setRequestBusy(request.id, '署名しています...');
  try {
    await flows.approve(request, request.keyFingerprint);
    dropRequest(request.id);
  } catch (err) {
    await refresh();
    setError((err as Error).message);
  } finally {
    actionInFlight = false;
  }
}

async function deny(request: PendingRequest): Promise<void> {
  if (actionInFlight) return;
  actionInFlight = true;
  setRequestBusy(request.id, '拒否しています...');
  try {
    await flows.deny(request.id);
    dropRequest(request.id);
  } catch (err) {
    await refresh();
    setError((err as Error).message);
  } finally {
    actionInFlight = false;
  }
}

/** 解決した 1 件だけを一覧から外す。次のポーリングで差分があれば全体を描き直す。 */
function dropRequest(id: string): void {
  resolvedIds.add(id);
  currentRequests = currentRequests.filter((r) => r.id !== id);
  knownRequestIds?.delete(id);
  removeRequestCard(id);
  renderedKey = requestsKey(currentRequests);
}

async function showSettings(notice = ''): Promise<void> {
  stopPolling();
  let status = { webpush: false, discord: false };
  try {
    status = await api.pushStatus();
  } catch {
    /* 通知 API が落ちていても設定画面自体は開く */
  }
  let devices: { deviceId: string; label: string; createdAt: string; pending: boolean }[] = [];
  try {
    devices = (await api.devices()).devices ?? [];
  } catch {
    /* 一覧が取れなくても他の設定は使える */
  }
  renderSettings({
    keys: state.keys,
    devices,
    deviceNotice: notice,
    onDeleteDevice: (id) => {
      const el = document.querySelector('#device-msg');
      if (el) el.textContent = '取り消しています…';
      api
        .deleteDevice(id)
        .then(() => showSettings('端末の登録を取り消しました'))
        .catch((err) => {
          if (el) el.textContent = (err as Error).message;
        });
    },
    pushSubscribed: status.webpush,
    pushPermission: pushPermission(),
    discordEnabled: status.discord,
    onBack: () => void refresh().then(startPolling),
    onAddPasskey: (label) => {
      busy('パスキーを追加しています（Face ID）');
      flows
        .addPasskey(label)
        .then(() => showSettings())
        .catch((err) => {
          void showSettings();
          setError((err as Error).message);
        });
    },
    onAddDevice: () => void startPairing(),
    onAddKey: (v) => {
      busy('鍵を生成しています');
      flows
        .addKey(v)
        .then(() => showSettings())
        .catch((err) => {
          void showSettings();
          setError((err as Error).message);
        });
    },
    onCopyPublicKey: (fingerprint) => {
      flows
        .publicKey(fingerprint)
        .then(async (armored) => {
          try {
            await navigator.clipboard.writeText(armored);
            setError('公開鍵をコピーしました');
          } catch {
            // クリップボードが使えない環境（iOS の standalone など）では共有シートに落とす。
            await deliver(`${fingerprint.slice(-16)}-public.asc`, armored);
          }
        })
        .catch((err) => setError((err as Error).message));
    },
    onBackup: (fingerprint, passphrase) => {
      if (passphrase.length < 8) {
        setError('パスフレーズは 8 文字以上にしてください');
        return;
      }
      flows
        .backup(fingerprint, passphrase)
        .then((armored) => deliver(`${fingerprint.slice(-16)}.asc`, armored))
        .catch((err) => setError((err as Error).message));
    },
    onRestore: (armored, passphrase, label) => {
      busy('復元しています');
      flows
        .restore(armored, passphrase, label)
        .then(() => showSettings())
        .catch((err) => {
          void showSettings();
          setError((err as Error).message);
        });
    },
    onSubscribePush: () => {
      subscribePush()
        .then(() => showSettings())
        .catch((err: unknown) => setError((err as Error).message));
    },
    onUnsubscribePush: () => {
      unsubscribePush()
        .then(() => showSettings())
        .catch((err: unknown) => setError((err as Error).message));
    },
    onTestPush: () => {
      setPushMessage('送信中…');
      testPush('webpush')
        .then((msg) => setPushMessage(msg))
        .catch((err: unknown) => setPushMessage((err as Error).message));
    },
    onTestDiscord: () => {
      testPush('discord')
        .then((msg) => setPushMessage(msg))
        .catch((err: unknown) => setPushMessage((err as Error).message));
    },
    soundEnabled: soundEnabled(),
    onToggleSound: () => {
      const next = !soundEnabled();
      setSoundEnabled(next);
      // 有効にしたときは、その場で確認できるよう 1 回鳴らす。
      if (next) playRequestChime();
      void showSettings();
    },
    onLogout: () => {
      void api.logout().finally(() => {
        state.clear();
        stopPolling();
        location.reload();
      });
    },
  });
}

/** iOS の standalone PWA では a[download] が不安定なので、share を優先する。 */
async function deliver(filename: string, text: string): Promise<void> {
  const file = new File([text], filename, { type: 'application/pgp-keys' });
  const nav = navigator as Navigator & {
    canShare?: (d: unknown) => boolean;
    share?: (d: unknown) => Promise<void>;
  };
  // 共有シートが使えるなら優先する。ただしキャンセルや失敗で何も残らないのは困るので、
  // 失敗したらダウンロードに落とす。
  if (nav.canShare?.({ files: [file] }) && typeof nav.share === 'function') {
    try {
      await nav.share({ files: [file], title: filename });
      return;
    } catch {
      /* ダウンロードへ */
    }
  }
  const url = URL.createObjectURL(file);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * 端末追加の送信側。QR を出し、相手が接続してきたらコードを突き合わせてから
 * DataChannel で鍵を渡す。サーバは SDP / ICE しか見ない。
 */
async function startPairing(): Promise<void> {
  stopPolling();
  const controller = new AbortController();
  try {
    await sendToNewDevice(
      {
        onQr: (url, expiresAt, keys) =>
          renderPairingQR({
            qrSvg: renderQrSvg(url),
            keys,
            expiresAt,
            onCancel: () => controller.abort(),
          }),
        onJoined: (label, code) =>
          new Promise<boolean>((resolve) => {
            renderPairingConfirm({
              label,
              code,
              keys: state.keys,
              onConfirm: () => resolve(true),
              onCancel: () => resolve(false),
            });
          }),
        onStatus: (lead) => renderPairingWait({ title: '端末を追加', lead }),
        onDone: (keys) =>
          renderPairingDone({ keys, onClose: () => void refresh().then(startPolling) }),
      },
      controller.signal,
    );
  } catch (err) {
    const message = (err as Error).message;
    if (message === '中止しました' || message === '転送を中止しました') {
      void refresh().then(startPolling);
      return;
    }
    renderPairingError({
      message,
      onRetry: () => void startPairing(),
      onClose: () => void refresh().then(startPolling),
    });
  }
}

/** 端末追加の受信側。QR の秘密は URL のフラグメントからだけ読む。 */
async function joinPairing(pair: { pairingId: string; secret: Uint8Array }): Promise<void> {
  let code = '';
  const render = (lead: string): void => renderPairingWait({ title: '端末を追加', lead, code });
  render('この端末を登録しています');
  const close = (): void => {
    if (state.unlocked) void refresh().then(startPolling);
    else location.replace(location.pathname);
  };
  try {
    await receiveFromNewDevice(
      pair.pairingId,
      pair.secret,
      {
        onStatus: render,
        onCode: (c) => {
          code = c;
          render('解錠中の端末と同じコードか確認してください');
        },
        onDone: (keys) => renderPairingDone({ keys, onClose: close }),
      },
      new AbortController().signal,
    );
  } catch (err) {
    renderPairingError({ message: (err as Error).message, onClose: close });
  }
}

async function boot(): Promise<void> {
  const device = parseDeviceHash(location.hash);
  if (device) {
    // 公開鍵はフラグメントなので履歴に残さない。
    history.replaceState(null, '', location.pathname + location.search);
    pendingDevice = device;
  }
  const pair = parsePairHash(location.hash);
  if (pair) {
    // QR の秘密を URL 履歴に残さない（サーバには元から送られない）。
    history.replaceState(null, '', location.pathname + location.search);
    void joinPairing(pair);
    return;
  }
  try {
    const me = await api.me();
    if (me.credentialCount === 0) {
      renderSetup({
        needsBootstrap: true,
        onSubmit: (v) => {
          busy('パスキーを作成しています（Face ID）');
          flows
            .bootstrap({ bootstrapToken: v.token, label: v.label, name: v.name, email: v.email })
            .then(() => void refresh().then(startPolling))
            .catch((err) => {
              renderSetup({ needsBootstrap: true, onSubmit: () => location.reload() });
              setError((err as Error).message);
            });
        },
      });
      return;
    }
    renderUnlock({ credentialCount: me.credentialCount, onUnlock: () => unlockNow() });
  } catch (err) {
    root().innerHTML = `<p class="error">${(err as Error).message}</p>`;
  }
}

/** 端末追加（Android アプリ）。解錠済みの鍵をデバイス公開鍵へ包んで預ける。 */
async function startDeviceEnroll(req: DeviceRequest): Promise<void> {
  stopPolling();
  const render = (): void =>
    renderDeviceConfirm({
      keys: state.keys.map((k) => ({ label: k.label, fingerprint: k.fingerprint })),
      onConfirm: () => {
        busy('鍵を包んでいます');
        enrollDevice(req.spki)
          .then((url) => {
            renderDeviceDone({ url, keys: state.keys.length });
          })
          .catch((err) => {
            render();
            setError((err as Error).message);
          });
      },
      onCancel: () => {
        history.replaceState(null, '', location.pathname);
        if (state.unlocked) void refresh().then(startPolling);
        else location.reload();
      },
    });
  render();
}

async function unlockNow(): Promise<void> {
  busy('解錠しています（Face ID）');
  try {
    const failed = await flows.unlock();
    if (pendingDevice) {
      const req = pendingDevice;
      pendingDevice = null;
      await startDeviceEnroll(req);
      return;
    }
    await refresh();
    startPolling();
    if (failed.length > 0) {
      setError(
        `復号できなかった鍵があります（envelope が壊れている可能性）: ${failed.join('、')}。` +
          'バックアップから復元してください。',
      );
    }
  } catch (err) {
    const me = await api.me().catch(() => null);
    renderUnlock({ credentialCount: me?.credentialCount ?? 0, onUnlock: () => unlockNow() });
    setError((err as Error).message);
  }
}

// AudioContext はユーザー操作の中でしか開始できない（iOS）。最初の操作で用意しておく。
document.addEventListener('pointerdown', primeSound, { capture: true, passive: true, once: true });
document.addEventListener('keydown', primeSound, { capture: true, once: true });

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && state.unlocked) void refresh();
});

void boot();
