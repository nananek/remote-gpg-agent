# Android アプリ（Remote GPG Agent）

PWA の Service Worker が差し替わると承認 UI ごと偽装されうる、という経路を消すためのクライアント。
鍵を扱うコードを APK に固定し、インストール時の署名検証だけを信頼の根にする。

- 表示名: `Remote GPG Agent`
- applicationId / namespace: `work.chromoly.rga`
- 配信: `https://nananek.github.io/remote-gpg-agent/fdroid/repo`（`fdroid-repo-on-pages`）

## なぜ WebView ではないか

WebView に WebAuthn が無いので、パスキーはどのみち native（Credential Manager）で取ることになる。
JS 側の `navigator.credentials` を差し替える作りは、結局ネイティブの橋と、
`android:apk-key-hash:` origin の受け入れをサーバに要求する。ならば暗号も native に置く方が
層が減る。UI は Compose で書き直す（PWA の HTML は持ち込まない）。

## 通信

- エンドポイントは PWA と同じ `https://<host>.<tailnet>.ts.net`（443）。mTLS は使わない
  （8443 のクライアント証明書は `rga client` の識別用）。
- セッションは Cookie。OkHttp の CookieJar で保持し、`x-rga-client: android` を付ける。
- 証明書は Tailscale の公開証明書なので、端末の標準トラストで足りる。

## 認証（パスキー + PRF）

- `androidx.credentials` の `CreatePublicKeyCredential` / `GetPublicKeyCredential`。
- `clientDataJSON` の origin は `android:apk-key-hash:<base64url(sha256(署名証明書))>` になる。
  RP ID はホスト名のままなので、**サーバの `RPOrigins` にこの origin を足す**必要がある
  （署名鍵を変えると origin も変わる）。
- PRF の `results.first` はサーバに送らない（PWA と同じ）。送るのは `prf.enabled` だけ。

## 暗号（native）

| 用途 | 実装 |
| --- | --- |
| envelope 解錠 | HKDF-SHA256（salt=hkdfSalt, info=`remote-gpg-agent:v1:vault-wrap`）→ AES-256-GCM、AAD=fingerprint |
| 署名 | 32 byte の OpenPGP digest に Ed25519（BouncyCastle）。raw 64 byte を `signatureB64` で返す |
| 鍵生成 | bcpg の v4 EdDSA（curve25519Legacy 相当）。uid は PWA と同じ規則 |
| バックアップ | パスフレーズ付き armored 秘密鍵（S2K）。gpg / OpenPGP.js と相互運用できること |

**署名は digest モードだけ。** `rga client` は常に digest モードで要求し、署名パケットは
クライアント側が組む（`internal/client/sign.go`）。アプリが返すのは raw 署名だけなので、
OpenPGP のパケット組み立てを実装しなくてよい。`mode=data` の要求は「このアプリは非対応」として拒否する。

## 画面

1. 解錠（パスキー → PRF → envelope を開く）
2. 承認待ち一覧（目的・クライアント名・残り時間）
3. 要求の詳細（内容プレビュー / digest / dataSha256 / 大きいデータは「内容は確認できない」表示）→ 承認・拒否
4. 鍵（fingerprint・uid・公開鍵のコピー）
5. 設定（サーバ URL、通知、バックアップ）

端末は Pixel 10a（6.3" / 1080×2424 / 20:9）を基準にする。

## 通知

- FCM。`android/app/google-services.json`（プロジェクト `nekono-work`、パッケージ `work.chromoly.rga`）。
- サーバは HTTP v1 で送る。サービスアカウント鍵は `deploy/secrets/fcm.json` → コンテナの
  `/secrets/fcm.json`（読み取り専用、`RGA_FCM_CREDENTIALS`）。リポジトリには入れない。
- 通知本文は要求の `description` とクライアント名まで。データ本体・digest は載せない。
- FCM が使えない端末（Play services 無し）では、アプリを開いている間のポーリングだけになる。

## 署名鍵とビルド

- APK 署名鍵は F-Droid リポジトリ鍵（`~/fdroid-rga/keystore.jks`）とは**別**に持つ。
  リポジトリ鍵を失うと配信が止まり、APK 鍵を失うと更新できなくなる。両方バックアップする。
- ビルドはホストの SDK（`~/android-sdk/jdk` の JDK 17 + `~/android-sdk`）で回す。手順は
  `android/README.md`。署名鍵は `~/.config/remote-gpg-agent/android-keystore.properties`
  （`RGA_KEYSTORE_PROPERTIES` で差し替え可）。
- リリースは `./publish.sh app-release.apk --push`（`~/fdroid-rga`）。

## サーバ側に要る変更（実装済み）

1. WebAuthn の `RPOrigins` に Android の origin を追加（`RGA_ANDROID_ORIGINS`、カンマ区切り）。
2. `/.well-known/assetlinks.json` を配信（`RGA_ANDROID_PACKAGE` / `RGA_ANDROID_CERT_SHA256`）。
   RP ID と同じホストで返す必要がある（tailscale serve の 443 経由）。
3. 承認要求の FCM 送信（`internal/server/fcm.go`、HTTP v1 を stdlib で。鍵は
   `RGA_FCM_CREDENTIALS`）。通知に載せるのは目的とクライアント名だけ。
4. 要求の `clientName` は mTLS 証明書の CN なので、PWA/アプリからの承認には現れない。

## いまの状態

| 部分 | 状態 |
| --- | --- |
| 鍵の解錠（HKDF + AES-GCM） | 実装。PWA と同じ式 |
| digest 署名（32 byte → Ed25519） | 実装。OpenPGP.js の鍵で JVM テスト済み |
| パスキー（Credential Manager + PRF） | 実装。実機ではまだ通していない |
| 承認・拒否・一覧・ポーリング | 実装 |
| FCM 通知 | サーバ送信はテスト済み。端末受け取りは未検証 |
| 鍵の生成 / バックアップ書き出し / data モード | **未実装**（PWA で行う。data モードは明示的に拒否） |
| assetlinks の実機検証 | 未検証（配備先に env を入れてから） |

