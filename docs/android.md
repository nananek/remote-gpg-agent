# Android アプリ（Remote GPG Agent）

PWA の Service Worker が差し替わると承認 UI ごと偽装されうる、という経路を消すためのクライアント。
鍵を扱うコードを APK に固定し、インストール時の署名検証だけを信頼の根にする。

- 表示名: `Remote GPG Agent`
- applicationId / namespace: `work.chromoly.rga`
- 配信: `https://nananek.github.io/remote-gpg-agent/fdroid/repo`（`fdroid-repo-on-pages`）

## なぜ WebView ではないか

WebView に WebAuthn が無く、ネイティブ（Credential Manager）は後述の理由で使えない。JS 側の
`navigator.credentials` を差し替えても同じ壁に当たるので、暗号も UI も native に置く。

## 通信

- エンドポイントは PWA と同じ `https://<host>.<tailnet>.ts.net`（443）。mTLS は使わない
  （8443 のクライアント証明書は `rga client` の識別用）。
- 認証はデバイストークン（下記）。`x-rga-client: android` を付ける。
- 証明書は Tailscale の公開証明書なので、端末の標準トラストで足りる。

## 認証（デバイス鍵。パスキーは PWA のまま）

**Credential Manager は使えない。** GMS は origin の関連付けを `digitalassetlinks.googleapis.com`
に問い合わせる。つまり Google が `https://<rpId>/.well-known/assetlinks.json` を取得できる
ことが条件で、tailnet の 100.64/10 には届かない（`[50152] RP ID cannot be validated`）。
assetlinks を置いても解けない。

**ブラウザ経由も鍵は取れない。** Custom Tab で PWA のパスキーを使うことはできるが（kakeibo の
ログインと同じ形）、PRF 出力はブラウザの外に出せない。アプリが鍵を開けることはできない。

したがってアプリは **PRF 相当のデバイス鍵**を自分で持つ。サーバは従来どおり暗号文だけ。

| 役目 | 鍵 | 置き場所 |
| --- | --- | --- |
| 鍵の引き渡し | EC P-256（公開鍵だけ PWA に渡す） | アプリプロセス内の一時鍵（登録時のみ、保存しない） |
| 解錠後の保管 | AES-256-GCM | Android Keystore、同上 |

登録（初回だけ）。受け渡しは Custom Tab のコールバックで行う（貼り付けも QR も要らない）:

1. アプリが一時的な **EC P-256** の鍵を作り（公開鍵だけを外に出す、秘密鍵は保存しない）、
   `https://<host>/#device=<base64url(SPKI)>` を Custom Tab で開く
2. Chrome 上でパスキーを出して PWA を解錠（PRF はブラウザ内で完結）
3. PWA がデバイストークンを生成し、デバイス公開鍵へ ECDH(P-256) → HKDF-SHA256 → AES-256-GCM で
   「解錠中の鍵」とトークンを包み、`POST /api/v1/device/enroll` に預ける。サーバは中身を読めず、
   トークンはハッシュだけを持つ。応答は短命の **fetchToken**（ブロブ取得専用、1 回だけ）
4. PWA が「アプリに戻る」ボタンを出し、押すと `work.chromoly.rga://paired#<deviceId>.<fetchToken>` を開く
   （非同期の `location` 書き換えは Chrome が外部スキームとして黙って捨てるので、必ず操作から開く。
   またカスタムスキームは authority の形でないと `android:host` に一致しない）
5. アプリが fetchToken でブロブを取得・復号し、中に入っている長期デバイストークンと鍵を
   Keystore の AES 鍵で包み直す

取りに来られなかった登録（2 分で期限切れ）は、長期トークンが封印済みブロブの中にしかなく、
アプリにも渡っていないので使えない。`device/enroll` と `GET /api/v1/devices` のたびに掃除し、
PWA の設定から個別に取り消せる。

ブロブを URL に載せずサーバに 2 分だけ置くのは、armored 鍵が複数あると URL が長くなりすぎるため。
URL フラグメント（`#device=`）はサーバに送られない。


以後は `Authorization: Bearer <デバイストークン>` で承認 API を叩く。トークンは鍵 ID の集合に
紐づき、見える要求はその鍵の分だけ（PWA の可視範囲と同じ規則）。

**失ったときは再登録。** パスキーのように認証器から再導出はできない。端末を失えばデバイス鍵も
消えるので、PWA のバックアップ（パスフレーズ付き .asc）から作り直す。

## 暗号（native）

| 用途 | 実装 |
| --- | --- |
| envelope 解錠 | HKDF-SHA256（salt=hkdfSalt, info=`remote-gpg-agent:v1:vault-wrap`）→ AES-256-GCM、AAD=fingerprint |
| vault 鍵の署名（digest） | 32 byte の OpenPGP digest に Ed25519（BouncyCastle）。raw 64 byte を `signatureB64` で返す |
| token 鍵の署名（data） | OpenKeychain（nananek フォーク）の OpenPGP API に `ACTION_DETACHED_SIGN` を依頼し、armored detached signature を `signatureArmored` で返す |
| token 鍵の検証 | BouncyCastle bcpg で 1 鍵リング・fingerprint/keyId・primary uid・署名可能で失効/期限切れでない鍵を確認 |
| 鍵生成 | bcpg の v4 EdDSA（curve25519Legacy 相当）。uid は PWA と同じ規則 |
| バックアップ | パスフレーズ付き armored 秘密鍵（S2K）。gpg / OpenPGP.js と相互運用できること |

**vault 鍵は従来どおり digest モードだけ。** `rga client` は常に digest モードで要求し、
署名パケットはクライアント側が組む（`internal/client/sign.go`）。アプリが返すのは raw 署名だけなので、
OpenPGP のパケット組み立てを実装しなくてよい。
`dataAvailable && dataSize <= 1 MiB` の要求では、承認直前に本文を取得して
`SHA-256(data || sigMeta || trailer)` を計算し直し、要求の digest と一致しなければ署名しない。
表示したプレビューが本文の先頭と一致することも確認する。

**`mode=data` は token 鍵（OpenKeychain + OpenPGP カード）だけで扱う。** vault 鍵には
secret が端末にあるので digest で足りるが、カード内の秘密鍵は OpenKeychain から外に
出せないので、本文を OpenKeychain に渡して detached 署名を作らせる。アプリは本文を
cacheDir へストリーミングし、`dataSize` と `dataSha256` を検算してから署名し、不一致なら署名しない。
ローカルに登録した token 鍵（fingerprint）と一致しない `mode=data` 要求は安全側で拒否する。

## 画面

1. 解錠（パスキー → PRF → envelope を開く）
2. 承認待ち一覧（目的・クライアント名・残り時間）
3. 要求の詳細（内容プレビュー / digest / dataSha256 / data モードはサイズ・SHA-256・
   `dataPreviewB64` の先頭。プレビューが無い・切り詰められている・バイナリのときは
   「内容は確認できない」旨を明示）→ 承認・拒否
4. 鍵（vault 鍵の数、登録済み token 鍵のラベルと fingerprint 下 16 桁、
   「セキュリティキーを追加」）
5. 設定（サーバ URL、通知、バックアップ）

端末は Pixel 10a（6.3" / 1080×2424 / 20:9）を基準にする。

## セキュリティキー（OpenPGP カード）で token 鍵署名

**前提は `nananek/open-keychain` フォーク。** アプリは PackageManager で
`org.sufficientlysecure.keychain` を解決し、未インストールなら
「OpenKeychain（nananek フォーク）をインストールしてください」と案内する。
`versionName` に `-nananek` が含まれない版は拒否する（`OpenKeychainVersion.evaluate`）。
manifest の `<queries>` に同パッケージを宣言している。

使う OpenPGP API は `open-keychain/openpgp-api` のコミット
`f91db6be300e8a777c49bbcb8ad0b3a9a583ef08` から必要ファイルだけを
`android/openpgp-api` モジュールに vendor している（Apache-2.0、出典は
[../THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)）。

### セットアップ（実機、カードは PC/スマホどちらでも）

1. 公開鍵を OpenKeychain に import する（PWA のバックアップや `gpg --export` の公開鍵）。
2. OpenKeychain でその鍵を開き、**Use Security Token** → **Promote** して、
   カード側の鍵をメインの署名鍵にする（OpenPGP カードの鍵とスロットを対応させる）。
3. rga アプリを解錠し、鍵画面 →「セキュリティキーを追加」。
4. OpenKeychain の鍵選択でその鍵を選び、rga アプリからの API 許可（初回）を承認する。
   続いてカードのタップと PIN を求められるので操作する。
5. アプリが公開鍵を検証して token 鍵として登録する（サーバに `signer: token` で登録される）。
6. クライアント（`rga client` など）から `git commit -S` などで要求を出す。
   `mode=data` の要求が承認待ちに届く。
7. アプリで要求のサイズ・SHA-256・プレビューを確認して「承認（セキュリティキー）」を押す。
   OpenKeychain の画面でカードのタップと PIN を済ませる。
8. `gpg --verify` や `git log --show-signature` で署名を検証する。

### 登録の契約

1. `POST /api/v1/token-keys/challenge`（body `{}`）→
   `{"challengeId","nonceB64","expiresAt"}`
2. OpenKeychain で `ACTION_GET_SIGN_KEY_ID`（`EXTRA_USER_ID` なし）→ 鍵選択と API 許可、
   `RESULT_SIGN_KEY_ID`（master key id）を得る。
3. `ACTION_GET_KEY`（`EXTRA_KEY_ID`、`EXTRA_REQUEST_ASCII_ARMOR=true`）→ armored 公開鍵。
4. 純関数 `parsePublicKey` で fingerprint 下位 64bit が master key id と一致すること、
   1 鍵リングであること、署名可能で失効/期限切れでないサブキー（または主鍵）があることを確認。
   ラベルは primary user id（空なら fingerprint 下 16 桁）。
5. 次の 5 行（UTF-8、末尾改行なし、LF 区切り）を
   `ACTION_DETACHED_SIGN`（`EXTRA_SIGN_KEY_ID=masterKeyId`、`EXTRA_REQUEST_ASCII_ARMOR=true`）で署名:
   ```
   rga-token-key:v1
   <challengeId>
   <nonceB64>
   <FINGERPRINT 大文字 40 hex>
   <keyID = FINGERPRINT の下位 16 hex 大文字>
   ```
6. `POST /api/v1/token-keys`（body `{"challengeId","label","publicKeyArmored","proofArmored"}`）→
   `{"keyId","fingerprint","signer":"token"}`。成功したら fingerprint / keyId / label を
   SharedPreferences に JSON で保存する（公開情報なので DeviceStore の生体認証保護には混ぜない）。

### 署名の流れ

- `PendingRequest.mode == "data"` を token 鍵要求として扱う。`keyFingerprint` から
  `keyId = Long.parseUnsignedLong(fingerprint 下位 16 hex, 16)` を導出し、
  `EXTRA_SIGN_KEY_ID` に渡す。保存済み token 鍵に一致しない data 要求は署名しない。
- 専用の `TokenSignActivity` が `GET /api/v1/requests/{id}/data` を cacheDir のファイルへ
  ストリーミングし、`expectedSize` / `expectedSha256` を検算する。
- `ACTION_DETACHED_SIGN` を実行し、`RESULT_CODE_USER_INTERACTION_REQUIRED` のたびに
  `RESULT_INTENT` を `StartIntentSenderForResult` で開き、返った Intent と**新しい**
  入力ストリーム（同じ cache ファイルを毎回開き直す）で `executeApi` を再実行する。
  初回 API 許可 → カード操作のように interaction は複数回続くことがある。
- `RESULT_DETACHED_SIGNATURE`（armored ASCII）を
  `POST /api/v1/requests/{id}/sign` の `{"signatureArmored": ...}` に送る。
- 一時ファイルは成功・失敗・キャンセル・画面回転の全経路で削除し、アプリ起動時にも
  cacheDir の孤児ファイルを掃除する。

### 制限

- 実カードでの E2E はこの開発 VM にカードが無いため未実施（JVM テストとビルドまで確認）。
- OpenKeychain 側の `RESULT_CANCELED` はユーザーキャンセルとして中断し、自動リトライしない。
- 画面回転・プロセス終了で進行中の登録/署名は自動再開しない。安全側で中断して再操作を促す。
- token 鍵の削除 UI は無い（登録・一覧のみ）。vault 鍵は引き続き digest モードだけ。
- カードのタップ・PIN・スロット選択は OpenKeychain に委ねる。アプリは PIN を受け取らない。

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

## サーバ側に要る変更

1. **デバイス登録**（PWA のセッションで認可）: PWA が生成したデバイストークンと、
   デバイス公開鍵宛のブロブを 2 分だけ預かり、短命の fetchToken を返す。
   ブロブは PWA が包んだ暗号文で、サーバは中身を読めない。
2. **Bearer 認証**: `/api/v1/requests`（一覧・data・sign・deny）を、セッション Cookie か
   デバイストークンのどちらでも通す。可視範囲はトークンに紐づく鍵 ID の集合で絞る。
3. 承認要求の FCM 送信（`internal/server/fcm.go`、HTTP v1 を stdlib で。鍵は
   `RGA_FCM_CREDENTIALS`）。通知に載せるのは目的とクライアント名だけ。
4. 要求の `clientName` は mTLS 証明書の CN なので、PWA/アプリからの承認には現れない。

`RGA_ANDROID_ORIGINS` と `/.well-known/assetlinks.json` は Credential Manager を試した名残で、
デバイス鍵方式では使わない（PWA の WebAuthn は従来どおり origin 一致だけで動く）。

## いまの状態

| 部分 | 状態 |
| --- | --- |
| 鍵の解錠（HKDF + AES-GCM） | 実装。PWA と同じ式 |
| digest 署名（32 byte → Ed25519） | 実装。OpenPGP.js の鍵で JVM テスト済み |
| パスキー（Credential Manager + PRF） | **使えない**（実機で `[50152]`。DAL を Google が取得できない）→ 削除した |
| デバイス鍵の登録（一時 EC 鍵 + 短命 fetchToken） | 実装。PWA の ECDH 包みは vitest、アプリの解錠は JVM で署名まで確認済み |
| Bearer 認証（デバイストークン） | 実装。サーバのテストで登録・取得・署名・可視範囲を確認 |
| 承認・拒否・一覧・ポーリング | 実装 |
| FCM 通知 | サーバ送信はテスト済み。端末受け取りは未検証 |
| vault 鍵の生成 / バックアップ書き出し | **未実装**（PWA で行う） |
| token 鍵の登録（OpenKeychain + セキュリティキー） | 実装。proof メッセージ・公開鍵検証・keyId 変換の JVM テスト済み、app のユニットテストとビルド確認 |
| data モード署名（OpenKeychain detached sign） | 実装。data 取得の hash/size 検算を JVM テスト済み。**実カード E2E は未検証** |
| OpenPGP API クライアント vendor | 実装（`android/openpgp-api`、Apache-2.0） |
| assetlinks の実機検証 | 未検証（配備先に env を入れてから） |

