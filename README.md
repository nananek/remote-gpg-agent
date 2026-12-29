# remote-gpg-agent

PWA から `git commit -S` / `makepkg --sign` を完了させるための署名基盤。
秘密鍵は PWA の中で生まれ、PWA の中だけで使われる。サーバは **passkey(PRF) で暗号化された
バイト列を預かるだけ**で、平文の秘密鍵もパスフレーズも持たない。

```
[git / makepkg]
      │ gpg 互換の引数
      ▼
[rga client × N] ── mTLS (8443) ──▶ [rga-server] ◀── HTTPS ── [PWA × N]
      │                                │  envelope の出し入れだけ        │ passkey で解錠
      │ 返ってきた署名を検証            │                              │ 署名はここで完結
      ▼                                ▼
[gpg で GOODSIG]                    [bbolt]
```

利用者は 1 人。1 台のサーバに、署名する端末（`rga client`）と承認する PWA を何台でもつなぐ。
鍵束（vault）は 1 つで、クライアント証明書は端末の識別に使うだけ。どの鍵を署名できるかは
承認するパスキーがその鍵を解錠できるかで決まり、クライアントごとに鍵を分ける仕組みはない
（分けたいならサーバを分ける）。

## セキュリティモデル

| 場所 | 持つもの | 持たないもの |
| --- | --- | --- |
| PWA（各端末） | 秘密鍵（メモリ上）、パスキー | — |
| rga-server | 暗号化済み envelope、公開鍵、パスキーの公開鍵 | 秘密鍵、パスフレーズ、PRF 出力 |
| rga client | クライアント証明書、ピン留めした fingerprint | 秘密鍵 |

- envelope は `HKDF-SHA256(PRF出力, salt)` → AES-256-GCM。AAD は鍵の fingerprint。
- envelope を紐付けるには、その鍵の秘密鍵による所持証明（credential・keyId・salt・IV・ciphertext への署名）が要る。
  サーバは公開鍵で検証し、封印先の credential がセッションと一致しない要求も拒否する。
- PRF 非対応の authenticator は登録時に拒否する（解錠できないパスキーを作らせない）。
- パスキーは増やせる。追加したパスキーには、そのとき解錠していたパスキーが開ける鍵だけが再封印される
  （全鍵を自動で引き継ぐわけではない。他のパスキーでしか開けない鍵は、そのパスキーで解錠して扱う）。
- 解錠時に復号できなかった envelope はスキップし、残りの鍵はそのまま使える（壊れた鍵だけバックアップから戻す）。
- クライアントは、返ってきた署名を **自分が送ったバイト列とピン留め fingerprint** で必ず検証する。
  サーバがデータをすり替えても通らない。
- 署名要求は既定で **digest モード**。クライアントが OpenPGP の署名対象 digest を計算し、
  PWA にはその digest だけを送る。パッケージのような大きいファイルの本体はサーバに送らない。
  小さいデータ（1 MiB 以下）は PWA が内容と digest の対応を検証できるよう同梱する。
  大きいデータでは PWA は内容を検証できないため、承認画面にその旨を表示する。
- 通信は Tailscale の上に mTLS を重ねる。8443 は tailscaled で TLS 終端しない（証明書を消さないため）。

### 端末の追加（Apple ↔ Android）

PRF の出力は credential ごとに決まるので、iCloud キーチェーンで同期したパスキーと
Google パスワード マネージャーのパスキーでは同じ値にならない。相手の PRF で封印し直すには、
平文を一度その端末に渡すしかない。そこで、解錠済みの端末から新しい端末へ、
WebRTC の DataChannel で鍵素材を直接渡す。

1. 解錠済みの端末（設定 →「端末を追加」）で Face ID を取り直し、QR を表示する。
   QR のフラグメントに 32 バイトの秘密 `S` が入り、サーバへは `H(S)` だけを預ける。
2. 新しい端末でカメラから QR を開き、その端末のパスキー（PRF 対応）を作る。
3. 両方の画面に 6 桁のコードが出るので、一致を確認してから鍵を渡す。
4. 鍵は `HKDF(S)` で導いた AES-256-GCM で DataChannel 上を流れる。AAD には両端末の
   credential と DTLS 証明書の fingerprint を入れているので、シグナリングを差し替えられると
   復号に失敗する。サーバが見るのは SDP / ICE だけ。
5. 受け取った端末は、自分の PRF で各鍵を封印し直してアップロードする。以後その端末の
   パスキーだけで解錠できる。

前提と注意:

- 2 台を**同じ Wi-Fi** に接続する。AP アイソレーションが有効な Wi-Fi やモバイル回線では
  直接つながらない（中継はしない）。iOS / Chrome のローカルネットワーク許可も必要。
- Android は Chrome で開く（Google パスワード マネージャーの PRF が要る）。
- 転送は 2 分で失効する単発の pairing。`RGA_PAIRING_TTL_SEC` で延ばせる。
- **QR を他人に撮影された場合**、その相手が先に接続して鍵を受け取れる。6 桁コードは
  QR から計算できるので認証にはならない。正規の端末側でエラーが出たら中止する。
- **envelope を消しても、渡した秘密鍵は無効化できない。** 端末を手放すときは GPG 鍵を
  ローテーションする。

## リポジトリ構成

```
cmd/rga-server/    サーバ（PWA 配信 + mTLS API + WebAuthn + Web Push）
cmd/rga/           クライアント CLI（ping / sign / gpg-compat / keys / public-key）
internal/protocol/ JSON 契約と keyId 導出
internal/store/    bbolt 永続化
internal/server/   2 listener、WebAuthn、vault、承認 API
internal/client/   gpg 引数パース、mTLS transport、digest と signature packet の組み立て
internal/pgpverify/ 返却署名のローカル検証
web/               PWA（Vite + TypeScript + OpenPGP.js v6）。ビルド成果物 dist/ は commit 済み
android/           承認用の Android アプリ（work.chromoly.rga）。[docs/android.md](docs/android.md)
deploy/            Dockerfile / docker-compose.yml / tailscale serve 設定
.github/           CI（テスト + ghcr への distroless nonroot イメージ publish）
```

## 開発

Go も Node もホストに入れず、Docker で回す。

```sh
make test    # golang:1.27 コンテナで go test ./... （vendor 使用、ネットワーク不要）
make vet
make build   # bin/rga-server と bin/rga
make web     # PWA をビルドして web/dist を更新
```

PWA の単体テストは `cd web && NODE_ENV=development npm ci && npx vitest run`。

### 相互運用テスト（e2e）

`internal/e2e` は「OpenPGP.js の署名を本物の gpg が受け入れるか」「git commit -S が通るか」を
実際の `gpg` / `git` で確かめる。gpg の無い環境では自動で skip するので、ホストで実行する。

```sh
GOFLAGS="-mod=vendor" GOPROXY=off go test ./internal/e2e -v
# --- PASS: TestOpenPGPJSFixtureVerifiesWithGPG
# --- PASS: TestSignLoopProducesGPGVerifiableSignature
# --- PASS: TestGitCommitWithRemoteSigning
```

fixture を作り直すときは `cd web && node scripts/gen-openpgp-fixture.mjs ../internal/e2e/testdata`。

## サーバの配備

別サーバに docker-compose（tailscale サイドカー + rga-server）で置く。手順は
[docs/deploy.md](docs/deploy.md)。

## クライアントの設定

`~/.config/remote-gpg-agent/config.json`（`RGA_CONFIG` で変更可、mode 600 推奨）:

```json
{
  "url": "https://<host>.<tailnet>.ts.net:8443",
  "caCert": "~/.config/remote-gpg-agent/ca.pem",
  "clientCert": "~/.config/remote-gpg-agent/client.pem",
  "clientKey": "~/.config/remote-gpg-agent/client.key",
  "defaultKeyFingerprint": "<40桁の fingerprint>",
  "timeoutSec": 900
}
```

`timeoutSec` は要求を出してから PWA の承認を待つ上限（既定 900 秒 = 15 分）。
サーバ側の要求の寿命は、client が送った `timeoutSec` に 120 秒の余裕を足した値と
`RGA_REQUEST_TTL_SEC`（既定 900 秒）の大きい方になる。client が待つのをやめると
要求は取り消され、PWA の承認待ちには残らない。
PWA の承認画面には残り時間がドーナツで表示され、減るにつれて緑から赤に変わる。

動作確認:

```sh
rga ping        # {"mode":"client","ok":true}
rga keys        # PWA で作った鍵が出る
```

### git

`gpg.program` は実行ファイル 1 つしか取れないので、ラッパーを置く:

```sh
install -m 755 scripts/rga-gpg-sign ~/.local/bin/rga-gpg-sign
git config --global gpg.program ~/.local/bin/rga-gpg-sign
git config --global gpg.format openpgp
git config --global user.signingkey <fingerprint>
git config --global commit.gpgsign true
```

`rga gpg-compat` は `--detach-sign` だけを遠隔署名に回し、`--verify` などは本物の gpg
（`REAL_GPG`、既定 `/usr/bin/gpg`）にそのまま渡す。これで `git log --show-signature` も動く。

### makepkg

`makepkg --sign` は PATH 上の `gpg` を呼ぶので、シムを前段に置く:

```sh
install -m 755 scripts/gpg-shim ~/.local/bin/gpg
export PATH="$HOME/.local/bin:$PATH"
```

`--no-armor` を付けた detach-sign では `.sig` を binary で書き、
それ以外（git のコミット署名や `makepkg --sign`）は armor で返す。

### 署名の形式（armor / binary）と GitHub の unverified

`git` は `-bsau` で署名を要求し、返ってきたバイト列をそのまま `gpgsig` ヘッダに入れる。
このとき git は署名中の NUL バイトで切り詰めるため、binary 署名を返すと `gpgsig` が
数バイトになり、GitHub は `unknown_signature_type`（unverified）と表示する。
そのため `rga gpg-compat` は標準出力へは常に armor を返す（`--no-armor` 付きでも、
出力先がファイルのときだけ binary にする）。

`gpg.program` のラッパーや SSH 越しのシムは、rga の出力をそのまま git に渡すこと。
armor をほどく（`gpg --dearmor` など）と上の理由でコミット署名が壊れる。

コミットの署名が armor かどうかは 1 行で確かめられる:

```sh
git cat-file commit HEAD | sed -n '/^gpgsig/,/^[^ ]/p' | head -2
```

数バイトしか出ない、あるいは `git log --show-signature` が
`bad/incompatible signature` になる場合は、シムかラッパーが署名を加工している。
加工をやめて `exec rga gpg-compat "$@"`（SSH 越しなら host 側で同じものを実行）に戻し、
壊れたコミットは `git commit --amend -S` で署名し直す。

## Android アプリ（F-Droid）

PWA の代わりに、署名済みの APK を F-Droid から入れる。PWA は毎回サーバからコードを
取り直すので、サーバ（または経路）が差し替わると承認 UI ごと偽装されうる。APK は
インストール時に OS が署名を確かめ、以後コードは変わらない。鍵を扱うのはその APK の中だけ。

<img src="docs/fdroid-qr.png" alt="F-Droid リポジトリ追加用の QR" width="260">

- リポジトリ: `https://nananek.github.io/remote-gpg-agent/fdroid/repo`
- applicationId: `work.chromoly.rga`（表示名は `Remote GPG Agent`）
- 指紋 (SHA-256): `A7:B1:DB:4B:AD:42:F9:BF:E9:CE:32:A0:6D:CA:D2:41:CA:4E:25:49:E8:B7:10:EB:11:AE:0E:24:3B:79:13:41`
- 追加: F-Droid → 設定 → リポジトリ → ＋ → QR をスキャン（URL と指紋の手入力でもよい）

F-Droid には 0.1.0 を置いてある。サーバ側に `RGA_ANDROID_ORIGINS` と
`/.well-known/assetlinks.json` の設定が入っていないとパスキーでログインできない
（[docs/deploy.md](docs/deploy.md) §9）。

Android アプリは vault 鍵の digest 署名に加えて、`nananek/open-keychain` フォーク +
OpenPGP カード（セキュリティキー）の token 鍵で `mode=data` を detached 署名できる
（[docs/android.md](docs/android.md) §セキュリティキー）。

## PWA の使い方

1. `https://<host>.<tailnet>.ts.net` を開く（ホーム画面に追加しておく）。
2. 「パスキーを作って鍵を生成」— 名前とメールを入れる。これが鍵の uid になる。
3. 表示されるバックアップ（パスフレーズ付き `.asc`）を保存する。
4. 端末で `git commit -S` すると、PWA に承認待ちが出る。Face ID で解錠して署名。
   `makepkg --sign` / `repo-add` の署名は「Arch パッケージ署名」「Arch リポジトリ DB 署名」として
   別に表示され、git のコミットはメッセージ・作成者・tree をコミットらしい形で確認できる。
5. 2 台目以降のパスキーは「パスキーを追加」から。いま解錠中のパスキーが開ける鍵が再封印される
   （他のパスキーでしか開けない鍵は引き継がれない）。

### 通知

設定画面の「通知」で Web Push を有効/無効にできる。通知が届かない時は
「通知を無効にする」→「通知を有効にする」で購読を作り直してから
「テスト通知を送る」で疎通を確認する（iOS は 設定 → 通知 → remote-gpg-agent も確認）。

PWA を開いている間は、新しい署名要求が届くと短い効果音が鳴る。設定画面の「効果音」で
オフにできる。

Discord にも流したい場合は `rga.env` に webhook を入れて再起動する:

```
RGA_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
```

設定画面に「Discord にテスト送信」が出る。Discord は payload の `description`
（リポジトリ名程度）と鍵 fingerprint だけを送り、データ本体は送らない。

## 既知の制約

- パスキーの PRF 拡張が必須（iOS 18+ / Safari、Chrome など）。非対応環境では登録できない。
- 鍵は OpenPGP.js の `curve25519Legacy`（v4）。GnuPG 2.4 との相互運用を e2e で固定している。
- digest モードの PWA は WebCrypto の Ed25519 で 32 byte の digest に署名する。
  iOS 18+ / 現行の Chrome・Firefox が対象。非対応のブラウザでは署名できない。
- 1 MiB を超えるデータは PWA に本体が送られない。承認画面のファイル名・サイズ・SHA-256 と、
  端末側のビルド結果を照合してから承認する。
- サーバを落とすと署名できない。バックアップ `.asc` から gpg に戻す道は常に残す。
- 利用者 1 人・vault 1 つが前提。クライアント証明書は台数分発行できるが、鍵は全クライアントで共有される。
- クライアント証明書の失効は `RGA_REVOKED_CLIENT_FPS`（SHA-256 fingerprint のカンマ区切り）で行う。
  サーバがハンドシェイク時に照合し、一致する証明書を拒否する。反映には再起動が要る。CRL/OCSP は
  見ていない。全クライアントを一括で切るには CA ごと作り直してサーバ証明書と全クライアントを配り直す。
- `web/dist/` は commit 済み。PWA を変えたら `make web` して一緒にコミットする。

## ライセンス

オリジナルコードは [MIT License](LICENSE)。`web/dist` には OpenPGP.js 6.3.2
（LGPL-3.0-or-later）がバンドルされている。LGPL 対象部分の扱いと再ビルド方法は
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照。

実機での確認項目:

- 同一 Wi-Fi で iPhone → Android の追加が完了し、Android 側のパスキーだけで解錠できる。
- モバイル回線（または AP アイソレーション有効な Wi-Fi）では「2 台を直接つなげませんでした」と
  出て、鍵が 1 つも渡らない。
- QR を表示したまま 2 分経つと期限切れになり、追加されない。
