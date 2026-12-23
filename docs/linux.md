# Linux アプリ（Remote GPG Agent）

Android アプリと同じ承認体験を Linux デスクトップで提供するクライアント。
設計の正は docs/android.md と設計メモで、ここには Linux 側の構成と現状だけを書く。
マイルストーン2として、Compose Multiplatform の画面と端末登録フローまで実装した。

## モジュール構成

Gradle ビルド（android/ 配下）は3モジュールになった。

| モジュール | 内容 |
| --- | --- |
| :app | Android アプリ。従来どおり |
| :shared | 純 JVM の共有コード。crypto（Pgp、Vault、DeviceEnvelope、B64）、TextSanitizer、data（Protocol、Api）と、その JVM テスト |
| :desktop | Linux デスクトップ。保管層と設定、Compose Multiplatform の画面、DesktopApprover、登録フロー |

:shared へ移したことで、TextSanitizer の sanitizePreview はモジュールを
またいで使うため internal から通常の公開関数へ変えた。
Api は `x-rga-client` の値をコンストラクタ引数にし、既定値 `android` で
Android 版の挙動を変えず、デスクトップからは `linux` を渡す。
なおサーバ側（internal/）はこのヘッダ値を読んでおらず、表示・集計への影響はない
（値を使っているのは PWA の `pwa` のみ）。

## 保管層

- LinuxDeviceStore が StoredDevice の JSON を1項目として Secret Service へ預ける。
  実装は SecretBackend インターフェース越しで、本体は java-keyring 1.0.4
  （内部で de.swiesend の secret-service と dbus-java を使う）。
- 項目の識別は service が work.chromoly.rga、account が device-store/v1。
  設計メモの属性（application、kind、version）はこの2値へ写してある。
  java-keyring の公開 API では任意の属性を付けられないためで、追加の自前暗号化はしない。
- 平文ファイルへのフォールバックは作らない。Secret Service の実体が無い環境では、
  接続できないことが例外として表に出る。
- 「項目が無い」ことと「保管庫へアクセスできない」ことは分ける。java-keyring 1.0.4 は
  どちらも PasswordAccessException で返し、不在専用の型は無い（依存の実物で確認）。
  そのため不在はバックエンド実装ごとの不在メッセージ
  （Freedesktop の "No stored credentials match ..."、KWallet の "... is not in wallet"）
  で見分け、不在だけを取得の null と削除の正常終了にする。ロック中・D-Bus エラー等の
  アクセス失敗は例外として伝播させ、「未登録」に化けさせない。
- 同一の service / account に複数項目がある重複は、java-keyring の Freedesktop 実装が
  "Too many stored credentials match ..." の例外で検出するので、取得・保存・削除の
  いずれでも黙って1件を選ばず例外になる。ただし重複を全件消す修復はできない。
  java-keyring の公開 API には項目を列挙・個別削除する手段が無いためで、
  実バックエンドでの確認結果は下のゲート節に書く。
- LinuxConfig はサーバ URL など秘密でない設定だけを
  ~/.config/remote-gpg-agent/linux.json（権限 600）へ置く。
  トークンと秘密鍵はここへ書かない。書き込みは一時ファイル（権限 600 を
  内容より先に設定）から rename する原子的書き換えで、親ディレクトリは 700、
  シンボリックリンクは辿らない。JSON が壊れている場合は例外にせず
  デフォルト設定で起動する（クラッシュループ回避）。
- 依存の再現性のため、:shared と :desktop では Gradle の dependency locking を
  有効にし、解決された版（推移依存を含む）を gradle.lockfile に固定している。

## 解錠と秘密の置き場所

- 解錠は Secret Service（OS の login keyring）のロック解除に委譲する。
  Linux 版には生体認証も独自のパスフレーズも無い。ロック画面のボタンは
  保管庫から StoredDevice を読むだけで、ロック中の例外はそのまま画面に出す。
- デバイストークン・秘密鍵は Secret Service の1項目だけに保存する。
  ディスク上の設定ファイルやログには書かない。
- 一時 EC P-256 鍵と fetchToken は登録中だけメモリに置き、ファイルへ書かない。
  署名要求のたびに LinuxDeviceStore を読み直し、その時点の鍵で署名する。
- 削除（登録取り消し）は LinuxDeviceStore.clear()。バックエンドの削除が例外を
  投げた場合は成功扱いにせず、例外の内容を画面のエラーとして出す。

## 画面と登録フロー

1画面のウィンドウ構成で、次の画面を持つ（Compose Multiplatform 1.13.0、Material3）。

1. サーバ URL 設定（https:// のみ、LinuxConfig に保存）
2. 端末登録（ブラウザで PWA の `#device=<base64url(SPKI)>` を開き、貼り付けた戻りコードを処理）
3. ロック・読み込み（Secret Service から読み込むボタン。キーチェーンがロック中ならエラーをそのまま表示）
4. 承認待ち一覧（3 秒ごとのポーリング、残り時間表示）
5. 要求詳細（プレビュー、digest、dataSha256。1 MiB 超や本体未着は
   「内容は検証できません（content cannot be verified）」、mode=data は明示的に拒否）
6. 鍵一覧（fingerprint、uid、公開鍵のコピー）
7. 設定（サーバ URL の変更、登録の取り消し・削除、失敗時は例外をそのまま表示）

登録フローの詳細:

1. 端末登録画面で一時的な EC P-256 鍵対を作り（:shared の DeviceEnvelope）、
   `<serverUrl>/#device=<base64url(SPKI)>` を既定のブラウザ（xdg-open、だめなら
   java.awt.Desktop.browse）で開く。秘密鍵は保存しない。
2. PWA が戻りコード `deviceId.fetchToken` を表示するので、貼り付ける。
   形式は Android の deep-link フラグメントと同じ検証
   （deviceId 16..32、fetchToken 32..64 の `[A-Za-z0-9_-]`）。
3. fetchToken を Api.token に設定して `GET /api/v1/device/{deviceId}/blob` を1回だけ取得し、
   DeviceEnvelope で復号して StoredDevice を LinuxDeviceStore に保存する。
   失敗時は例外を画面に出し、保存しない。この中核は EnrollmentCore として
   ブロブ取得を差し替え可能にしてあり、JVM テストでフェイク取得を使う。
4. 保存後は解錠状態にして一覧ポーリングを開始する。

## 実 Secret Service ゲート結果

`gradle:9.9.3-jdk17` コンテナ内（root）で `gnome-keyring` と `dbus` を入れ、
`dbus-run-session` の下で `printf ... | gnome-keyring-daemon --daemonize --unlock`
を実行して Secret Service 実体を立て、`RGA_REAL_KEYRING=1` で
`SecretServiceBackendRealTest` を実行した（`--unlock --start` の組み合わせは
失敗し login collection が作られないため使わない）。

- 実行結果: `SecretServiceBackendRealTest` 1 件 passed。
- 実 SecretServiceBackend（java-keyring 経由）で、保存→取得、同一識別子への上書き、
  不在項目の取得が null、不在項目の削除が成功、削除後の取得が null、を確認した。
- 重複: 低レベル API（org.freedesktop.secret.simple.SimpleCollection の
  createItem、replace=false 相当）で同じ service/account の項目をもう1件作ったところ、
  取得は `com.github.javakeyring.PasswordAccessException: Too many stored credentials match
  <service> account: device-store/v1` で失敗し、黙って1件を選ばなかった。
  重複の全件削除は java-keyring の公開 API では列挙・個別削除の手段が無くできない
  （低レベル API 側にしか手段が無い）。
- ロック中: login collection をロックしてから取得したところ、例外が伝播し null には
  ならなかった。実際に観測したのは
  `java.lang.NullPointerException: Cannot read the array length because "value" is null`
  で、java-keyring 内部（空の secret 値）の NullPointerException だった。
  PasswordAccessException ではなく、不在扱いにもならなかった。

## 確認した組み合わせ

- Gradle 9.9.3、Kotlin 2.4.21、JDK 17 で :shared と :desktop がビルドでき、テストが通る。
- Compose Multiplatform 1.13.0（org.jetbrains.compose、Material3 は 1.13.0 の
  推移解決で 1.9.0）で :desktop の画面と DesktopApprover がコンパイル・テストできる。
- `:desktop:createDistributable` が成功し、アプリイメージ（約 138 MB）が出力される。
- Android アプリは従来の依存（Base の android app）のままで、API の既定値も `android` のまま。
- google() リポジトリは content filter で androidx / com.android / com.google 系の
  group に限定し、JetBrains Compose の解決を dl.google.com へ向けない。

## テスト

JDK 17 と Gradle 9.9.3 で、android/ 配下で実行する。
検証では `gradle:9.9.3-jdk17` コンテナ（`--net=host`、VM の CA を JDK cacerts へ取り込み、
作業ツリーをマウント）で同じコマンドを実行した。

    ./gradlew :shared:test :desktop:test

- :shared は PgpTest 6件と DeviceEnvelopeTest 1件（合計 7件）。従来の JVM テストのまま
- :desktop は 25件 passed＋ゲート用 1件 skipped（環境変数なし）。
  - DesktopApproverTest 4件（MockWebServer での `x-rga-client: linux` 登録確認、HTTP 401 で
    登録画面へ戻る、ポーリング失敗でエラーを出し既存一覧と解錠状態を壊さない、削除失敗を
    成功扱いにしない）
  - EnrollmentCoreTest 6件（戻りコードの妥当性・不正、実 DeviceEnvelope 相当の封印ブロブの
    復号と保存、誤った fetchToken・取得失敗・不正コードで保存しないこと）
  - LinuxConfigTest 6件、LinuxDeviceStoreTest 3件、SecretBackendTest 6件（フェイクのバックエンド）
  - SecretServiceBackendRealTest 1件は `RGA_REAL_KEYRING=1` のときだけ実行し、それ以外は skipped。
    実 Secret Service では上のゲート節のとおり 1件 passed を別途確認した

Web（web/）は Vitest 60件 passed（9ファイル）で、`npm run build` 後の web/dist を更新した。
変更は戻りコード `deviceId.fetchToken` の表示とコピーボタンの追加のみで、
既存の `work.chromoly.rga://paired#...` を開く「アプリに戻る」ボタンは維持している。

## 配布

Linux デスクトップ版の .deb は GitHub Pages で配る。GitHub Pages の公開元は
`gh-pages` ブランチで、Android 版の F-Droid リポジトリ（`fdroid/`）と同じ木の中に
Linux 版の配布物（`dist/`）を置く。`index.html`、`qr.png`、`fdroid/`、
`.nojekyll` は F-Droid 側のファイルなので、dist ワークフローからは触らない。

配布の定義は `.github/workflows/dist.yml` にあり、タグ `v*` の push と
`workflow_dispatch` で起動する。ビルドした .deb と `latest.json` だけを
`gh-pages` ブランチの `dist/` に置き、古い .deb は `dist/` の中だけで消す。
そのため `dist/` に残るのは最新の .deb と `latest.json` の2ファイルだけになる。
push の直前に `gh-pages` の最新を取り込んで rebase するので、F-Droid 側の
更新と競合しない。`dist/` 以外の変更が混じった場合は push せずに失敗させる。

- 配布 URL: [https://nananek.github.io/remote-gpg-agent/dist/](https://nananek.github.io/remote-gpg-agent/dist/)
- 更新情報: [https://nananek.github.io/remote-gpg-agent/dist/latest.json](https://nananek.github.io/remote-gpg-agent/dist/latest.json)

パッケージは `https://nananek.github.io/remote-gpg-agent/dist/remote-gpg-agent_<版>-1_amd64.deb` に置く。
版が 0.4.0 なら [remote-gpg-agent_0.4.0-1_amd64.deb](https://nananek.github.io/remote-gpg-agent/dist/remote-gpg-agent_0.4.0-1_amd64.deb) になる。

配布物に GPG 署名は付けない。完全性は latest.json の sha256 と Pages の HTTPS で担保する。

### latest.json の形式

```json
{
  "version": "0.4.0",
  "file": "remote-gpg-agent_0.4.0-1_amd64.deb",
  "sha256": "<.deb の sha256>",
  "url": "https://nananek.github.io/remote-gpg-agent/dist/remote-gpg-agent_0.4.0-1_amd64.deb"
}
```

### インストールと sha256 検証

`latest.json` と .deb を同じディレクトリにダウンロードして次を実行し、
`sha256sum` の出力が latest.json の `sha256` と一致することを確かめる。

```sh
sha256sum remote-gpg-agent_<版>-1_amd64.deb
cat latest.json
sudo apt install ./remote-gpg-agent_<版>-1_amd64.deb
```

### タグを打つと配布される流れ

1. main に版を上げたコミットを置き、`v<版>`（例: `v0.2.0`）のタグを push する。
2. dist ワークフローがタグ名から先頭の `v` を除いた版を `VERSION_NAME` にし、
   `./gradlew :desktop:packageDeb -PrgaVersion="$VERSION_NAME"` で .deb を作る。
   `-PrgaVersion` を指定しない既定値は 0.4.0 のまま。
3. ビルドした .deb と `latest.json` を作り、`gh-pages` ブランチをチェックアウトして
   `dist/` だけを最新の .deb と `latest.json` に置き換える。
4. `gh-pages` の最新を取り込んで rebase してから、GITHUB_TOKEN で `gh-pages` へ push する。
   push が競合で失敗した場合は取り込み直して再試行する。

`workflow_dispatch` で手動実行したときは版を 0.4.0 にする。

## 未確認のこと

- GUI の実画面確認。検証 VM にはデスクトップ環境が無く、Compose のコンパイル・
  画面コードのテスト・createDistributable までしか確認できていない。実機での表示・
  操作、xdg-open で既定ブラウザが開くこと、クリップボードへの公開鍵コピー、OS の
  login keyring がロックされているときの画面表示は未確認。
  ロック中の Secret Service 取得が例外を伝播すること自体は上のゲートで確認した。
- GitHub Actions 上でのタグ push によるビルドと `gh-pages` への push、GitHub Pages への
  反映。ローカルでは packageDeb、`latest.json` の sha256、`gh-pages` の木への
  `dist/` 追加までの確認にとどめている。
- Android アプリの assembleDebug の完走。検証環境から dl.google.com への
  TLS ハンドシェイクが切断され、既存依存の解決で止まったため未確認。
  :app の Kotlin コンパイルへ到達することと、その過程で見つけた
  internal 可視性の問題を直したことは確認済み。
