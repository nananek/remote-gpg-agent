---
name: remote-gpg-agent-release
description: remote-gpg-agent のリリース（版上げとタグリリース）を実行する手順。「リリース」「版上げ」「タグリリース」を依頼されたときに使う。
---

# remote-gpg-agent のリリース手順

この手順だけで版上げから配布確認まで行える。最初にバージョニングの規則と配布の前提を確認し、そのあと更新手順を進める。

## バージョニング

- 版数の正本は `android/app/build.gradle.kts` の `versionName` と `versionCode`。現在の値は `0.4.0` と `17`。
- 次の箇所を同じ版数にそろえる。
  - `android/desktop/build.gradle.kts` の `rgaVersion` 既定値
  - リリースのタグ名。`v<versionName>`（現在なら `v0.4.0`）にする
  - 必要なメタデータと、版数を例にしているドキュメント（`docs/linux.md` など）
- 上げ方の目安はセマンティックバージョニングに従う。互換性のない変更ならメジャー、新機能ならマイナー、修正のみならパッチ。`versionCode` はリリースのたびに必ず 1 増やす（現在の `17` なら次は `18`）。
- デスクトップ側の仮の既定値だった `0.1.0` をプロジェクトの版数と取り違えないこと。2026-12-23 に `v0.1.0` のタグリリースを誤って作り、削除して `v0.4.0` で出し直した経緯がある。

## 配布の前提

- GitHub Pages の公開元は GitHub Actions。Release 公開時に `.github/workflows/fdroid.yml`（ワークフロー名 `release-pages`）が Android / Linux の配布物をひとつの Pages artifact にまとめて公開する。
- デプロイ後の F-Droid APK は公開済み index から SHA-256 を検証して引き継ぐ。`.deb` は `dist/` 内の最新バージョンだけを配信する。

## F-Droid 配布の自動化と署名鍵

- ワークフロー名は `release-pages`（`.github/workflows/fdroid.yml`）。`build_fdroid` ジョブが JDK 17 で `:app:assembleRelease` を実行し、`apksigner` で署名を検証して APK の `versionName` / `versionCode` がタグ（`v<versionName>`）と `build.gradle.kts` に一致することを確認する。`build-dist` は Linux `.deb` を組み立てる。
- `deploy` ジョブが既存の公開 APK を保ったまま F-Droid 索引を再生成・署名し、Android / Linux 配布物とランディングページを GitHub Pages artifact としてデプロイする。`gh-pages` ブランチへ push しない。
- 必要な GitHub Secrets は 8 件:
  - `ANDROID_KEYSTORE_BASE64`
  - `ANDROID_KEYSTORE_PASSWORD`
  - `ANDROID_KEYSTORE_ALIAS`
  - `ANDROID_KEYSTORE_KEY_PASSWORD`
  - `FDROID_KEYSTORE_BASE64`
  - `FDROID_KEYSTORE_PASSWORD`
  - `FDROID_KEYSTORE_ALIAS`（`fdroid`）
  - `FDROID_KEYSTORE_KEY_PASSWORD`
- APK 署名鍵は teyvat の `~/.config/remote-gpg-agent/` に残っていたものを回収して Secrets に登録した。証明書は従来の正規 APK と同じ（SHA-256 は公開索引の署名者 `1E92FA06…0FB4` と一致確認済み）なので、既存ユーザーは上書き更新できる。
- F-Droid リポジトリ署名鍵は旧鍵が見つからなかったため、2026-12-23 に新規作成した鍵へ交代した。新しい証明書の SHA-256 フィンガープリントは `39C87C927F60CA9560F0A73E0DA11628935BCCCEA246E380F216E2F226CD38BD`（`39C87C92…38BD`）。
- この交代により、F-Droid 利用者はリポジトリの再登録（フィンガープリントの受け直し）が一度必要になる。トップページの指紋は `release-pages` workflow が F-Droid 索引から検証して生成する。

## 更新手順（リリース手順）

1. 版上げ PR を作る。`versionName` と `versionCode`、`android/desktop/build.gradle.kts` の `rgaVersion` 既定値（と必要なメタデータ）をそろえて更新し、マージする。
2. タグリリースを作る。次のコマンドでタグと Release を作る（`<版数>` は版上げ PR の `versionName`）。

   ```sh
   gh release create v<版数> --target main --generate-notes
   ```

3. 配布を確認する。タグリリースで dist と F-Droid の両方が配布される。F-Droid 側は publish 後、索引の version と署名フィンガープリントを確認する。
   - `release-pages` の `build_fdroid`、`build-dist`、`deploy` が success になっていること
   - Pages の `dist/latest.json` の `version` が新しい版になっていること
   - 公開された `.deb` の sha256 が `latest.json` の `sha256` と一致すること
   - Pages の `fdroid/repo/index-v1.json` で `work.chromoly.rga` の新しい版（`version` と `versionCode`）が配信され、既存 APK も残っていること
   - Pages の `fdroid/repo/index.xml` の署名者フィンガープリントとトップページの指紋が `39C87C92…38BD`（16 進 64 桁 / コロン区切り）になっていること
   - F-Droid 側（トップページと `fdroid/repo`）が無事であること
4. Repository Settings → Pages の Source を **GitHub Actions** にし、`github-pages` Environment の Deployment branches and tags で `v*` タグを許可する。
