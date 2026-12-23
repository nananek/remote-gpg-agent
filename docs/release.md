# リリース手順（概要）

版上げとリリースの要点をまとめる。詳細な手順と実行コマンドはスキル `.agent/skills/remote-gpg-agent-release/SKILL.md` を読む。

## バージョニング

- 版数の正本は `android/app/build.gradle.kts` の `versionName` と `versionCode`（現在 `0.4.0` / `17`）。
- 次の箇所を同じ版数にそろえ、タグは `v<versionName>` にする。
  - `android/desktop/build.gradle.kts` の `rgaVersion` 既定値
  - `.github/workflows/dist.yml` のタグなし実行時のフォールバック版
- 上げ方はセマンティックバージョニングに従う。互換性のない変更はメジャー、新機能はマイナー、修正のみはパッチ。`versionCode` はリリースのたびに必ず 1 増やす。

## 配布

- タグ `v*` の push（と手動実行）で `.github/workflows/dist.yml`（ワークフロー名 `dist`）と `.github/workflows/fdroid.yml`（ワークフロー名 `fdroid`）が動く。
- `dist` は `gh-pages` の `dist/` に Linux 版 `.deb` を置く。`fdroid` は同じ `gh-pages` の `fdroid/` に APK と F-Droid 索引を置き、トップの `index.html` のリポジトリ指紋を更新する。両者は同じ concurrency グループ `gh-pages-publish` で直列化される。
- 必要な GitHub Secrets は 8 件: `ANDROID_KEYSTORE_BASE64` / `ANDROID_KEYSTORE_PASSWORD` / `ANDROID_KEYSTORE_ALIAS` / `ANDROID_KEYSTORE_KEY_PASSWORD` / `FDROID_KEYSTORE_BASE64` / `FDROID_KEYSTORE_PASSWORD` / `FDROID_KEYSTORE_ALIAS` / `FDROID_KEYSTORE_KEY_PASSWORD`。
- APK 署名鍵は teyvat の `~/.config/remote-gpg-agent/` に残っていたものを回収して Secrets に登録した。証明書は従来と同一なので上書き更新できる。
- F-Droid リポジトリ署名鍵は旧鍵が見つからず、2026-12-23 に新規作成した鍵へ交代した。新しいフィンガープリントは `39C87C927F60CA9560F0A73E0DA11628935BCCCEA246E380F216E2F226CD38BD`（`39C87C92…38BD`）。F-Droid 利用者はリポジトリの再登録（フィンガープリントの受け直し）が一度必要。

## リリース手順

1. 版上げ PR で `versionName` / `versionCode`、`rgaVersion` 既定値、`dist.yml` のフォールバック版の 3 箇所を更新し、マージする。
2. タグリリースで `v<版数>` のタグと Release を作る。
3. 配布を確認する。タグリリースで dist と F-Droid の両方が配布される。F-Droid 側は publish 後、索引の version と署名フィンガープリントを確認する。`dist` ワークフローの build / publish が success で、Pages の `dist/latest.json` が新しい版を指し、公開された `.deb` の sha256 が `latest.json` と一致し、`fdroid` ワークフローの build / publish が success で、`fdroid/repo/index-v1.json` の `work.chromoly.rga` が新しい版を配信し、`fdroid/repo/index.xml` とトップページの指紋が `39C87C92…38BD` になっていることを確かめる。

GitHub Pages の公開元は `gh-pages` ブランチで、F-Droid 配布は同じブランチの `fdroid/` に置く。`dist` ワークフローは `gh-pages` の `dist/` だけを、`fdroid` ワークフローは `fdroid/` と `index.html` だけを更新する。
