# リリース手順（概要）

版上げとリリースの要点をまとめる。詳細な手順と実行コマンドはスキル `.agent/skills/remote-gpg-agent-release/SKILL.md` を読む。

## バージョニング

- 版数の正本は `android/app/build.gradle.kts` の `versionName` と `versionCode`（現在 `0.4.0` / `17`）。
- 次の箇所を同じ版数にそろえ、タグは `v<versionName>` にする。
  - `android/desktop/build.gradle.kts` の `rgaVersion` 既定値
  - `.github/workflows/dist.yml` のタグなし実行時のフォールバック版
- 上げ方はセマンティックバージョニングに従う。互換性のない変更はメジャー、新機能はマイナー、修正のみはパッチ。`versionCode` はリリースのたびに必ず 1 増やす。

## リリース手順

1. 版上げ PR で `versionName` / `versionCode`、`rgaVersion` 既定値、`dist.yml` のフォールバック版の 3 箇所を更新し、マージする。
2. タグリリースで `v<版数>` のタグと Release を作る。
3. 配布を確認する。`dist` ワークフローの build / publish が success で、Pages の `dist/latest.json` が新しい版を指し、公開された `.deb` の sha256 が `latest.json` と一致し、F-Droid 側（トップページと `fdroid/repo`）が無事であることを確かめる。

GitHub Pages の公開元は `gh-pages` ブランチで、F-Droid 配布は同じブランチの `fdroid/` に置く。`dist` ワークフローは `gh-pages` の `dist/` だけを更新する。
