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
  - `.github/workflows/dist.yml` のタグなし実行時のフォールバック版
  - リリースのタグ名。`v<versionName>`（現在なら `v0.4.0`）にする
  - 必要なメタデータと、版数を例にしているドキュメント（`docs/linux.md` など）
- 上げ方の目安はセマンティックバージョニングに従う。互換性のない変更ならメジャー、新機能ならマイナー、修正のみならパッチ。`versionCode` はリリースのたびに必ず 1 増やす（現在の `17` なら次は `18`）。
- デスクトップ側の仮の既定値だった `0.1.0` をプロジェクトの版数と取り違えないこと。2026-12-23 に `v0.1.0` のタグリリースを誤って作り、削除して `v0.4.0` で出し直した経緯がある。

## 配布の前提

- GitHub Pages の公開元は `gh-pages` ブランチである。`main` のワークフローに Pages 関係が見当たらなくても、F-Droid 配布が存在しないと判断しないこと。F-Droid 配布は実在し、`gh-pages` ブランチの `fdroid/` で配布されている。
- `.github/workflows/dist.yml` は `gh-pages` ブランチの `dist/` だけを更新し、`fdroid/` には触らない。F-Droid 側の配布は `gh-pages` の `fdroid/` で別管理する。

## 更新手順（リリース手順）

1. 版上げ PR を作る。`versionName` と `versionCode`、`android/desktop/build.gradle.kts` の `rgaVersion` 既定値、`.github/workflows/dist.yml` のフォールバック版の 3 箇所（と必要なメタデータ）をそろえて更新し、マージする。
2. タグリリースを作る。次のコマンドでタグと Release を作る（`<版数>` は版上げ PR の `versionName`）。

   ```sh
   gh release create v<版数> --target main --generate-notes
   ```

3. 配布を確認する。
   - `dist` ワークフローの `build` と `publish` が success になっていること
   - Pages の `dist/latest.json` の `version` が新しい版になっていること
   - 公開された `.deb` の sha256 が `latest.json` の `sha256` と一致すること
   - F-Droid 側（トップページと `fdroid/repo`）が無事であること
4. F-Droid 側の配布は `gh-pages` ブランチの `fdroid/` で別管理であり、`dist` ワークフローからは触らない。Pages の公開元は `gh-pages` ブランチである。
