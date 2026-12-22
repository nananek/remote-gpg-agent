# Linux アプリ（Remote GPG Agent）

Android アプリと同じ承認体験を Linux デスクトップで提供するクライアント。
設計の正は docs/android.md と設計メモで、ここには Linux 側の構成と現状だけを書く。
マイルストーン1として、共有 JVM モジュールと Secret Service 保管層までを実装した。
画面（Compose Multiplatform）と登録フローは次のマイルストーンで実装する。

## モジュール構成

Gradle ビルド（android/ 配下）は3モジュールになった。

| モジュール | 内容 |
| --- | --- |
| :app | Android アプリ。従来どおり |
| :shared | 純 JVM の共有コード。crypto（Pgp、Vault、DeviceEnvelope、B64）、TextSanitizer、data（Protocol、Api）と、その JVM テスト |
| :desktop | Linux デスクトップ。マイルストーン1では保管層と設定だけ |

:shared へ移したことで、TextSanitizer の sanitizePreview はモジュールを
またいで使うため internal から通常の公開関数へ変えた。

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
  実バックエンドでの重複時の挙動確認とあわせてマイルストーン2のゲートとする。
- LinuxConfig はサーバ URL など秘密でない設定だけを
  ~/.config/remote-gpg-agent/linux.json（権限 600）へ置く。
  トークンと秘密鍵はここへ書かない。書き込みは一時ファイル（権限 600 を
  内容より先に設定）から rename する原子的書き換えで、親ディレクトリは 700、
  シンボリックリンクは辿らない。JSON が壊れている場合は例外にせず
  デフォルト設定で起動する（クラッシュループ回避）。
- 依存の再現性のため、:shared と :desktop では Gradle の dependency locking を
  有効にし、解決された版（推移依存を含む）を gradle.lockfile に固定している。

## 確認した組み合わせ

- Gradle 9.9.3、Kotlin 2.4.21、JDK 17 で :shared と :desktop がビルドでき、テストが通る。
- Compose Multiplatform 1.13.0 の最小のデスクトップ画面（Material3）が
  同じ組み合わせでコンパイルできることを、別の小さなプロジェクトで確認した。
  :desktop への Compose 導入は画面のマイルストーンで行う。

## テスト

JDK 17 と Gradle 9.9.3 で、android/ 配下で実行する。

    ./gradlew :shared:test :desktop:test

- :shared は PgpTest 6件と DeviceEnvelopeTest 1件（どちらも従来の JVM テストをそのまま移したもの）
- :desktop は LinuxDeviceStoreTest 3件と SecretBackendTest 6件（どちらもフェイクの
  バックエンド。例外の伝播と不在メッセージの分類を確かめる）と LinuxConfigTest 6件

## 未確認のこと

- Secret Service の実体（GNOME Keyring など）に対する保存・取得・削除の実地確認。
  検証した VM には D-Bus のセッションバスはあったが、Secret Service の提供者が
  居なかった。実機か、keyring を立てた環境で確認する。マイルストーン2のゲートとする。
  あわせて、同一識別子に複数項目を作った状態で取得・削除が例外になること、
  ロック中に「未登録」と誤認しないことも実バックエンドで確認する（重複の
  全件削除による修復は java-keyring の公開 API ではできないため、手順は
  その確認結果を受けて決める）。
- Android アプリの assembleDebug の完走。検証環境から dl.google.com への
  TLS ハンドシェイクが切断され、既存依存の解決で止まったため未確認。
  :app の Kotlin コンパイルへ到達することと、その過程で見つけた
  internal 可視性の問題を直したことは確認済み。
