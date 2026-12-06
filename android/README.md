# Remote GPG Agent（Android）

`work.chromoly.rga`。サーバの PWA と同じ API を使い、鍵を端末の外に出さずに digest へ署名する。
設計と現状は [../docs/android.md](../docs/android.md)。

## ビルド

ホストに JDK は無いが、SDK の中に 17 が入っている。それを使う。

```sh
cd android
export JAVA_HOME=$HOME/android-sdk/jdk ANDROID_HOME=$HOME/android-sdk ANDROID_SDK_ROOT=$HOME/android-sdk

./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest     # crypto のテスト（実機不要）
./gradlew :app:assembleRelease :app:lintRelease
```

- `app/google-services.json` はコミットしてある（公開設定）。無いチェックアウトでも
  ビルドは通るが、通知は初期化されない。
- リリース署名は `~/.config/remote-gpg-agent/android-keystore.properties`
  （`RGA_KEYSTORE_PROPERTIES` で差し替え）。無いと unsigned になる。
- `applicationId` は端末上の恒久 ID。変えると別アプリ扱いになる。

## テストが確かめていること

`app/src/test/java/work/chromoly/rga/PgpTest.kt` は `internal/e2e/testdata` の
OpenPGP.js 製の鍵を使う。

- 秘密鍵を読んで fingerprint が一致する
- 秘密鍵 packet の seed から導いた公開鍵が、鍵 packet の Q と一致する
- 32 byte digest への署名が、その公開鍵で検証できる
- `SHA-256(data || sigMeta || trailer)` が client / PWA と同じ値になる

## サーバ側

- 登録は `POST /api/v1/device/enroll`（PWA のセッションで認可）。PWA が生成した
  デバイストークンと包んだ鍵を預かり、サーバはトークンのハッシュだけを持つ。
- `GET /api/v1/devices` で登録済みの端末、`DELETE /api/v1/device/{id}` で取り消し。
  取りに来られなかった登録は期限切れで自動的に掃除される。
- アプリは `GET /api/v1/device/{id}/blob` を、登録時に発行された短命の fetchToken で
  1 回だけ取りに来る（2 分で失効）。fetchToken は承認 API には使えない。
- 長期のデバイストークンは封印済みブロブの中だけに入っており、取り出した後は
  承認 API の Bearer として使う。
- 承認 API はセッション Cookie かデバイストークンのどちらでも通る。
- 通知は FCM（`RGA_FCM_CREDENTIALS`）。未設定でも承認・一覧は動く。
