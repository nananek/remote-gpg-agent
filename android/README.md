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

## サーバ側

- パスキーの origin は `android:apk-key-hash:<base64url(sha256(署名証明書))>`。
  サーバは `RGA_ANDROID_ORIGINS` で受け入れる。
- `https://<host>/.well-known/assetlinks.json` が `RGA_ANDROID_PACKAGE` と
  `RGA_ANDROID_CERT_SHA256` から返る。
- 通知は FCM（`RGA_FCM_CREDENTIALS`）。未設定でも承認・一覧は動く。
