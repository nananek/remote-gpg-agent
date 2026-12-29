# openpgp-api（vendored）

OpenKeychain の OpenPGP API クライアントのうち、このアプリが使うファイルだけを同梱しています。

- 出典: <https://github.com/open-keychain/openpgp-api>
- コミット: `f91db6be300e8a777c49bbcb8ad0b3a9a583ef08`
  （`nananek/open-keychain` の `extern/openpgp-api-lib` submodule と同内容）
- ライセンス: Apache License 2.0（[LICENSE](LICENSE)）

同梱ファイル:

- `src/main/aidl/org/openintents/openpgp/IOpenPgpService2.aidl`
- `src/main/aidl/org/openintents/openpgp/IOpenPgpService.aidl`
- `src/main/java/org/openintents/openpgp/OpenPgpError.java`
- `src/main/java/org/openintents/openpgp/OpenPgpSignatureResult.java`
- `src/main/java/org/openintents/openpgp/OpenPgpDecryptionResult.java`
- `src/main/java/org/openintents/openpgp/OpenPgpMetadata.java`
- `src/main/java/org/openintents/openpgp/AutocryptPeerUpdate.java`
- `src/main/java/org/openintents/openpgp/util/OpenPgpApi.java`
- `src/main/java/org/openintents/openpgp/util/OpenPgpServiceConnection.java`
- `src/main/java/org/openintents/openpgp/util/ParcelFileDescriptorUtil.java`
- `src/main/java/org/openintents/openpgp/util/OpenPgpUtils.java`

JitPack / Maven からは取得せず、GitHub の上記コミットからコピーしています。
