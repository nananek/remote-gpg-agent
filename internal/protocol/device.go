package protocol

import "time"

// 端末（Android アプリ）の登録契約。
//
// アプリは PRF の代わりに自分で作ったデバイス秘密を持つ。PWA は解錠中の鍵を
// そのデバイス鍵（EC P-256）へ ECDH で包み、短命のブロブとしてサーバに預ける。
// サーバは中身を復号できないまま預かり、アプリが取りに来たら渡して消す。
const (
	// DeviceIDBytes はデバイス ID の長さ。
	DeviceIDBytes = 16
	// DeviceTokenBytes は Bearer トークンの長さ。
	DeviceTokenBytes = 32
	// DeviceBlobTTL は包んだ鍵を預かっておく時間。
	DeviceBlobTTL = 2 * time.Minute
	// DevicePrincipalPrefix は通知の購読などでデバイスを識別する接頭辞。
	DevicePrincipalPrefix = "device:"
	// DeviceWrapV1 は ECDH から包み鍵を導くときの HKDF info（PWA とアプリで同じ値）。
	DeviceWrapV1 = "rga-device-wrap:v1"
	// MaxDeviceBlobBytes は包んだ鍵の上限（armored 鍵を数個ぶん）。
	MaxDeviceBlobBytes = 256 << 10
)

type DeviceEnrollRequest struct {
	Label string `json:"label"`
	// BlobB64 はデバイス鍵で包んだ「解錠中の鍵」。サーバは復号しない。
	BlobB64 string `json:"blobB64"`
	// KeyIDs はこの端末が承認できる鍵（envelope の可視範囲）。
	KeyIDs []string `json:"keyIds"`
}

type DeviceEnrollResponse struct {
	DeviceID  string `json:"deviceId"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
}

type DeviceBlobResponse struct {
	Label   string `json:"label"`
	BlobB64 string `json:"blobB64"`
}
