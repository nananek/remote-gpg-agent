package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
)

type Config struct {
	DataDir        string
	DBPath         string
	WebAddr        string // PWA listener（既定 127.0.0.1:3080）
	ClientAddr     string // mTLS listener（既定 0.0.0.0:8443）
	Origin         string // https://<host>.<tailnet>.ts.net
	RPID           string // <host>.<tailnet>.ts.net
	RPName         string
	TLSCert        string
	TLSKey         string
	TLSCA          string
	BootstrapToken string
	VAPIDSubject   string
	VAPIDPublic    string
	VAPIDPrivate   string
	DiscordWebhook string // 任意。設定時は署名要求を Discord にも通知する
	// Android アプリ（work.chromoly.rga）からのパスキーは origin が
	// android:apk-key-hash:<...> になる。WebAuthn はこの値を追加で受け入れる。
	AndroidOrigins []string
	// assetlinks.json に載せるアプリの同一性（未設定なら配信しない）。
	AndroidPackage    string
	AndroidCertSHA256 string
	// FCM のサービスアカウント JSON。未設定なら FCM 通知は送らない。
	FCMCredentials string
	PollInterval   time.Duration
	PollDeadline   time.Duration
	RequestTTL     time.Duration
	PairingTTL     time.Duration
	// 失効させたクライアント証明書の SHA-256 fingerprint（大文字 64 桁 hex、コロンなし）。
	// ハンドシェイク時に、ここにある証明書を拒否する。
	RevokedClientFingerprints map[string]struct{}
}

func Load() (*Config, error) {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	c := &Config{
		DataDir:           get("RGA_DATA_DIR", "data"),
		WebAddr:           get("RGA_WEB_ADDR", "127.0.0.1:3080"),
		ClientAddr:        get("RGA_CLIENT_ADDR", "0.0.0.0:8443"),
		Origin:            os.Getenv("RGA_ORIGIN"),
		RPID:              os.Getenv("RGA_RPID"),
		RPName:            get("RGA_RP_NAME", "remote-gpg-agent"),
		TLSCert:           os.Getenv("RGA_TLS_CERT"),
		TLSKey:            os.Getenv("RGA_TLS_KEY"),
		TLSCA:             os.Getenv("RGA_TLS_CA"),
		BootstrapToken:    os.Getenv("RGA_BOOTSTRAP_TOKEN"),
		VAPIDSubject:      get("RGA_VAPID_SUBJECT", "mailto:admin@example.com"),
		VAPIDPublic:       os.Getenv("RGA_VAPID_PUBLIC"),
		VAPIDPrivate:      os.Getenv("RGA_VAPID_PRIVATE"),
		DiscordWebhook:    os.Getenv("RGA_DISCORD_WEBHOOK"),
		AndroidOrigins:    splitList(os.Getenv("RGA_ANDROID_ORIGINS")),
		AndroidPackage:    os.Getenv("RGA_ANDROID_PACKAGE"),
		AndroidCertSHA256: os.Getenv("RGA_ANDROID_CERT_SHA256"),
		FCMCredentials:    os.Getenv("RGA_FCM_CREDENTIALS"),
		PollInterval:      time.Second,
		PollDeadline:      50 * time.Second,
		RequestTTL:        time.Duration(protocol.RequestTTLSec) * time.Second,
		PairingTTL:        protocol.PairingTTL,
	}
	revoked, err := parseFingerprints(os.Getenv("RGA_REVOKED_CLIENT_FPS"))
	if err != nil {
		return nil, err
	}
	c.RevokedClientFingerprints = revoked
	if v := os.Getenv("RGA_REQUEST_TTL_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.RequestTTL = time.Duration(n) * time.Second
		}
	}
	if v := os.Getenv("RGA_PAIRING_TTL_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.PairingTTL = time.Duration(n) * time.Second
		}
	}
	c.DBPath = get("RGA_DB", c.DataDir+"/rga.db")
	if c.Origin == "" || c.RPID == "" {
		return nil, fmt.Errorf("RGA_ORIGIN and RGA_RPID are required")
	}
	if c.TLSCert == "" || c.TLSKey == "" || c.TLSCA == "" {
		return nil, fmt.Errorf("RGA_TLS_CERT, RGA_TLS_KEY and RGA_TLS_CA are required")
	}
	if c.VAPIDPublic == "" || c.VAPIDPrivate == "" {
		return nil, fmt.Errorf("RGA_VAPID_PUBLIC and RGA_VAPID_PRIVATE are required")
	}
	if c.BootstrapToken == "" {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		c.BootstrapToken = base64.RawURLEncoding.EncodeToString(b)
		fmt.Fprintf(os.Stderr, "rga-server: generated bootstrap token: %s\n", c.BootstrapToken)
	}
	return c, nil
}

// splitList はカンマ区切りの環境変数を、空要素を落として返す。
func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseFingerprints はカンマ区切りの SHA-256 fingerprint を正規化する。
// コロンと空白を除いて大文字 64 桁 hex に揃え、形式が違えばエラーにする。
func parseFingerprints(v string) (map[string]struct{}, error) {
	items := splitList(v)
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{}, len(items))
	for _, raw := range items {
		fp := strings.ToUpper(strings.NewReplacer(":", "", " ", "").Replace(raw))
		if len(fp) != 64 {
			return nil, fmt.Errorf("RGA_REVOKED_CLIENT_FPS: fingerprint は 64 桁の hex で指定してください: %q", raw)
		}
		if _, err := hex.DecodeString(fp); err != nil {
			return nil, fmt.Errorf("RGA_REVOKED_CLIENT_FPS: fingerprint は 64 桁の hex で指定してください: %q", raw)
		}
		out[fp] = struct{}{}
	}
	return out, nil
}
