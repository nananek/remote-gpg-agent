package server

import (
	"net/http"
	"testing"
)

// webpush-go は https: 以外に mailto: を前置する。ここで正規化しないと
// sub が "mailto:mailto:..." になり、Apple の push サービスが 403 で拒否する。
func TestVAPIDSubscriberIsNormalized(t *testing.T) {
	cases := map[string]string{
		"mailto:you@example.com":    "you@example.com",
		"you@example.com":           "you@example.com",
		"https://example.com/rga":   "https://example.com/rga",
		"https://example.com":       "https://example.com",
		"mailto:me+tag@example.org": "me+tag@example.org",
	}
	for in, want := range cases {
		if got := vapidSubscriber(in); got != want {
			t.Errorf("vapidSubscriber(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPushOptionsNeverDoublePrefixMailto(t *testing.T) {
	h := newTestServer(t)
	h.server.vapid.subject = "mailto:you@example.com"
	opts := h.server.pushOptions()
	if opts.Subscriber == "mailto:mailto:you@example.com" {
		t.Fatalf("subscriber is double-prefixed: %q", opts.Subscriber)
	}
	if opts.Subscriber != "you@example.com" {
		t.Fatalf("subscriber = %q", opts.Subscriber)
	}
	_ = http.StatusOK
}
