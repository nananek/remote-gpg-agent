package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

const testFpr = "0123456789ABCDEF0123456789ABCDEF01234567"

func TestSignResultOmitsEmptyFields(t *testing.T) {
	b, err := json.Marshal(SignResult{Status: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"status":"pending"}` {
		t.Fatalf("got %s", b)
	}
}

func TestEnvelopeProofMessage(t *testing.T) {
	got := string(EnvelopeProofMessage("cred-new", "89ABCDEF01234567", "salt", "iv", "ct"))
	want := "rga-envelope:v1\ncred-new\n89ABCDEF01234567\nsalt\niv\nct"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTokenKeyProofMessage(t *testing.T) {
	got := string(TokenKeyProofMessage("chal-1", "bm9uY2U=", testFpr, "89ABCDEF01234567"))
	want := "rga-token-key:v1\nchal-1\nbm9uY2U=\n" + testFpr + "\n89ABCDEF01234567"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestKeyMetaSignerOmittedForVault(t *testing.T) {
	b, err := json.Marshal(KeyMeta{KeyID: "K", Fingerprint: testFpr})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"keyId":"K","fingerprint":"`+testFpr+`","label":""}` {
		t.Fatalf("got %s", b)
	}
	b, err = json.Marshal(KeyMeta{KeyID: "K", Fingerprint: testFpr, Signer: SignerToken})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"signer":"token"`) {
		t.Fatalf("got %s", b)
	}
}

func TestKeyIDFromFingerprint(t *testing.T) {
	if got := KeyIDFromFingerprint(testFpr); got != "89ABCDEF01234567" {
		t.Fatalf("got %s", got)
	}
	if got := KeyIDFromFingerprint(testFpr[:39]); got != "" {
		t.Fatalf("want empty for 39 chars, got %s", got)
	}
	if got := KeyIDFromFingerprint("0123456789abcdef0123456789abcdef01234567"); got != "89ABCDEF01234567" {
		t.Fatalf("lowercase must be accepted, got %s", got)
	}
	if got := KeyIDFromFingerprint("ZZZ3456789ABCDEF0123456789ABCDEF01234567"); got != "" {
		t.Fatalf("non-hex must be rejected, got %s", got)
	}
}
