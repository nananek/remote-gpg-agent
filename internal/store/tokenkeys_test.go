package store

import (
	"errors"
	"testing"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
)

func TestUpsertTokenKeyStoresAndUpdates(t *testing.T) {
	s := mustOpen(t)
	keyID := protocol.KeyIDFromFingerprint(fprMain)
	k := protocol.KeyMeta{
		KeyID: keyID, Fingerprint: fprMain, Label: "card", PublicKeyArmored: "PUB-1",
	}
	if err := UpsertTokenKey(ctx, s, k); err != nil {
		t.Fatal(err)
	}
	got, err := GetKeyByFingerprint(ctx, s, fprMain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer != protocol.SignerToken || got.Label != "card" || got.PublicKeyArmored != "PUB-1" {
		t.Fatalf("stored key: %+v", got)
	}

	// envelope は token 鍵登録では作られず、既存があっても触られない。
	env := protocol.Envelope{
		CredentialID: "cred-a", KeyID: keyID,
		HKDFSaltB64: "AA", IVB64: "BB", CiphertextB64: "CC",
	}
	if err := AttachEnvelope(ctx, s, env); err != nil {
		t.Fatal(err)
	}
	k.Label = "card-renamed"
	k.PublicKeyArmored = "PUB-2"
	if err := UpsertTokenKey(ctx, s, k); err != nil {
		t.Fatal(err)
	}
	got, err = GetKeyByFingerprint(ctx, s, fprMain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer != protocol.SignerToken || got.Label != "card-renamed" || got.PublicKeyArmored != "PUB-2" {
		t.Fatalf("updated key: %+v", got)
	}
	envs, err := ListEnvelopesForCredential(ctx, s, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != 1 || envs[0] != env {
		t.Fatalf("envelopes must be untouched: %+v", envs)
	}
}

func TestUpsertTokenKeyRejectsInvalidKeyID(t *testing.T) {
	s := mustOpen(t)
	if err := UpsertTokenKey(ctx, s, protocol.KeyMeta{
		KeyID: "WRONG", Fingerprint: fprMain, Label: "card", PublicKeyArmored: "PUB",
	}); err == nil {
		t.Fatal("mismatched keyId must be rejected")
	}
}

func TestUpsertTokenKeyDoesNotOverwriteVaultKey(t *testing.T) {
	s := mustOpen(t)
	keyID := protocol.KeyIDFromFingerprint(fprMain)
	vault := protocol.KeyMeta{
		KeyID: keyID, Fingerprint: fprMain, Label: "vault", PublicKeyArmored: "VAULT-PUB",
	}
	if err := UpsertKey(ctx, s, vault, protocol.Envelope{
		CredentialID: "cred-a", KeyID: keyID,
		HKDFSaltB64: "AA", IVB64: "BB", CiphertextB64: "CC",
	}); err != nil {
		t.Fatal(err)
	}
	err := UpsertTokenKey(ctx, s, protocol.KeyMeta{
		KeyID: keyID, Fingerprint: fprMain, Label: "token", PublicKeyArmored: "TOKEN-PUB",
	})
	if !errors.Is(err, ErrVaultKeyExists) {
		t.Fatalf("want ErrVaultKeyExists, got %v", err)
	}
	got, err := GetKeyByFingerprint(ctx, s, fprMain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer != "" || got.Label != "vault" || got.PublicKeyArmored != "VAULT-PUB" {
		t.Fatalf("vault key must be unchanged: %+v", got)
	}
	envs, err := ListEnvelopesForCredential(ctx, s, "cred-a")
	if err != nil || len(envs) != 1 {
		t.Fatalf("vault envelope must be unchanged: %+v %v", envs, err)
	}
}

func TestAddDeviceKeyIDAddsOnceAndRequiresDevice(t *testing.T) {
	s := mustOpen(t)
	if err := PutDevice(ctx, s, Device{
		DeviceID: "dev-1", TokenHash: "hash", Label: "pixel", KeyIDs: []string{"k1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := AddDeviceKeyID(ctx, s, "dev-1", "k2"); err != nil {
		t.Fatal(err)
	}
	if err := AddDeviceKeyID(ctx, s, "dev-1", "k2"); err != nil {
		t.Fatal(err)
	}
	if err := AddDeviceKeyID(ctx, s, "dev-1", "k1"); err != nil {
		t.Fatal(err)
	}
	got, err := GetDevice(ctx, s, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.KeyIDs) != 2 || got.KeyIDs[0] != "k1" || got.KeyIDs[1] != "k2" {
		t.Fatalf("keyIds: %+v", got.KeyIDs)
	}
	if got.Label != "pixel" || got.TokenHash != "hash" {
		t.Fatalf("other fields must be preserved: %+v", got)
	}
	if err := AddDeviceKeyID(ctx, s, "missing", "k2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
