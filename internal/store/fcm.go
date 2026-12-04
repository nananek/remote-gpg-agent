package store

import (
	"context"

	bolt "go.etcd.io/bbolt"
)

// FcmToken は Android アプリの通知先。endpoint の代わりに登録トークンを鍵にする。
// CredentialID を持たせて、解錠できない鍵の通知を届けないようにする
// （Web Push の可視範囲と揃える）。
type FcmToken struct {
	Token        string `json:"token"`
	CredentialID string `json:"credentialId"`
	Label        string `json:"label"`
}

func UpsertFcmToken(_ context.Context, s *Store, t FcmToken) error {
	return s.Update(func(tx *bolt.Tx) error {
		return putJSON(tx.Bucket(bFcm), []byte(t.Token), t)
	})
}

func ListFcmTokens(_ context.Context, s *Store) ([]FcmToken, error) {
	out := make([]FcmToken, 0, 4)
	err := s.View(func(tx *bolt.Tx) error {
		return forEach(tx.Bucket(bFcm), func(_, raw []byte) error {
			var t FcmToken
			if err := jsonUnmarshal(raw, &t); err != nil {
				return err
			}
			out = append(out, t)
			return nil
		})
	})
	return out, err
}

func DeleteFcmToken(_ context.Context, s *Store, token string) error {
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bFcm).Delete([]byte(token))
	})
}

// DeleteFcmTokensForCredential はログアウトした credential の通知先を消す。
func DeleteFcmTokensForCredential(_ context.Context, s *Store, credentialID string) error {
	return s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bFcm)
		var tokens [][]byte
		if err := forEach(b, func(key, raw []byte) error {
			var t FcmToken
			if err := jsonUnmarshal(raw, &t); err != nil {
				return err
			}
			if t.CredentialID == credentialID {
				tokens = append(tokens, append([]byte(nil), key...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, token := range tokens {
			if err := b.Delete(token); err != nil {
				return err
			}
		}
		return nil
	})
}

func ListFcmTokensForCredential(_ context.Context, s *Store, credentialID string) ([]FcmToken, error) {
	all, err := ListFcmTokens(context.Background(), s)
	if err != nil {
		return nil, err
	}
	out := make([]FcmToken, 0, len(all))
	for _, t := range all {
		if t.CredentialID == credentialID {
			out = append(out, t)
		}
	}
	return out, nil
}
