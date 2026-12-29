package store

import (
	"context"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Device は承認クライアント（Android アプリ）1 台。トークンはハッシュだけを持つ。
type Device struct {
	DeviceID       string    `json:"deviceId"`
	TokenHash      string    `json:"tokenHash"`
	FetchTokenHash string    `json:"fetchTokenHash,omitempty"`
	Label          string    `json:"label"`
	KeyIDs         []string  `json:"keyIds"`
	BlobB64        string    `json:"blobB64,omitempty"`
	BlobExpiresAt  time.Time `json:"blobExpiresAt,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

func PutDevice(_ context.Context, s *Store, d Device) error {
	return s.Update(func(tx *bolt.Tx) error {
		return putJSON(tx.Bucket(bDev), []byte(d.DeviceID), d)
	})
}

// AddDeviceKeyID は端末が承認できる鍵に keyID を重複なく追加する。
// 読み出しと書き戻しを 1 トランザクションで行う。device 不在は ErrNotFound。
func AddDeviceKeyID(_ context.Context, s *Store, deviceID, keyID string) error {
	return s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDev)
		var d Device
		if err := getJSON(b, []byte(deviceID), &d); err != nil {
			return err
		}
		for _, id := range d.KeyIDs {
			if id == keyID {
				return nil
			}
		}
		d.KeyIDs = append(d.KeyIDs, keyID)
		return putJSON(b, []byte(d.DeviceID), d)
	})
}

func GetDevice(_ context.Context, s *Store, id string) (Device, error) {
	var d Device
	err := s.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bDev).Get([]byte(id))
		if raw == nil {
			return ErrNotFound
		}
		return jsonUnmarshal(raw, &d)
	})
	return d, err
}

// FindDeviceByTokenHash は Bearer トークンからデバイスを引く。
func FindDeviceByTokenHash(_ context.Context, s *Store, hash string) (Device, error) {
	var found Device
	err := s.View(func(tx *bolt.Tx) error {
		return forEach(tx.Bucket(bDev), func(_, raw []byte) error {
			var d Device
			if err := jsonUnmarshal(raw, &d); err != nil {
				return err
			}
			if d.TokenHash == hash {
				found = d
				return nil
			}
			return nil
		})
	})
	if err != nil {
		return Device{}, err
	}
	if found.DeviceID == "" {
		return Device{}, ErrNotFound
	}
	return found, nil
}

// FindDeviceByFetchTokenHash は短命のブロブ取得トークンからデバイスを引く。
// 承認 API の Bearer には使わない（principalFor は TokenHash だけを見る）。
func FindDeviceByFetchTokenHash(_ context.Context, s *Store, hash string) (Device, error) {
	var found Device
	err := s.View(func(tx *bolt.Tx) error {
		return forEach(tx.Bucket(bDev), func(_, raw []byte) error {
			var d Device
			if err := jsonUnmarshal(raw, &d); err != nil {
				return err
			}
			if d.FetchTokenHash != "" && d.FetchTokenHash == hash {
				found = d
				return nil
			}
			return nil
		})
	})
	if err != nil {
		return Device{}, err
	}
	if found.DeviceID == "" {
		return Device{}, ErrNotFound
	}
	return found, nil
}

// PrunePendingDevices は、ブロブが期限切れのまま取りに来られなかった登録を消す。
// 長期トークンは封印済みブロブの中にしかなく、アプリに渡っていないので
// 誰も使えない。放っておくと失敗した登録が溜まるだけなので掃除する。
func PrunePendingDevices(_ context.Context, s *Store, now time.Time) (int, error) {
	removed := 0
	err := s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDev)
		var stale [][]byte
		if err := forEach(b, func(key, raw []byte) error {
			var d Device
			if err := jsonUnmarshal(raw, &d); err != nil {
				return err
			}
			if d.BlobB64 != "" && !now.Before(d.BlobExpiresAt) {
				stale = append(stale, append([]byte(nil), key...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, key := range stale {
			if err := b.Delete(key); err != nil {
				return err
			}
			removed++
		}
		return nil
	})
	return removed, err
}

func ListDevices(_ context.Context, s *Store) ([]Device, error) {
	out := make([]Device, 0, 4)
	err := s.View(func(tx *bolt.Tx) error {
		return forEach(tx.Bucket(bDev), func(_, raw []byte) error {
			var d Device
			if err := jsonUnmarshal(raw, &d); err != nil {
				return err
			}
			out = append(out, d)
			return nil
		})
	})
	return out, err
}

func DeleteDevice(_ context.Context, s *Store, id string) error {
	return s.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bDev).Delete([]byte(id))
	})
}

// TakeDeviceBlob は未失効のブロブを返し、その場で消す（アプリは 1 回だけ取りに来る）。
func TakeDeviceBlob(_ context.Context, s *Store, id string, now time.Time) (Device, error) {
	var out Device
	err := s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDev)
		raw := b.Get([]byte(id))
		if raw == nil {
			return ErrNotFound
		}
		var d Device
		if err := jsonUnmarshal(raw, &d); err != nil {
			return err
		}
		if d.BlobB64 == "" || !now.Before(d.BlobExpiresAt) {
			return ErrNotFound
		}
		out = d
		d.BlobB64 = ""
		d.BlobExpiresAt = time.Time{}
		d.FetchTokenHash = ""
		return putJSON(b, []byte(d.DeviceID), d)
	})
	return out, err
}
