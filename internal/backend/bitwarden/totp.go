package bitwarden

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// timeNow is the clock for TOTP codes; tests replace it.
var timeNow = time.Now

// totpCode computes the current code (RFC 6238) for a Bitwarden TOTP field: an
// otpauth:// URI, or a bare base32 secret with the defaults SHA1, 6 digits, 30 seconds.
// SECURITY: no error includes the field's text, which holds the secret.
func totpCode(value string, now time.Time) (string, error) {
	secret := value
	digits, period := 6, int64(30)
	newHash := sha1.New
	lower := strings.ToLower(value)
	switch {
	case strings.HasPrefix(lower, "otpauth://"):
		u, err := url.Parse(value)
		if err != nil {
			return "", errors.New("the item's TOTP field holds a malformed otpauth URI")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", errors.New("the item's TOTP field is not a time-based code (otpauth://totp)")
		}
		q := u.Query()
		secret = q.Get("secret")
		if d := q.Get("digits"); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil || n < 1 || n > 10 {
				return "", errors.New("the item's TOTP field has an unsupported digits value")
			}
			digits = n
		}
		if p := q.Get("period"); p != "" {
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil || n < 1 {
				return "", errors.New("the item's TOTP field has an unsupported period value")
			}
			period = n
		}
		switch strings.ToUpper(q.Get("algorithm")) {
		case "", "SHA1":
		case "SHA256":
			newHash = sha256.New
		case "SHA512":
			newHash = sha512.New
		default:
			return "", errors.New("the item's TOTP field names an unsupported algorithm")
		}
	case strings.HasPrefix(lower, "steam://"):
		return "", errors.New("Steam TOTP codes are not supported yet")
	}
	return hotp(newHash, secret, uint64(now.Unix()/period), digits)
}

func hotp(newHash func() hash.Hash, secret string, counter uint64, digits int) (string, error) {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(key) == 0 {
		return "", errors.New("the item's TOTP secret is not valid base32")
	}
	defer clear(key)
	mac := hmac.New(newHash, key)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := uint64(binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff)
	mod := uint64(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod), nil
}
