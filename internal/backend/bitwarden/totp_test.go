package bitwarden

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B test vectors.
func TestTOTPMatchesRFC6238(t *testing.T) {
	seeds := map[string]string{
		"SHA1":   "12345678901234567890",
		"SHA256": "12345678901234567890123456789012",
		"SHA512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	for _, tc := range []struct {
		alg  string
		unix int64
		want string
	}{
		{"SHA1", 59, "94287082"},
		{"SHA256", 59, "46119246"},
		{"SHA512", 59, "90693936"},
		{"SHA1", 1111111109, "07081804"},
		{"SHA256", 1111111109, "68084774"},
		{"SHA512", 1111111109, "25091201"},
		{"SHA1", 20000000000, "65353130"},
	} {
		secret := base32.StdEncoding.EncodeToString([]byte(seeds[tc.alg]))
		uri := "otpauth://totp/Example:me?secret=" + secret + "&digits=8&period=30&algorithm=" + tc.alg
		got, err := totpCode(uri, time.Unix(tc.unix, 0))
		if err != nil || got != tc.want {
			t.Errorf("%s at %d = %q, %v, want %q", tc.alg, tc.unix, got, err, tc.want)
		}
	}
}

func TestTOTPBareSecretUsesDefaults(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	spaced := strings.ToLower(secret[:4] + " " + secret[4:8] + "-" + secret[8:])
	got, err := totpCode(spaced, time.Unix(59, 0))
	if err != nil || got != "287082" {
		t.Fatalf("code = %q, %v, want 287082", got, err)
	}
}

func TestTOTPErrorsNeverCarryTheSecret(t *testing.T) {
	for _, value := range []string{
		"not base32 !!! s3cr3t",
		"otpauth://totp/x?secret=s3cr3t!!!",
		"otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5&marker=s3cr3t",
		"otpauth://totp/x?secret=GEZDGNBV&digits=99&marker=s3cr3t",
		"steam://s3cr3t",
		"otpauth://hotp/x?secret=GEZDGNBV&counter=1&marker=s3cr3t", // counter-based: a time-based code would be wrong
	} {
		got, err := totpCode(value, time.Unix(59, 0))
		if err == nil {
			t.Errorf("totpCode(%q) = %q, want an error", value, got)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("error %q carries the TOTP field", err)
		}
	}
}
