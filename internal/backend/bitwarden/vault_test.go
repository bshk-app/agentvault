package bitwarden

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/beshkenadze/agentvault/internal/backend"
)

const (
	testUser  = "11111111-2222-4333-8444-555555555555"
	testEmail = "me@example.test"
	testOrg   = "org-1"
)

// liveID is the id of an item in the vault, as Bitwarden writes it.
const liveID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

// goneID is the id of an item that is no longer in the vault.
const goneID = "0f8fad5b-d9cb-469f-a165-70867728950e"

func randKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 64)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// enc makes a Bitwarden EncString of type 2 under key.
func enc(t *testing.T, key []byte, plain string) string {
	t.Helper()
	iv, ct, mac, err := sealCBCHMAC(key, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(mac)
}

type login map[string]any

// testState builds a Desktop data.json the way Desktop lays it out: one account with a
// personal item, an organization item under its own item key, and edge cases.
func testState(t *testing.T) (desktopState, []byte) {
	t.Helper()
	userKey, orgKey, itemKey := randKey(t), randKey(t), randKey(t)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	wrappedOrg, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, orgKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	totpSecret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))

	items := map[string]any{
		"id-personal": map[string]any{
			"id": "id-personal", "name": enc(t, userKey, "GitHub Personal"), "notes": enc(t, userKey, "personal notes"),
			"login": login{
				"username": enc(t, userKey, "octocat"), "password": enc(t, userKey, "p@ss/word"),
				"totp": enc(t, userKey, totpSecret),
				"uris": []any{login{"uri": enc(t, userKey, "https://github.com")}},
			},
		},
		"id-org": map[string]any{
			"id": "id-org", "organizationId": testOrg, "key": enc(t, orgKey, string(itemKey)),
			"name":  enc(t, itemKey, "Deploy Token"),
			"login": login{"username": enc(t, itemKey, "deploy"), "password": enc(t, itemKey, "org-secret")},
		},
		"id-hidden": map[string]any{
			"id": "id-hidden", "organizationId": testOrg, "viewPassword": false,
			"name":  enc(t, orgKey, "Hidden Password"),
			"login": login{"username": enc(t, orgKey, "viewer"), "password": enc(t, orgKey, "must-not-leave")},
		},
		"id-note": map[string]any{"id": "id-note", "name": enc(t, userKey, "Recovery Codes"), "notes": enc(t, userKey, "codes")},
		"id-trash": map[string]any{
			"id": "id-trash", "deletedDate": "2026-01-01T00:00:00Z", "name": enc(t, userKey, "GitHub Old"),
			"login": login{"password": enc(t, userKey, "old")},
		},
		"id-dup-1":   map[string]any{"id": "id-dup-1", "name": enc(t, userKey, "Staging DB"), "login": login{"password": enc(t, userKey, "one")}},
		"id-dup-2":   map[string]any{"id": "id-dup-2", "name": enc(t, userKey, "staging db replica"), "login": login{"password": enc(t, userKey, "two")}},
		"id-newtype": map[string]any{"id": "id-newtype", "name": "7.AAAA", "login": login{"password": "7.AAAA"}},
		liveID:       map[string]any{"id": liveID, "name": enc(t, userKey, "By UUID"), "login": login{"password": enc(t, userKey, "by-uuid")}},
		// Its name holds an id that no item has (the item was deleted for good).
		"id-decoy2": map[string]any{"id": "id-decoy2", "name": enc(t, userKey, "was "+goneID), "login": login{"password": enc(t, userKey, "decoy2")}},
		// Its name holds the id of the trashed item: an id lookup must not become a name search.
		"id-decoy": map[string]any{"id": "id-decoy", "name": enc(t, userKey, "see id-trash"), "login": login{"password": enc(t, userKey, "decoy")}},
	}
	raw := map[string]any{
		"global_account_activeAccountId":                         testUser,
		"global_account_accounts":                                map[string]any{testUser: map[string]any{"email": testEmail}},
		"user_" + testUser + "_crypto_accountCryptographicState": map[string]any{"V1": map[string]any{"private_key": enc(t, userKey, string(der))}},
		"user_" + testUser + "_crypto_organizationKeys": map[string]any{
			testOrg: map[string]any{"type": "organization", "key": "4." + base64.StdEncoding.EncodeToString(wrappedOrg)},
		},
		"user_" + testUser + "_ciphers_ciphers": items,
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	var st desktopState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st, userKey
}

func testVault(t *testing.T) *vault {
	t.Helper()
	st, userKey := testState(t)
	v := &vault{st: st, userID: testUser, account: testEmail, userKey: userKey}
	t.Cleanup(v.close)
	return v
}

func TestVaultReadsFields(t *testing.T) {
	old := timeNow
	timeNow = func() time.Time { return time.Unix(59, 0) }
	t.Cleanup(func() { timeNow = old })
	v := testVault(t)

	for _, tc := range []struct{ target, object, want string }{
		{"id-personal", "username", "octocat"},
		{"id-personal", "password", "p@ss/word"},
		{"id-personal", "uri", "https://github.com"},
		{"id-personal", "notes", "personal notes"},
		{"id-personal", "totp", "287082"},          // RFC 6238 SHA1 vector at T=59
		{"github personal", "username", "octocat"}, // by name, case-insensitive
		{"Recovery", "notes", "codes"},             // a secure note has no login
		{"id-org", "password", "org-secret"},       // organization key, then the item's own key
		{"Deploy", "username", "deploy"},
		{"id-hidden", "username", "viewer"},
		{liveID, "password", "by-uuid"},
		{strings.ToUpper(liveID), "password", "by-uuid"}, // the same id, typed in upper case
	} {
		it, err := v.find(tc.target)
		if err != nil {
			t.Errorf("find(%q): %v", tc.target, err)
			continue
		}
		got, err := v.field(it, tc.object)
		if err != nil || got != tc.want {
			t.Errorf("%s of %q = %q, %v, want %q", tc.object, tc.target, got, err, tc.want)
		}
	}
}

func TestVaultFindErrors(t *testing.T) {
	v := testVault(t)
	for _, tc := range []struct {
		target   string
		notFound bool
		want     string
	}{
		{"no such item", true, testEmail},
		{"id-trash", true, "in the trash"}, // by id, although a live item's name contains that id
		{goneID, true, testEmail},          // an id that no item has, although a live item's name contains it
		{"GitHub Old", true, testEmail},    // in the trash, by name
		{"staging db", false, "2 items"},
	} {
		_, err := v.find(tc.target)
		if err == nil || errors.Is(err, backend.ErrNotFound) != tc.notFound || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("find(%q) = %v, want notFound=%v with %q", tc.target, err, tc.notFound, tc.want)
		}
	}
}

func TestVaultFieldErrors(t *testing.T) {
	v := testVault(t)
	for _, tc := range []struct {
		target, object string
		notFound       bool
		want           string
	}{
		{"id-note", "password", true, "not a login"},
		{"id-org", "totp", true, "no totp"},
		{"id-org", "uri", true, "no uri"},
		{"id-hidden", "password", false, "hides"},
		{"id-hidden", "totp", false, "hides"},
		{"id-newtype", "password", false, "encryption type 7 is not supported"},
	} {
		it, err := v.find(tc.target)
		if err != nil {
			t.Fatalf("find(%q): %v", tc.target, err)
		}
		got, err := v.field(it, tc.object)
		if err == nil || errors.Is(err, backend.ErrNotFound) != tc.notFound || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s of %q = %q, %v, want notFound=%v with %q", tc.object, tc.target, got, err, tc.notFound, tc.want)
		}
		if strings.Contains(got+errString(err), "must-not-leave") {
			t.Errorf("%s of %q leaked a hidden value", tc.object, tc.target)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A key from another account must read as an integrity failure, never as "not found":
// the backend relocks on it.
func TestVaultWrongKeyIsAnIntegrityFailure(t *testing.T) {
	st, _ := testState(t)
	v := &vault{st: st, userID: testUser, account: testEmail, userKey: randKey(t)}
	if _, err := v.find("GitHub"); !errors.Is(err, errIntegrity) {
		t.Fatalf("find by name with a wrong key = %v, want errIntegrity", err)
	}
	it, err := v.find("id-personal")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.field(it, "password"); !errors.Is(err, errIntegrity) {
		t.Fatalf("field with a wrong key = %v, want errIntegrity", err)
	}
	org, _ := v.find("id-org")
	if _, err := v.field(org, "password"); !errors.Is(err, errIntegrity) {
		t.Fatalf("organization field with a wrong key = %v, want errIntegrity", err)
	}
}

func TestVaultWithoutSyncedItems(t *testing.T) {
	st, userKey := testState(t)
	delete(st, "user_"+testUser+"_ciphers_ciphers")
	v := &vault{st: st, userID: testUser, account: testEmail, userKey: userKey}
	_, err := v.find("anything")
	if err == nil || errors.Is(err, backend.ErrNotFound) || !strings.Contains(err.Error(), "sync") {
		t.Fatalf("err = %v, want a sync hint that is not ErrNotFound", err)
	}
}

func TestLoadDesktopState(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "none", "data.json")
	if _, err := loadDesktopState([]string{missing}); !errors.Is(err, errNoDesktop) {
		t.Fatalf("missing file: err = %v, want errNoDesktop", err)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDesktopState([]string{missing, bad}); err == nil || errors.Is(err, errNoDesktop) {
		t.Fatalf("garbage file: err = %v, want a format error", err)
	}

	st, _ := testState(t)
	b, _ := json.Marshal(st)
	good := filepath.Join(dir, "data.json")
	if err := os.WriteFile(good, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadDesktopState([]string{missing, good})
	if err != nil {
		t.Fatal(err)
	}
	id, email, err := got.activeAccount()
	if err != nil || id != testUser || email != testEmail {
		t.Fatalf("activeAccount = %q, %q, %v", id, email, err)
	}

	if runtime.GOOS != "windows" && os.Getuid() != 0 { // chmod 0 denies a read only on Unix, and not to root
		if err := os.Chmod(good, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDesktopState([]string{good}); !errors.Is(err, errDesktopBlocked) {
			t.Fatalf("unreadable file: err = %v, want errDesktopBlocked", err)
		}
	}

	signedOut := desktopState{"global_account_activeAccountId": json.RawMessage("null")}
	if _, _, err := signedOut.activeAccount(); err == nil || !strings.Contains(err.Error(), "sign in") {
		t.Fatalf("signed out: err = %v, want a sign-in hint", err)
	}
}

func TestDecryptStringNeverEchoesCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 64)
	for _, in := range []string{"", "garbage-marker", "2.garbage-marker", "2.a|b", "9.garbage-marker", "2.!!|!!|garbage-marker"} {
		_, err := decryptString(in, key)
		if err == nil || strings.Contains(err.Error(), "garbage-marker") {
			t.Errorf("decryptString(%q) = %v, want an error without the input", in, err)
		}
	}
}
