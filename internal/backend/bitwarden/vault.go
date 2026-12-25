package bitwarden

// The vault Bitwarden Desktop keeps on disk. Desktop stores every synced item encrypted
// in its data.json; the user key it returns after Touch ID (desktop.go) decrypts them.
// avd reads that copy directly, so there is no second client to install or sign in.

import (
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/beshkenadze/agentvault/internal/backend"
)

// errNoDesktop means Bitwarden Desktop has no data on this machine, so the bw CLI is used.
var errNoDesktop = errors.New("Bitwarden Desktop is not set up on this machine")

// desktopDataPaths returns the Desktop data.json candidates in lookup order.
func desktopDataPaths() []string {
	if d := os.Getenv("BITWARDEN_APPDATA_DIR"); d != "" {
		return []string{filepath.Join(d, "data.json")}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var dirs []string
	switch runtime.GOOS {
	case "darwin":
		dirs = []string{
			filepath.Join(home, "Library", "Containers", "com.bitwarden.desktop", "Data", "Library", "Application Support", "Bitwarden"), // Mac App Store
			filepath.Join(home, "Library", "Application Support", "Bitwarden"),
		}
	case "linux":
		cfg := os.Getenv("XDG_CONFIG_HOME")
		if cfg == "" {
			cfg = filepath.Join(home, ".config")
		}
		dirs = []string{
			filepath.Join(cfg, "Bitwarden"),
			filepath.Join(home, ".var", "app", "com.bitwarden.desktop", "config", "Bitwarden"), // Flatpak
			filepath.Join(home, "snap", "bitwarden", "current", ".config", "Bitwarden"),        // Snap
		}
	}
	paths := make([]string, len(dirs))
	for i, d := range dirs {
		paths[i] = filepath.Join(d, "data.json")
	}
	return paths
}

// desktopState is Desktop's data.json: a flat map of state keys.
type desktopState map[string]json.RawMessage

// loadDesktopState reads the first data.json that exists.
func loadDesktopState(paths []string) (desktopState, error) {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil, errDesktopBlocked
		}
		if err != nil {
			return nil, fmt.Errorf("read Bitwarden Desktop data: %w", err)
		}
		var st desktopState
		if err := json.Unmarshal(b, &st); err != nil || st == nil {
			return nil, errors.New("Bitwarden Desktop data is not in a format AgentVault can read")
		}
		return st, nil
	}
	return nil, errNoDesktop
}

// value decodes the state key into v and reports whether the key holds a value.
func (st desktopState) value(key string, v any) bool {
	raw, ok := st[key]
	if !ok || string(raw) == "null" {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

// activeAccount returns the account Desktop is signed in to and its email.
func (st desktopState) activeAccount() (id, email string, err error) {
	if !st.value("global_account_activeAccountId", &id) || id == "" {
		return "", "", errors.New("Bitwarden Desktop is not signed in: sign in to the Bitwarden app")
	}
	var accounts map[string]struct {
		Email string `json:"email"`
	}
	st.value("global_account_accounts", &accounts)
	return id, accounts[id].Email, nil
}

// vaultItem is the part of a stored cipher avd reads. Text fields are EncStrings.
type vaultItem struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Notes          *string `json:"notes"`
	Key            *string `json:"key"`
	OrganizationID *string `json:"organizationId"`
	DeletedDate    *string `json:"deletedDate"`
	ViewPassword   *bool   `json:"viewPassword"`
	Login          *struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
		Totp     *string `json:"totp"`
		Uris     []struct {
			URI *string `json:"uri"`
		} `json:"uris"`
	} `json:"login"`
}

// vault decrypts one account's items with its user key.
type vault struct {
	st      desktopState
	userID  string
	account string // email, for messages
	userKey []byte
	priv    *rsa.PrivateKey
	orgKeys map[string][]byte
}

func (v *vault) userValue(name string, out any) bool {
	return v.st.value("user_"+v.userID+"_"+name, out)
}

// decryptString opens a Bitwarden EncString of type 2 (AES-256-CBC + HMAC-SHA256).
// SECURITY: errors name the encryption type only, never the ciphertext.
func decryptString(enc string, key []byte) ([]byte, error) {
	typ, rest, ok := strings.Cut(enc, ".")
	if !ok || typ != "2" {
		return nil, unsupportedEnc(typ, ok)
	}
	if len(key) != 64 {
		return nil, errors.New("this Bitwarden account uses a key type AgentVault does not support yet")
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 3 {
		return nil, errors.New("malformed Bitwarden ciphertext")
	}
	dec := base64.StdEncoding.DecodeString
	iv, err1 := dec(parts[0])
	ct, err2 := dec(parts[1])
	mac, err3 := dec(parts[2])
	if errors.Join(err1, err2, err3) != nil {
		return nil, errors.New("malformed Bitwarden ciphertext")
	}
	return openCBCHMAC(key, iv, ct, mac)
}

func unsupportedEnc(typ string, typed bool) error {
	if !typed || len(typ) > 2 {
		return errors.New("malformed Bitwarden ciphertext")
	}
	return fmt.Errorf("Bitwarden encryption type %s is not supported yet", typ)
}

// privateKey decrypts the account's RSA private key, which opens organization keys.
func (v *vault) privateKey() (*rsa.PrivateKey, error) {
	if v.priv != nil {
		return v.priv, nil
	}
	var enc string
	var state map[string]struct {
		PrivateKey string `json:"private_key"`
	}
	switch {
	case v.userValue("crypto_accountCryptographicState", &state):
		v1, ok := state["V1"]
		if !ok {
			return nil, errors.New("this Bitwarden account uses a newer account encryption AgentVault does not support yet")
		}
		enc = v1.PrivateKey
	case v.userValue("crypto_privateKey", &enc): // Desktop before the account state object
	default:
		return nil, errors.New("Bitwarden Desktop holds no private key for this account")
	}
	der, err := decryptString(enc, v.userKey)
	if err != nil {
		return nil, fmt.Errorf("account private key: %w", err)
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("account private key is not valid PKCS#8")
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("account private key is not RSA")
	}
	v.priv = priv
	return priv, nil
}

// orgKey returns the organization's symmetric key, RSA-encrypted to the account.
func (v *vault) orgKey(orgID string) ([]byte, error) {
	if k, ok := v.orgKeys[orgID]; ok {
		return k, nil
	}
	var keys map[string]struct {
		Type string `json:"type"`
		Key  string `json:"key"`
	}
	v.userValue("crypto_organizationKeys", &keys)
	entry, ok := keys[orgID]
	if !ok {
		return nil, errors.New("Bitwarden Desktop holds no key for the item's organization")
	}
	if entry.Type != "organization" {
		return nil, fmt.Errorf("organization keys of type %q are not supported yet", entry.Type)
	}
	typ, b64, typed := strings.Cut(entry.Key, ".")
	var h hash.Hash
	switch {
	case typed && typ == "4":
		h = sha1.New()
	case typed && typ == "3":
		h = sha256.New()
	default:
		return nil, unsupportedEnc(typ, typed)
	}
	ct, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("malformed Bitwarden ciphertext")
	}
	priv, err := v.privateKey()
	if err != nil {
		return nil, err
	}
	k, err := rsa.DecryptOAEP(h, nil, priv, ct, nil)
	if err != nil {
		return nil, errors.New("organization key does not belong to this account")
	}
	if v.orgKeys == nil {
		v.orgKeys = map[string][]byte{}
	}
	v.orgKeys[orgID] = k
	return k, nil
}

// itemKey returns the key the item's fields are encrypted with: the item's own key
// when it has one, else its organization's key, else the user key.
func (v *vault) itemKey(it *vaultItem) ([]byte, error) {
	key := v.userKey
	if it.OrganizationID != nil && *it.OrganizationID != "" {
		k, err := v.orgKey(*it.OrganizationID)
		if err != nil {
			return nil, err
		}
		key = k
	}
	if it.Key == nil || *it.Key == "" {
		return key, nil
	}
	return decryptString(*it.Key, key)
}

func (v *vault) text(it *vaultItem, enc *string) (string, bool, error) {
	if enc == nil || *enc == "" {
		return "", false, nil
	}
	key, err := v.itemKey(it)
	if err != nil {
		return "", false, err
	}
	plain, err := decryptString(*enc, key)
	if err != nil {
		return "", false, err
	}
	return string(plain), true, nil
}

// find returns the item whose id is target, else the one item whose name contains
// target (case-insensitive). Items in the trash are skipped, as `bw get` does.
// itemID matches a Bitwarden item id (a UUID).
var itemID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

func (v *vault) find(target string) (*vaultItem, error) {
	var items map[string]*vaultItem
	if !v.userValue("ciphers_ciphers", &items) {
		return nil, fmt.Errorf("Bitwarden Desktop holds no synced vault for %s: open the Bitwarden app and let it sync", v.account)
	}
	id := target
	if itemID.MatchString(target) {
		id = strings.ToLower(target) // Bitwarden writes ids in lower case
	}
	if it, ok := items[id]; ok && it != nil {
		if it.DeletedDate != nil {
			return nil, fmt.Errorf("%w in the vault of %s (the item is in the trash)", backend.ErrNotFound, v.account)
		}
		return it, nil
	}
	if itemID.MatchString(target) {
		// An id names one item. If that item is gone, a live item whose name happens to
		// contain the id must not answer for it.
		return nil, fmt.Errorf("%w in the vault of %s", backend.ErrNotFound, v.account)
	}
	var found []*vaultItem
	unreadable := 0
	want := strings.ToLower(target)
	for _, it := range items {
		if it == nil || it.DeletedDate != nil {
			continue
		}
		name, _, err := v.text(it, &it.Name)
		if errors.Is(err, errIntegrity) {
			return nil, err // the user key is wrong for this vault: every item would fail
		}
		if err != nil {
			unreadable++
			continue
		}
		if strings.Contains(strings.ToLower(name), want) {
			found = append(found, it)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return nil, fmt.Errorf("%d items in the vault of %s match: use the item id", len(found), v.account)
	case unreadable > 0:
		return nil, fmt.Errorf("%w in the vault of %s (%d items could not be read)", backend.ErrNotFound, v.account, unreadable)
	}
	return nil, fmt.Errorf("%w in the vault of %s", backend.ErrNotFound, v.account)
}

// field returns the item's value for object: password, username, uri, totp, or notes.
func (v *vault) field(it *vaultItem, object string) (string, error) {
	var enc *string
	switch object {
	case "notes":
		enc = it.Notes
	case "password", "username", "uri", "totp":
		if it.Login == nil {
			return "", fmt.Errorf("%w: the item is not a login", backend.ErrNotFound)
		}
		switch object {
		case "password":
			enc = it.Login.Password
		case "username":
			enc = it.Login.Username
		case "totp":
			enc = it.Login.Totp
		case "uri":
			if len(it.Login.Uris) > 0 {
				enc = it.Login.Uris[0].URI
			}
		}
	}
	// "Hide passwords" in an organization collection: the Bitwarden apps do not show
	// these, so avd does not hand them out either.
	if (object == "password" || object == "totp") && it.ViewPassword != nil && !*it.ViewPassword {
		return "", fmt.Errorf("your organization hides this item's %s", object)
	}
	val, ok, err := v.text(it, enc)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: the item has no %s", backend.ErrNotFound, object)
	}
	if object == "totp" {
		return totpCode(val, timeNow())
	}
	return val, nil
}

// close zeroes the keys the vault derived. The caller owns userKey.
func (v *vault) close() {
	for _, k := range v.orgKeys {
		clear(k)
	}
}
