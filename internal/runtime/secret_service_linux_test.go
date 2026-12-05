//go:build linux

package runtime

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/godbus/dbus/v5"
	"golang.org/x/crypto/hkdf"
)

func TestSecretVaultPersistenceAndSearch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keyring")
	v, err := openSecretVault(dir)
	if err != nil {
		t.Fatalf("openSecretVault: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("stat master.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("master.key mode = %v, want 0600", info.Mode().Perm())
	}

	sealed, err := v.seal([]byte("super-secret-value"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	v.mu.Lock()
	v.data.Items["i1"] = vaultEntry{
		ID:          "i1",
		Label:       "DBX key",
		Attributes:  map[string]string{"service": "com.dbx.app.secret-store.v1", "username": "local"},
		ContentType: "text/plain",
		Ciphertext:  sealed,
		Created:     100,
		Modified:    100,
	}
	if err := v.saveLocked(); err != nil {
		v.mu.Unlock()
		t.Fatalf("saveLocked: %v", err)
	}
	v.mu.Unlock()

	reopened, err := openSecretVault(dir)
	if err != nil {
		t.Fatalf("reopen vault: %v", err)
	}
	reopened.mu.Lock()
	defer reopened.mu.Unlock()

	if reopened.nextNum != 2 {
		t.Fatalf("nextNum = %d, want 2", reopened.nextNum)
	}
	ids := reopened.searchLocked(map[string]string{"service": "com.dbx.app.secret-store.v1"})
	if len(ids) != 1 || ids[0] != "i1" {
		t.Fatalf("searchLocked = %v, want [i1]", ids)
	}
	got, err := reopened.unseal(reopened.data.Items["i1"].Ciphertext)
	if err != nil || !bytes.Equal(got, []byte("super-secret-value")) {
		t.Fatalf("unseal = (%q, %v)", string(got), err)
	}
}

func TestSecretServiceDHAndAESCBC(t *testing.T) {
	maxPriv := new(big.Int).Sub(dhGroup2Prime, big.NewInt(2))
	privOffset, err := rand.Int(rand.Reader, maxPriv)
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	clientPriv := new(big.Int).Add(privOffset, big.NewInt(1))
	clientPub := new(big.Int).Exp(dhGroup2Gen, clientPriv, dhGroup2Prime)

	srvPubBytes, srvKey, err := deriveDHKey(clientPub.Bytes())
	if err != nil {
		t.Fatalf("deriveDHKey: %v", err)
	}

	srvPub := new(big.Int).SetBytes(srvPubBytes)
	shared := new(big.Int).Exp(srvPub, clientPriv, dhGroup2Prime)
	sharedBytes := make([]byte, 128)
	shared.FillBytes(sharedBytes)

	clientKey := make([]byte, 16)
	if _, err := io.ReadFull(hkdf.New(sha256.New, sharedBytes, nil, nil), clientKey); err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	if !bytes.Equal(srvKey, clientKey) {
		t.Fatalf("derived DH keys mismatch")
	}

	sess := &secretSession{
		path:      "/org/freedesktop/secrets/session/s1",
		algorithm: "dh-ietf1024-sha256-aes128-cbc-pkcs7",
		aesKey:    srvKey,
	}
	clientSess := &secretSession{
		path:      "/org/freedesktop/secrets/session/s1",
		algorithm: "dh-ietf1024-sha256-aes128-cbc-pkcs7",
		aesKey:    clientKey,
	}

	payload := []byte("0123456789abcdef-dbx-key")
	sec, err := clientSess.encrypt(payload, "application/octet-stream")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	dec, err := sess.decrypt(sec)
	if err != nil || !bytes.Equal(dec, payload) {
		t.Fatalf("decrypt = (%q, %v), want %q", dec, err, payload)
	}
	if sig := dbus.SignatureOf(sec).String(); sig != "(oayays)" {
		t.Fatalf("dbusSecret signature = %q, want (oayays)", sig)
	}
}
