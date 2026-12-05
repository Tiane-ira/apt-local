//go:build linux

package runtime

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
	"golang.org/x/crypto/hkdf"
)

const (
	secretServiceBusName      = "org.freedesktop.secrets"
	secretServicePath         = dbus.ObjectPath("/org/freedesktop/secrets")
	secretCollectionLoginPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	secretAliasDefaultPath    = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	secretSessionPrefix       = "/org/freedesktop/secrets/session/s"

	secretServiceIface    = "org.freedesktop.Secret.Service"
	secretCollectionIface = "org.freedesktop.Secret.Collection"
	secretItemIface       = "org.freedesktop.Secret.Item"
	secretSessionIface    = "org.freedesktop.Secret.Session"

	secretDirEnv     = "_APT_LOCAL_SECRET_DIR"
	secretReadyFDEnv = "_APT_LOCAL_SECRET_READY_FD"
)

// RFC 2409 Second Oakley Group (1024-bit MODP Group 2) used by Freedesktop Secret Service.
var dhGroup2Prime = func() *big.Int {
	p, ok := new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
			"FFFFFFFFFFFFFFFF", 16)
	if !ok {
		panic("invalid DH group 2 prime")
	}
	return p
}()

var dhGroup2Gen = big.NewInt(2)

type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// EnsureSecretService probes org.freedesktop.secrets on the session D-Bus and, if no host
// Secret Service is running or activatable, spawns a persistent user-scoped fallback daemon.
func EnsureSecretService(dataDir string) {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("APT_LOCAL_NO_SECRET_FALLBACK"))); v == "1" || v == "true" || v == "yes" {
		return
	}
	busAddr := EffectiveDBusSessionAddress()
	if busAddr == "" {
		return
	}

	probe, err := dbus.Connect(busAddr)
	if err != nil {
		Debugf("secret-service probe connect failed: %v", err)
		return
	}
	var hasOwner bool
	if err := probe.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, secretServiceBusName).Store(&hasOwner); err == nil && hasOwner {
		_ = probe.Close()
		return
	}
	var startReply uint32
	if err := probe.BusObject().Call("org.freedesktop.DBus.StartServiceByName", 0, secretServiceBusName, uint32(0)).Store(&startReply); err == nil {
		_ = probe.Close()
		return
	}
	_ = probe.Close()

	keyringDir := resolveKeyringDir(dataDir)
	exe, err := os.Executable()
	if err != nil {
		Debugf("secret-service resolve executable failed: %v", err)
		return
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		Debugf("secret-service readiness pipe failed: %v", err)
		return
	}
	defer pr.Close()

	cmd := exec.Command(exe, "__internal-secret-service")
	cmd.Stdin = nil
	cmd.Stdout = nil
	if DebugEnabled() {
		cmd.Stderr = os.Stderr
	} else {
		cmd.Stderr = nil
	}
	cmd.ExtraFiles = []*os.File{pw}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = append(os.Environ(),
		"DBUS_SESSION_BUS_ADDRESS="+busAddr,
		secretDirEnv+"="+keyringDir,
		secretReadyFDEnv+"=3",
	)

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		Debugf("secret-service fallback spawn failed: %v", err)
		return
	}
	_ = pw.Close()
	// Reap not required because child runs detached for the session lifetime; release Go handle.
	go func() { _ = cmd.Wait() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r := bufio.NewReader(pr)
		_, _ = r.ReadString('\n')
	}()
	select {
	case <-done:
		Debugf("secret-service fallback ready dir=%s", keyringDir)
	case <-time.After(2 * time.Second):
		Debugf("secret-service fallback readiness timed out")
	}
}

func resolveKeyringDir(dataDir string) string {
	if dataDir != "" {
		return filepath.Join(dataDir, "keyring")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "apt-local", "keyring")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("apt-local-keyring-%d", os.Getuid()))
}

// RunInternalSecretService runs the fallback Freedesktop Secret Service daemon for the current D-Bus session.
func RunInternalSecretService() error {
	readyFile := openReadyPipe()
	notifyReady := func() {
		if readyFile != nil {
			_, _ = readyFile.WriteString("ready\n")
			_ = readyFile.Close()
			readyFile = nil
		}
	}
	defer func() {
		if readyFile != nil {
			_ = readyFile.Close()
		}
	}()

	busAddr := EffectiveDBusSessionAddress()
	if busAddr == "" {
		return fmt.Errorf("missing DBUS_SESSION_BUS_ADDRESS")
	}

	keyringDir := os.Getenv(secretDirEnv)
	if keyringDir == "" {
		keyringDir = resolveKeyringDir("")
	}

	vault, err := openSecretVault(keyringDir)
	if err != nil {
		return fmt.Errorf("open secret vault: %w", err)
	}

	conn, err := dbus.Connect(busAddr)
	if err != nil {
		return fmt.Errorf("connect session dbus: %w", err)
	}
	defer conn.Close()

	srv := newSecretServiceServer(conn, vault)
	if err := srv.exportAll(); err != nil {
		return fmt.Errorf("export secret service: %w", err)
	}

	reply, err := conn.RequestName(secretServiceBusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("request dbus name %s: %w", secretServiceBusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner && reply != dbus.RequestNameReplyAlreadyOwner {
		// Another fallback or host secret provider already owns the name.
		notifyReady()
		return nil
	}

	if err := conn.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameLost"),
		dbus.WithMatchArg(0, secretServiceBusName),
	); err == nil {
		sigCh := make(chan *dbus.Signal, 8)
		conn.Signal(sigCh)
		notifyReady()
		for {
			select {
			case <-conn.Context().Done():
				return nil
			case sig, ok := <-sigCh:
				if !ok {
					return nil
				}
				if sig != nil && sig.Name == "org.freedesktop.DBus.NameLost" {
					return nil
				}
			}
		}
	}

	notifyReady()
	<-conn.Context().Done()
	return nil
}

func openReadyPipe() *os.File {
	raw := os.Getenv(secretReadyFDEnv)
	_ = os.Unsetenv(secretReadyFDEnv)
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil
	}
	return os.NewFile(uintptr(fd), "secret-ready")
}

// secretVault persists secret items encrypted at rest with a per-user 0600 AES-256-GCM key.
type secretVault struct {
	mu      sync.Mutex
	dir     string
	key     []byte
	data    vaultData
	nextNum uint64
}

type vaultData struct {
	Created  uint64                `json:"created"`
	Modified uint64                `json:"modified"`
	Aliases  map[string]string     `json:"aliases,omitempty"`
	Items    map[string]vaultEntry `json:"items"`
}

type vaultEntry struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	Attributes  map[string]string `json:"attributes"`
	ContentType string            `json:"content_type"`
	Ciphertext  string            `json:"ciphertext"`
	Created     uint64            `json:"created"`
	Modified    uint64            `json:"modified"`
}

func openSecretVault(dir string) (*secretVault, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)

	key, err := loadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		return nil, err
	}

	now := uint64(time.Now().Unix())
	v := &secretVault{
		dir: dir,
		key: key,
		data: vaultData{
			Created:  now,
			Modified: now,
			Aliases:  map[string]string{"default": string(secretCollectionLoginPath)},
			Items:    make(map[string]vaultEntry),
		},
		nextNum: 1,
	}

	vaultPath := filepath.Join(dir, "default.json")
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return v, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return v, nil
	}

	var loaded vaultData
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("parse %s: %w", vaultPath, err)
	}
	if loaded.Items == nil {
		loaded.Items = make(map[string]vaultEntry)
	}
	if loaded.Aliases == nil {
		loaded.Aliases = map[string]string{"default": string(secretCollectionLoginPath)}
	}
	for id := range loaded.Items {
		if strings.HasPrefix(id, "i") {
			if n, err := strconv.ParseUint(strings.TrimPrefix(id, "i"), 10, 64); err == nil && n >= v.nextNum {
				v.nextNum = n + 1
			}
		}
	}
	v.data = loaded
	return v, nil
}

func loadOrCreateMasterKey(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(decoded) == 32 {
			return decoded, nil
		}
		if len(raw) == 32 {
			return raw, nil
		}
		return nil, fmt.Errorf("invalid master key in %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(key) + "\n")

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateMasterKey(path)
		}
		return nil, err
	}
	_, writeErr := f.Write(encoded)
	closeErr := f.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return key, nil
}

func (v *secretVault) seal(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (v *secretVault) unseal(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("corrupted secret ciphertext")
	}
	nonce := raw[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, raw[gcm.NonceSize():], nil)
}

func (v *secretVault) saveLocked() error {
	payload, err := json.MarshalIndent(v.data, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	tmpPath := filepath.Join(v.dir, fmt.Sprintf("default.json.tmp.%d", os.Getpid()))
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)
	return os.Rename(tmpPath, filepath.Join(v.dir, "default.json"))
}

func (v *secretVault) listIDsLocked() []string {
	ids := make([]string, 0, len(v.data.Items))
	for id := range v.data.Items {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (v *secretVault) searchLocked(attrs map[string]string) []string {
	var matched []string
	for _, id := range v.listIDsLocked() {
		entry := v.data.Items[id]
		if attributesMatchSubset(entry.Attributes, attrs) {
			matched = append(matched, id)
		}
	}
	return matched
}

func (v *secretVault) findExactLocked(attrs map[string]string) (string, bool) {
	for _, id := range v.listIDsLocked() {
		if attributesEqual(v.data.Items[id].Attributes, attrs) {
			return id, true
		}
	}
	return "", false
}

func attributesMatchSubset(itemAttrs, query map[string]string) bool {
	for k, want := range query {
		if got, ok := itemAttrs[k]; !ok || got != want {
			return false
		}
	}
	return true
}

func attributesEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

type secretSession struct {
	path      dbus.ObjectPath
	algorithm string
	aesKey    []byte
}

func (s *secretSession) decrypt(sec dbusSecret) ([]byte, error) {
	switch s.algorithm {
	case "plain":
		out := make([]byte, len(sec.Value))
		copy(out, sec.Value)
		return out, nil
	case "dh-ietf1024-sha256-aes128-cbc-pkcs7":
		return decryptAESCBC(s.aesKey, sec.Parameters, sec.Value)
	default:
		return nil, fmt.Errorf("unsupported session algorithm %q", s.algorithm)
	}
}

func (s *secretSession) encrypt(plaintext []byte, contentType string) (dbusSecret, error) {
	if contentType == "" {
		contentType = "text/plain"
	}
	switch s.algorithm {
	case "plain":
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return dbusSecret{
			Session:     s.path,
			Parameters:  []byte{},
			Value:       out,
			ContentType: contentType,
		}, nil
	case "dh-ietf1024-sha256-aes128-cbc-pkcs7":
		iv, ct, err := encryptAESCBC(s.aesKey, plaintext)
		if err != nil {
			return dbusSecret{}, err
		}
		return dbusSecret{
			Session:     s.path,
			Parameters:  iv,
			Value:       ct,
			ContentType: contentType,
		}, nil
	default:
		return dbusSecret{}, fmt.Errorf("unsupported session algorithm %q", s.algorithm)
	}
}

func deriveDHKey(clientPubBytes []byte) (serverPubBytes, aesKey []byte, err error) {
	if len(clientPubBytes) == 0 {
		return nil, nil, errors.New("empty DH public key")
	}
	clientPub := new(big.Int).SetBytes(clientPubBytes)
	if clientPub.Sign() <= 0 || clientPub.Cmp(dhGroup2Prime) >= 0 {
		return nil, nil, errors.New("invalid DH public key")
	}

	maxPriv := new(big.Int).Sub(dhGroup2Prime, big.NewInt(2))
	privOffset, err := rand.Int(rand.Reader, maxPriv)
	if err != nil {
		return nil, nil, err
	}
	priv := new(big.Int).Add(privOffset, big.NewInt(1))

	serverPub := new(big.Int).Exp(dhGroup2Gen, priv, dhGroup2Prime)
	sharedInt := new(big.Int).Exp(clientPub, priv, dhGroup2Prime)

	sharedBytes := make([]byte, 128)
	sharedInt.FillBytes(sharedBytes)

	aesKey = make([]byte, 16)
	if _, err := io.ReadFull(hkdf.New(sha256.New, sharedBytes, nil, nil), aesKey); err != nil {
		return nil, nil, err
	}
	return serverPub.Bytes(), aesKey, nil
}

func encryptAESCBC(key, plaintext []byte) (iv, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	iv = make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}
	padLen := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	ciphertext = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return iv, ciphertext, nil
}

func decryptAESCBC(key, iv, ciphertext []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, errors.New("invalid AES-CBC IV length")
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC ciphertext length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	padLen := int(plain[len(plain)-1])
	if padLen == 0 || padLen > aes.BlockSize || padLen > len(plain) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for _, b := range plain[len(plain)-padLen:] {
		if int(b) != padLen {
			return nil, errors.New("invalid PKCS#7 padding bytes")
		}
	}
	return plain[:len(plain)-padLen], nil
}

type secretServiceServer struct {
	conn       *dbus.Conn
	vault      *secretVault
	mu         sync.Mutex
	sessions   map[dbus.ObjectPath]*secretSession
	nextSessID uint64
	collProps  []*prop.Properties
	itemProps  map[string]*prop.Properties
}

func newSecretServiceServer(conn *dbus.Conn, vault *secretVault) *secretServiceServer {
	return &secretServiceServer{
		conn:       conn,
		vault:      vault,
		sessions:   make(map[dbus.ObjectPath]*secretSession),
		nextSessID: 1,
		itemProps:  make(map[string]*prop.Properties),
	}
}

func itemObjectPath(id string) dbus.ObjectPath {
	return dbus.ObjectPath(string(secretCollectionLoginPath) + "/" + id)
}

func (s *secretServiceServer) collectionItemPaths() []dbus.ObjectPath {
	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()
	ids := s.vault.listIDsLocked()
	paths := make([]dbus.ObjectPath, 0, len(ids))
	for _, id := range ids {
		paths = append(paths, itemObjectPath(id))
	}
	return paths
}

func (s *secretServiceServer) exportAll() error {
	svcObj := &dbusSecretService{srv: s}
	if err := s.conn.Export(svcObj, secretServicePath, secretServiceIface); err != nil {
		return err
	}
	if _, err := prop.Export(s.conn, secretServicePath, prop.Map{
		secretServiceIface: {
			"Collections": {
				Value:    []dbus.ObjectPath{secretCollectionLoginPath},
				Writable: false,
				Emit:     prop.EmitTrue,
			},
		},
	}); err != nil {
		return err
	}
	if err := s.conn.Export(introspect.NewIntrospectable(&introspect.Node{
		Name: string(secretServicePath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{Name: secretServiceIface, Methods: introspect.Methods(svcObj)},
		},
	}), secretServicePath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return err
	}

	s.vault.mu.Lock()
	ids := s.vault.listIDsLocked()
	itemsSnapshot := make([]vaultEntry, 0, len(ids))
	for _, id := range ids {
		itemsSnapshot = append(itemsSnapshot, s.vault.data.Items[id])
	}
	created := s.vault.data.Created
	modified := s.vault.data.Modified
	s.vault.mu.Unlock()

	itemPaths := make([]dbus.ObjectPath, 0, len(itemsSnapshot))
	for _, entry := range itemsSnapshot {
		if err := s.exportItem(entry); err != nil {
			return err
		}
		itemPaths = append(itemPaths, itemObjectPath(entry.ID))
	}

	collObj := &dbusSecretCollection{srv: s}
	for _, collPath := range []dbus.ObjectPath{secretCollectionLoginPath, secretAliasDefaultPath} {
		if err := s.conn.Export(collObj, collPath, secretCollectionIface); err != nil {
			return err
		}
		p, err := prop.Export(s.conn, collPath, prop.Map{
			secretCollectionIface: {
				"Items":    {Value: itemPaths, Writable: false, Emit: prop.EmitTrue},
				"Label":    {Value: "Login", Writable: true, Emit: prop.EmitTrue},
				"Locked":   {Value: false, Writable: false, Emit: prop.EmitTrue},
				"Created":  {Value: created, Writable: false, Emit: prop.EmitConst},
				"Modified": {Value: modified, Writable: false, Emit: prop.EmitTrue},
			},
		})
		if err != nil {
			return err
		}
		s.collProps = append(s.collProps, p)
		if err := s.conn.Export(introspect.NewIntrospectable(&introspect.Node{
			Name: string(collPath),
			Interfaces: []introspect.Interface{
				introspect.IntrospectData,
				prop.IntrospectData,
				{Name: secretCollectionIface, Methods: introspect.Methods(collObj)},
			},
		}), collPath, "org.freedesktop.DBus.Introspectable"); err != nil {
			return err
		}
	}
	return nil
}

func (s *secretServiceServer) exportItem(entry vaultEntry) error {
	p := itemObjectPath(entry.ID)
	itemObj := &dbusSecretItem{srv: s, id: entry.ID}
	if err := s.conn.Export(itemObj, p, secretItemIface); err != nil {
		return err
	}
	attrsCopy := make(map[string]string, len(entry.Attributes))
	for k, v := range entry.Attributes {
		attrsCopy[k] = v
	}
	itemID := entry.ID
	props, err := prop.Export(s.conn, p, prop.Map{
		secretItemIface: {
			"Locked": {Value: false, Writable: false, Emit: prop.EmitTrue},
			"Attributes": {
				Value:    attrsCopy,
				Writable: true,
				Emit:     prop.EmitTrue,
				Callback: func(ch *prop.Change) *dbus.Error {
					m, ok := ch.Value.(map[string]string)
					if !ok {
						return dbus.MakeFailedError(errors.New("Attributes must be a{ss}"))
					}
					s.vault.mu.Lock()
					defer s.vault.mu.Unlock()
					cur, exists := s.vault.data.Items[itemID]
					if !exists {
						return dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", []any{"item deleted"})
					}
					cloned := make(map[string]string, len(m))
					for k, v := range m {
						cloned[k] = v
					}
					now := uint64(time.Now().Unix())
					cur.Attributes = cloned
					cur.Modified = now
					s.vault.data.Items[itemID] = cur
					s.vault.data.Modified = now
					if err := s.vault.saveLocked(); err != nil {
						return dbus.MakeFailedError(err)
					}
					return nil
				},
			},
			"Label": {
				Value:    entry.Label,
				Writable: true,
				Emit:     prop.EmitTrue,
				Callback: func(ch *prop.Change) *dbus.Error {
					lbl, ok := ch.Value.(string)
					if !ok {
						return dbus.MakeFailedError(errors.New("Label must be string"))
					}
					s.vault.mu.Lock()
					defer s.vault.mu.Unlock()
					cur, exists := s.vault.data.Items[itemID]
					if !exists {
						return dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", []any{"item deleted"})
					}
					now := uint64(time.Now().Unix())
					cur.Label = lbl
					cur.Modified = now
					s.vault.data.Items[itemID] = cur
					s.vault.data.Modified = now
					if err := s.vault.saveLocked(); err != nil {
						return dbus.MakeFailedError(err)
					}
					return nil
				},
			},
			"Created":  {Value: entry.Created, Writable: false, Emit: prop.EmitConst},
			"Modified": {Value: entry.Modified, Writable: false, Emit: prop.EmitTrue},
		},
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.itemProps[entry.ID] = props
	s.mu.Unlock()

	return s.conn.Export(introspect.NewIntrospectable(&introspect.Node{
		Name: string(p),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{Name: secretItemIface, Methods: introspect.Methods(itemObj)},
		},
	}), p, "org.freedesktop.DBus.Introspectable")
}

func (s *secretServiceServer) refreshCollectionProps() {
	paths := s.collectionItemPaths()
	s.vault.mu.Lock()
	mod := s.vault.data.Modified
	s.vault.mu.Unlock()
	for _, p := range s.collProps {
		p.SetMust(secretCollectionIface, "Items", paths)
		p.SetMust(secretCollectionIface, "Modified", mod)
	}
}

func (s *secretServiceServer) getSession(path dbus.ObjectPath) (*secretSession, *dbus.Error) {
	s.mu.Lock()
	sess, ok := s.sessions[path]
	s.mu.Unlock()
	if !ok {
		return nil, dbus.MakeFailedError(fmt.Errorf("unknown session %s", path))
	}
	return sess, nil
}

type dbusSecretService struct {
	srv *secretServiceServer
}

func (d *dbusSecretService) OpenSession(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	var out dbus.Variant
	var aesKey []byte
	switch algorithm {
	case "plain":
		out = dbus.MakeVariant("")
	case "dh-ietf1024-sha256-aes128-cbc-pkcs7":
		pubBytes, ok := input.Value().([]byte)
		if !ok {
			return dbus.Variant{}, "/", dbus.MakeFailedError(errors.New("DH input must be byte array"))
		}
		srvPub, key, err := deriveDHKey(pubBytes)
		if err != nil {
			return dbus.Variant{}, "/", dbus.MakeFailedError(err)
		}
		out = dbus.MakeVariant(srvPub)
		aesKey = key
	default:
		return dbus.Variant{}, "/", dbus.NewError("org.freedesktop.DBus.Error.NotSupported", []any{"unsupported session algorithm: " + algorithm})
	}

	d.srv.mu.Lock()
	sessPath := dbus.ObjectPath(fmt.Sprintf("%s%d", secretSessionPrefix, d.srv.nextSessID))
	d.srv.nextSessID++
	sess := &secretSession{
		path:      sessPath,
		algorithm: algorithm,
		aesKey:    aesKey,
	}
	d.srv.sessions[sessPath] = sess
	d.srv.mu.Unlock()

	_ = d.srv.conn.Export(&dbusSecretSession{srv: d.srv, path: sessPath}, sessPath, secretSessionIface)
	return out, sessPath, nil
}

func (d *dbusSecretService) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if alias != "" {
		d.srv.vault.mu.Lock()
		d.srv.vault.data.Aliases[alias] = string(secretCollectionLoginPath)
		_ = d.srv.vault.saveLocked()
		d.srv.vault.mu.Unlock()
	}
	return secretCollectionLoginPath, "/", nil
}

func (d *dbusSecretService) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	d.srv.vault.mu.Lock()
	ids := d.srv.vault.searchLocked(attributes)
	d.srv.vault.mu.Unlock()
	unlocked := make([]dbus.ObjectPath, 0, len(ids))
	for _, id := range ids {
		unlocked = append(unlocked, itemObjectPath(id))
	}
	return unlocked, []dbus.ObjectPath{}, nil
}

func (d *dbusSecretService) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if objects == nil {
		objects = []dbus.ObjectPath{}
	}
	return objects, "/", nil
}

func (d *dbusSecretService) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return []dbus.ObjectPath{}, "/", nil
}

func (d *dbusSecretService) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]dbusSecret, *dbus.Error) {
	sess, derr := d.srv.getSession(session)
	if derr != nil {
		return nil, derr
	}
	out := make(map[dbus.ObjectPath]dbusSecret, len(items))
	for _, itemPath := range items {
		id := strings.TrimPrefix(string(itemPath), string(secretCollectionLoginPath)+"/")
		if id == string(itemPath) {
			continue
		}
		d.srv.vault.mu.Lock()
		entry, ok := d.srv.vault.data.Items[id]
		var plain []byte
		var err error
		if ok {
			plain, err = d.srv.vault.unseal(entry.Ciphertext)
		}
		d.srv.vault.mu.Unlock()
		if !ok || err != nil {
			continue
		}
		sec, err := sess.encrypt(plain, entry.ContentType)
		if err != nil {
			return nil, dbus.MakeFailedError(err)
		}
		out[itemPath] = sec
	}
	return out, nil
}

func (d *dbusSecretService) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	d.srv.vault.mu.Lock()
	target := d.srv.vault.data.Aliases[name]
	d.srv.vault.mu.Unlock()
	if target == "" {
		if name == "default" {
			return secretCollectionLoginPath, nil
		}
		return "/", nil
	}
	return dbus.ObjectPath(target), nil
}

func (d *dbusSecretService) SetAlias(name string, collection dbus.ObjectPath) *dbus.Error {
	d.srv.vault.mu.Lock()
	defer d.srv.vault.mu.Unlock()
	if collection == "/" {
		delete(d.srv.vault.data.Aliases, name)
	} else {
		d.srv.vault.data.Aliases[name] = string(collection)
	}
	if err := d.srv.vault.saveLocked(); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

type dbusSecretCollection struct {
	srv *secretServiceServer
}

func (c *dbusSecretCollection) Delete() (dbus.ObjectPath, *dbus.Error) {
	return "/", nil
}

func (c *dbusSecretCollection) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.srv.vault.mu.Lock()
	ids := c.srv.vault.searchLocked(attributes)
	c.srv.vault.mu.Unlock()
	out := make([]dbus.ObjectPath, 0, len(ids))
	for _, id := range ids {
		out = append(out, itemObjectPath(id))
	}
	return out, nil
}

func (c *dbusSecretCollection) CreateItem(properties map[string]dbus.Variant, secret dbusSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	sess, derr := c.srv.getSession(secret.Session)
	if derr != nil {
		return "/", "/", derr
	}
	plaintext, err := sess.decrypt(secret)
	if err != nil {
		return "/", "/", dbus.MakeFailedError(err)
	}

	label := ""
	if v, ok := properties[secretItemIface+".Label"]; ok {
		if s, ok := v.Value().(string); ok {
			label = s
		}
	}
	attrs := map[string]string{}
	if v, ok := properties[secretItemIface+".Attributes"]; ok {
		if m, ok := v.Value().(map[string]string); ok {
			for k, val := range m {
				attrs[k] = val
			}
		}
	}

	contentType := secret.ContentType
	if contentType == "" {
		contentType = "text/plain"
	}

	c.srv.vault.mu.Lock()
	sealed, err := c.srv.vault.seal(plaintext)
	if err != nil {
		c.srv.vault.mu.Unlock()
		return "/", "/", dbus.MakeFailedError(err)
	}
	now := uint64(time.Now().Unix())
	var entry vaultEntry
	isExisting := false
	if replace {
		if existingID, ok := c.srv.vault.findExactLocked(attrs); ok {
			isExisting = true
			entry = c.srv.vault.data.Items[existingID]
			entry.Label = label
			entry.Attributes = attrs
			entry.ContentType = contentType
			entry.Ciphertext = sealed
			entry.Modified = now
			c.srv.vault.data.Items[existingID] = entry
		}
	}
	if !isExisting {
		id := fmt.Sprintf("i%d", c.srv.vault.nextNum)
		c.srv.vault.nextNum++
		entry = vaultEntry{
			ID:          id,
			Label:       label,
			Attributes:  attrs,
			ContentType: contentType,
			Ciphertext:  sealed,
			Created:     now,
			Modified:    now,
		}
		c.srv.vault.data.Items[id] = entry
	}
	c.srv.vault.data.Modified = now
	if err := c.srv.vault.saveLocked(); err != nil {
		c.srv.vault.mu.Unlock()
		return "/", "/", dbus.MakeFailedError(err)
	}
	c.srv.vault.mu.Unlock()

	if isExisting {
		c.srv.mu.Lock()
		p := c.srv.itemProps[entry.ID]
		c.srv.mu.Unlock()
		if p != nil {
			p.SetMust(secretItemIface, "Label", entry.Label)
			p.SetMust(secretItemIface, "Attributes", entry.Attributes)
			p.SetMust(secretItemIface, "Modified", entry.Modified)
		}
	} else {
		if err := c.srv.exportItem(entry); err != nil {
			return "/", "/", dbus.MakeFailedError(err)
		}
		c.srv.refreshCollectionProps()
	}

	return itemObjectPath(entry.ID), "/", nil
}

type dbusSecretItem struct {
	srv *secretServiceServer
	id  string
}

func (i *dbusSecretItem) Delete() (dbus.ObjectPath, *dbus.Error) {
	i.srv.vault.mu.Lock()
	if _, ok := i.srv.vault.data.Items[i.id]; ok {
		delete(i.srv.vault.data.Items, i.id)
		i.srv.vault.data.Modified = uint64(time.Now().Unix())
		if err := i.srv.vault.saveLocked(); err != nil {
			i.srv.vault.mu.Unlock()
			return "/", dbus.MakeFailedError(err)
		}
	}
	i.srv.vault.mu.Unlock()

	p := itemObjectPath(i.id)
	_ = i.srv.conn.Export(nil, p, secretItemIface)
	_ = i.srv.conn.Export(nil, p, "org.freedesktop.DBus.Properties")
	_ = i.srv.conn.Export(nil, p, "org.freedesktop.DBus.Introspectable")

	i.srv.mu.Lock()
	delete(i.srv.itemProps, i.id)
	i.srv.mu.Unlock()

	i.srv.refreshCollectionProps()
	return "/", nil
}

func (i *dbusSecretItem) GetSecret(session dbus.ObjectPath) (dbusSecret, *dbus.Error) {
	sess, derr := i.srv.getSession(session)
	if derr != nil {
		return dbusSecret{}, derr
	}
	i.srv.vault.mu.Lock()
	entry, ok := i.srv.vault.data.Items[i.id]
	var plain []byte
	var err error
	if ok {
		plain, err = i.srv.vault.unseal(entry.Ciphertext)
	}
	i.srv.vault.mu.Unlock()
	if !ok {
		return dbusSecret{}, dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", []any{"item deleted"})
	}
	if err != nil {
		return dbusSecret{}, dbus.MakeFailedError(err)
	}
	sec, err := sess.encrypt(plain, entry.ContentType)
	if err != nil {
		return dbusSecret{}, dbus.MakeFailedError(err)
	}
	return sec, nil
}

func (i *dbusSecretItem) SetSecret(secret dbusSecret) *dbus.Error {
	sess, derr := i.srv.getSession(secret.Session)
	if derr != nil {
		return derr
	}
	plain, err := sess.decrypt(secret)
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	contentType := secret.ContentType
	if contentType == "" {
		contentType = "text/plain"
	}

	i.srv.vault.mu.Lock()
	entry, ok := i.srv.vault.data.Items[i.id]
	if !ok {
		i.srv.vault.mu.Unlock()
		return dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", []any{"item deleted"})
	}
	sealed, err := i.srv.vault.seal(plain)
	if err != nil {
		i.srv.vault.mu.Unlock()
		return dbus.MakeFailedError(err)
	}
	now := uint64(time.Now().Unix())
	entry.ContentType = contentType
	entry.Ciphertext = sealed
	entry.Modified = now
	i.srv.vault.data.Items[i.id] = entry
	i.srv.vault.data.Modified = now
	if err := i.srv.vault.saveLocked(); err != nil {
		i.srv.vault.mu.Unlock()
		return dbus.MakeFailedError(err)
	}
	i.srv.vault.mu.Unlock()

	i.srv.mu.Lock()
	p := i.srv.itemProps[i.id]
	i.srv.mu.Unlock()
	if p != nil {
		p.SetMust(secretItemIface, "Modified", now)
	}
	return nil
}

type dbusSecretSession struct {
	srv  *secretServiceServer
	path dbus.ObjectPath
}

func (s *dbusSecretSession) Close() *dbus.Error {
	s.srv.mu.Lock()
	delete(s.srv.sessions, s.path)
	s.srv.mu.Unlock()
	_ = s.srv.conn.Export(nil, s.path, secretSessionIface)
	return nil
}
