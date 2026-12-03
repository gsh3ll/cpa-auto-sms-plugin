package autosms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	stateVersion  = 1
	stateFileName = "state.json.enc"
	keyFileName   = "master.key"
)

type store struct {
	home     string
	stateKey []byte
	mu       sync.Mutex
}

func newStore(home string) (*store, error) {
	home = trimSpace(home)
	if home == "" {
		home = defaultHome()
	}
	if errMkdir := os.MkdirAll(home, 0o700); errMkdir != nil {
		return nil, fmt.Errorf("create plugin home: %w", errMkdir)
	}
	if errChmod := os.Chmod(home, 0o700); errChmod != nil && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("secure plugin home: %w", errChmod)
	}
	key, errKey := loadOrCreateKey(filepath.Join(home, keyFileName))
	if errKey != nil {
		return nil, errKey
	}
	return &store{home: home, stateKey: key}, nil
}

func defaultHome() string {
	if value := trimSpace(os.Getenv("CPA_AUTO_SMS_HOME")); value != "" {
		return value
	}
	configDir, err := os.UserConfigDir()
	if err != nil || configDir == "" {
		configDir = "."
	}
	return filepath.Join(configDir, "cpa-auto-sms")
}

func loadOrCreateKey(path string) ([]byte, error) {
	if raw, errRead := os.ReadFile(path); errRead == nil {
		key := trimSpace(string(raw))
		decoded, errDecode := base64.RawStdEncoding.DecodeString(key)
		if errDecode == nil && len(decoded) == 32 {
			return decoded, nil
		}
		return nil, fmt.Errorf("invalid master key file %s", path)
	} else if !errors.Is(errRead, os.ErrNotExist) {
		return nil, fmt.Errorf("read master key: %w", errRead)
	}
	key := make([]byte, 32)
	if _, errRead := io.ReadFull(rand.Reader, key); errRead != nil {
		return nil, errRead
	}
	encoded := base64.RawStdEncoding.EncodeToString(key)
	if errWrite := os.WriteFile(path, []byte(encoded+"\n"), 0o600); errWrite != nil {
		return nil, fmt.Errorf("write master key: %w", errWrite)
	}
	return key, nil
}

func (s *store) load() (persistedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var state persistedState
	raw, errRead := os.ReadFile(filepath.Join(s.home, stateFileName))
	if errors.Is(errRead, os.ErrNotExist) {
		state.Version = stateVersion
		state.Config = defaultConfig()
		return state, nil
	}
	if errRead != nil {
		return state, fmt.Errorf("read state: %w", errRead)
	}
	var envelope struct {
		Version int    `json:"version"`
		Nonce   string `json:"nonce"`
		Data    string `json:"data"`
	}
	if errUnmarshal := json.Unmarshal(raw, &envelope); errUnmarshal != nil {
		return state, fmt.Errorf("decode state envelope: %w", errUnmarshal)
	}
	nonce, errNonce := base64.RawStdEncoding.DecodeString(envelope.Nonce)
	if errNonce != nil {
		return state, fmt.Errorf("decode state nonce: %w", errNonce)
	}
	ciphertext, errData := base64.RawStdEncoding.DecodeString(envelope.Data)
	if errData != nil {
		return state, fmt.Errorf("decode state data: %w", errData)
	}
	block, errBlock := aes.NewCipher(s.stateKey)
	if errBlock != nil {
		return state, errBlock
	}
	gcm, errGCM := cipher.NewGCM(block)
	if errGCM != nil {
		return state, errGCM
	}
	plain, errOpen := gcm.Open(nil, nonce, ciphertext, []byte("cpa-auto-sms-state-v1"))
	if errOpen != nil {
		return state, fmt.Errorf("decrypt state: %w", errOpen)
	}
	if errUnmarshal := json.Unmarshal(plain, &state); errUnmarshal != nil {
		return state, fmt.Errorf("decode state: %w", errUnmarshal)
	}
	if state.Version == 0 {
		state.Version = stateVersion
	}
	if state.Config.SMSProvider == "" {
		state.Config = defaultConfig()
	}
	return state, nil
}

func (s *store) save(state persistedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state.Version = stateVersion
	plain, errMarshal := json.Marshal(state)
	if errMarshal != nil {
		return errMarshal
	}
	block, errBlock := aes.NewCipher(s.stateKey)
	if errBlock != nil {
		return errBlock
	}
	gcm, errGCM := cipher.NewGCM(block)
	if errGCM != nil {
		return errGCM
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, errRead := io.ReadFull(rand.Reader, nonce); errRead != nil {
		return errRead
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte("cpa-auto-sms-state-v1"))
	envelope := struct {
		Version int    `json:"version"`
		Nonce   string `json:"nonce"`
		Data    string `json:"data"`
	}{
		Version: stateVersion,
		Nonce:   base64.RawStdEncoding.EncodeToString(nonce),
		Data:    base64.RawStdEncoding.EncodeToString(ciphertext),
	}
	raw, errEnvelope := json.MarshalIndent(envelope, "", "  ")
	if errEnvelope != nil {
		return errEnvelope
	}
	path := filepath.Join(s.home, stateFileName)
	temp := filepath.Join(s.home, "."+stateFileName+"."+randomHex(8)+".tmp")
	handle, errOpen := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errOpen != nil {
		return errOpen
	}
	_, errWrite := handle.Write(append(raw, '\n'))
	if errWrite == nil {
		errWrite = handle.Sync()
	}
	errClose := handle.Close()
	if errWrite != nil {
		_ = os.Remove(temp)
		return errWrite
	}
	if errClose != nil {
		_ = os.Remove(temp)
		return errClose
	}
	if errRename := os.Rename(temp, path); errRename != nil {
		_ = os.Remove(temp)
		return errRename
	}
	return nil
}

func (s *store) writeSentinelAssets(assets map[string][]byte) (string, error) {
	dir := filepath.Join(s.home, "sentinel")
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		return "", errMkdir
	}
	for name, data := range assets {
		path := filepath.Join(dir, name)
		if raw, errRead := os.ReadFile(path); errRead == nil && sha256.Sum256(raw) == sha256.Sum256(data) {
			continue
		}
		if errWrite := os.WriteFile(path, data, 0o600); errWrite != nil {
			return "", errWrite
		}
	}
	return dir, nil
}

func accountID(email string) string {
	sum := sha256.Sum256([]byte(stringsLower(trimSpace(email))))
	return fmt.Sprintf("%x", sum[:12])
}

func stringsLower(value string) string {
	out := []byte(value)
	for i, b := range out {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + ('a' - 'A')
		}
	}
	return string(out)
}

func (m *Manager) appendLogLocked(level, actor, message string) {
	message = truncate(redactText(message), 1000)
	event := LogEvent{
		Time:    nowText(),
		Level:   level,
		Actor:   actor,
		Message: message,
	}
	m.state.Logs = append([]LogEvent{event}, m.state.Logs...)
	if len(m.state.Logs) > 300 {
		m.state.Logs = m.state.Logs[:300]
	}
	if m.host != nil {
		m.host.Log(level, message)
	}
}

func (m *Manager) persistLocked() {
	if m.store == nil {
		return
	}
	if errSave := m.store.save(m.state); errSave != nil {
		m.appendLogLocked("error", "store", "保存状态失败："+errSave.Error())
	}
}

func nextBackoff(attempt, base, maximum int) time.Duration {
	if base < 5 {
		base = 5
	}
	if maximum < base {
		maximum = base
	}
	delay := base
	for i := 1; i < attempt && delay < maximum; i++ {
		delay *= 2
		if delay > maximum {
			delay = maximum
		}
	}
	return time.Duration(delay) * time.Second
}
