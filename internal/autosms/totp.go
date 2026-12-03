package autosms

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var totpPattern = regexp.MustCompile(`^[A-Z2-7]+=*$`)

func normalizeTOTPSecret(value string) (string, error) {
	value = strings.ToUpper(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, " ", "")
	value = strings.ReplaceAll(value, "-", "")
	if value == "" || !totpPattern.MatchString(value) {
		return "", fmt.Errorf("not base32")
	}
	trimmed := strings.TrimRight(value, "=")
	padding := strings.Repeat("=", (8-len(trimmed)%8)%8)
	decoded, errDecode := base32.StdEncoding.DecodeString(trimmed + padding)
	if errDecode != nil || len(decoded) < 10 {
		return "", fmt.Errorf("invalid totp secret")
	}
	return trimmed, nil
}

func currentTOTP(secret string, now time.Time) (string, error) {
	normalized, errNormalize := normalizeTOTPSecret(secret)
	if errNormalize != nil {
		return "", errNormalize
	}
	padding := strings.Repeat("=", (8-len(normalized)%8)%8)
	key, errDecode := base32.StdEncoding.DecodeString(normalized + padding)
	if errDecode != nil {
		return "", errDecode
	}
	counter := uint64(now.Unix() / 30)
	var buffer [8]byte
	binary.BigEndian.PutUint64(buffer[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buffer[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}
