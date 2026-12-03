package autosms

import (
	"fmt"
	"strings"
)

func parseAccounts(text string) ([]AccountInput, int, []string) {
	inputs := make([]AccountInput, 0)
	invalid := 0
	errs := make([]string, 0)
	for lineNumber, raw := range splitLines(text) {
		line := trimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := splitAccountLine(line)
		if len(parts) != 3 || trimSpace(parts[0]) == "" || trimSpace(parts[1]) == "" || trimSpace(parts[2]) == "" {
			invalid++
			if len(errs) < 8 {
				errs = append(errs, fmt.Sprintf("第 %d 行格式无效", lineNumber+1))
			}
			continue
		}
		email := trimSpace(parts[0])
		password := trimSpace(parts[1])
		secret, errSecret := normalizeTOTPSecret(parts[2])
		if !looksLikeEmail(email) || errSecret != nil {
			invalid++
			if len(errs) < 8 {
				errs = append(errs, fmt.Sprintf("第 %d 行邮箱或 TOTP 密钥无效", lineNumber+1))
			}
			continue
		}
		inputs = append(inputs, AccountInput{
			Email:      email,
			Password:   password,
			TOTPSecret: secret,
		})
	}
	return inputs, invalid, errs
}

func splitAccountLine(line string) []string {
	switch {
	case strings.Contains(line, "----"):
		return strings.Split(line, "----")
	case strings.Contains(line, "|"):
		return strings.Split(line, "|")
	case strings.Contains(line, "\t"):
		return strings.Split(line, "\t")
	default:
		return nil
	}
}

func looksLikeEmail(value string) bool {
	value = trimSpace(value)
	at := strings.LastIndex(value, "@")
	dot := strings.LastIndex(value, ".")
	return at > 0 && dot > at+1 && dot < len(value)-1 && !strings.Contains(value, " ")
}
