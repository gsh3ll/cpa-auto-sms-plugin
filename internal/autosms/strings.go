package autosms

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

func randomHex(bytes int) string {
	buf := make([]byte, bytes)
	if _, errRead := rand.Read(buf); errRead != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(buf)
}

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func containsFold(value, needle string) bool {
	return strings.Contains(strings.ToLower(value), strings.ToLower(needle))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimSpace(value) != "" {
			return trimSpace(value)
		}
	}
	return ""
}

func parseInt(value string, fallback int) int {
	parsed, err := strconv.Atoi(trimSpace(value))
	if err != nil {
		return fallback
	}
	return parsed
}

func clamp(value, minimum, maximum int) int {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = trimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
