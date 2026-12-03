package autosms

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var (
	reBearer        = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{12,}`)
	reAPIKey        = regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password)\s*[=:]\s*)[^\s&,;"]+`)
	rePhone         = regexp.MustCompile(`(?i)((?:\+?1)?\d{7,15})`)
	reEmail         = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reLongSecret    = regexp.MustCompile(`\b[A-Za-z0-9_\-]{32,}\b`)
	reAuthorization = regexp.MustCompile(`(?i)("?(?:access_token|refresh_token|id_token)"?\s*:\s*")[^"]+`)
	reTemplate      = regexp.MustCompile(`\{(?:api_key|apikey|service|country|activation_id|id|phone|code)\}`)
)

func redactText(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = reBearer.ReplaceAllString(value, "${1}[redacted]")
	value = reAuthorization.ReplaceAllString(value, "${1}[redacted]")
	value = reAPIKey.ReplaceAllString(value, "${1}[redacted]")
	value = reEmail.ReplaceAllStringFunc(value, maskEmail)
	value = reLongSecret.ReplaceAllString(value, "[redacted]")
	value = rePhone.ReplaceAllStringFunc(value, func(match string) string {
		if len(match) >= 10 {
			return maskPhone(match)
		}
		return match
	})
	return value
}

func redactConfigText(value string) string {
	value = trimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, "{") || strings.HasPrefix(value, "[") {
		var decoded any
		if errUnmarshal := json.Unmarshal([]byte(value), &decoded); errUnmarshal == nil {
			raw, errMarshal := json.Marshal(redactJSONValue(decoded, ""))
			if errMarshal == nil {
				return string(raw)
			}
		}
	}
	if strings.Contains(value, "://") {
		return redactRawURL(value)
	}
	return redactText(value)
}

func redactRawURL(raw string) string {
	raw = trimSpace(raw)
	fragment := ""
	if index := strings.Index(raw, "#"); index >= 0 {
		fragment = raw[index:]
		raw = raw[:index]
	}
	query := ""
	if index := strings.Index(raw, "?"); index >= 0 {
		query = raw[index+1:]
		raw = raw[:index]
	}
	raw = redactRawUserInfo(raw)
	raw = redactRawPath(raw)
	if query != "" {
		raw += "?" + redactRawQuery(query)
	}
	return raw + fragment
}

func redactRawUserInfo(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	rest := raw[schemeEnd+3:]
	authorityEnd := len(rest)
	if slash := strings.Index(rest, "/"); slash >= 0 {
		authorityEnd = slash
	}
	authority := rest[:authorityEnd]
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return raw
	}
	userInfo := authority[:at]
	if colon := strings.Index(userInfo, ":"); colon >= 0 {
		user := userInfo[:colon]
		secretValue := userInfo[colon+1:]
		if secretValue != "" && !templateValue(secretValue) {
			secretValue = "REDACTED"
		}
		userInfo = user + ":" + secretValue
	}
	return raw[:schemeEnd+3] + userInfo + authority[at:] + rest[authorityEnd:]
}

func redactRawPath(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	pathStart := schemeEnd + 3
	if slash := strings.Index(raw[pathStart:], "/"); slash >= 0 {
		pathStart += slash
	} else {
		return raw
	}
	segments := strings.Split(raw[pathStart:], "/")
	for index, segment := range segments {
		if segment == "" || templateValue(segment) {
			continue
		}
		if reLongSecret.MatchString(segment) {
			segments[index] = "REDACTED"
		}
	}
	return raw[:pathStart] + strings.Join(segments, "/")
}

func redactRawQuery(query string) string {
	parts := strings.Split(query, "&")
	for index, part := range parts {
		separator := strings.Index(part, "=")
		if separator < 0 {
			continue
		}
		keyRaw := part[:separator]
		valueRaw := part[separator+1:]
		key, _ := url.QueryUnescape(keyRaw)
		value, _ := url.QueryUnescape(valueRaw)
		if !sensitiveConfigKey(key) || trimSpace(value) == "" || templateValue(value) {
			continue
		}
		parts[index] = keyRaw + "=REDACTED"
	}
	return strings.Join(parts, "&")
}

func redactJSONValue(value any, key string) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for childKey, childValue := range typed {
			out[childKey] = redactJSONValue(childValue, childKey)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, childValue := range typed {
			out[index] = redactJSONValue(childValue, key)
		}
		return out
	case string:
		if trimSpace(typed) == "" || templateValue(typed) {
			return typed
		}
		if sensitiveConfigKey(key) {
			return "***"
		}
		if strings.Contains(typed, "://") {
			return redactRawURL(typed)
		}
		return redactText(typed)
	default:
		return value
	}
}

func sensitiveConfigKey(key string) bool {
	lower := stringsLower(trimSpace(key))
	if lower == "key" || strings.HasSuffix(lower, "_key") || strings.HasSuffix(lower, "-key") {
		return true
	}
	for _, marker := range []string{
		"api_key", "apikey", "auth", "cookie", "pass",
		"secret", "session", "signature", "token",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func templateValue(value string) bool {
	return reTemplate.MatchString(value)
}

func restoreRedactedConfig(input, previous string) string {
	input = trimSpace(input)
	previous = trimSpace(previous)
	if previous == "" {
		return input
	}
	if input == redactConfigText(previous) {
		return previous
	}
	var currentJSON, previousJSON any
	if json.Unmarshal([]byte(input), &currentJSON) == nil &&
		json.Unmarshal([]byte(previous), &previousJSON) == nil {
		raw, errMarshal := json.Marshal(mergeRedactedJSON(currentJSON, previousJSON))
		if errMarshal == nil {
			return string(raw)
		}
	}
	if strings.Contains(input, "://") && strings.Contains(previous, "://") {
		return mergeRedactedRawURL(input, previous)
	}
	return input
}

func mergeRedactedJSON(current, previous any) any {
	switch currentTyped := current.(type) {
	case map[string]any:
		previousTyped, _ := previous.(map[string]any)
		out := make(map[string]any, len(currentTyped))
		for key, value := range currentTyped {
			if previousValue, exists := previousTyped[key]; exists {
				out[key] = mergeRedactedJSON(value, previousValue)
				continue
			}
			out[key] = value
		}
		return out
	case []any:
		previousTyped, _ := previous.([]any)
		out := make([]any, len(currentTyped))
		for index, value := range currentTyped {
			if index < len(previousTyped) {
				out[index] = mergeRedactedJSON(value, previousTyped[index])
				continue
			}
			out[index] = value
		}
		return out
	case string:
		if trimSpace(currentTyped) == "***" {
			if previousText, ok := previous.(string); ok && trimSpace(previousText) != "" {
				return previousText
			}
		}
		return currentTyped
	default:
		return current
	}
}

func mergeRedactedRawURL(input, previous string) string {
	inputFragment := ""
	if index := strings.Index(input, "#"); index >= 0 {
		inputFragment = input[index:]
		input = input[:index]
	}
	previousFragment := ""
	if index := strings.Index(previous, "#"); index >= 0 {
		previousFragment = previous[index:]
		previous = previous[:index]
	}
	inputQuery := ""
	if index := strings.Index(input, "?"); index >= 0 {
		inputQuery = input[index+1:]
		input = input[:index]
	}
	previousQuery := ""
	if index := strings.Index(previous, "?"); index >= 0 {
		previousQuery = previous[index+1:]
		previous = previous[:index]
	}
	input = mergeRawURLUserInfo(input, previous)
	input = mergeRawURLPath(input, previous)
	if inputQuery != "" {
		input += "?" + mergeRawURLQuery(inputQuery, previousQuery)
	}
	_ = previousFragment
	return input + inputFragment
}

func mergeRawURLUserInfo(input, previous string) string {
	inputSchemeEnd := strings.Index(input, "://")
	previousSchemeEnd := strings.Index(previous, "://")
	if inputSchemeEnd < 0 || previousSchemeEnd < 0 {
		return input
	}
	inputRest := input[inputSchemeEnd+3:]
	inputEnd := len(inputRest)
	if slash := strings.Index(inputRest, "/"); slash >= 0 {
		inputEnd = slash
	}
	inputAuthority := inputRest[:inputEnd]
	at := strings.LastIndex(inputAuthority, "@")
	if at < 0 {
		return input
	}
	inputUserInfo := inputAuthority[:at]
	colon := strings.Index(inputUserInfo, ":")
	if colon < 0 || inputUserInfo[colon+1:] != "REDACTED" {
		return input
	}
	previousRest := previous[previousSchemeEnd+3:]
	previousEnd := len(previousRest)
	if slash := strings.Index(previousRest, "/"); slash >= 0 {
		previousEnd = slash
	}
	previousAuthority := previousRest[:previousEnd]
	previousAt := strings.LastIndex(previousAuthority, "@")
	if previousAt < 0 {
		return input
	}
	previousUserInfo := previousAuthority[:previousAt]
	previousColon := strings.Index(previousUserInfo, ":")
	if previousColon < 0 {
		return input
	}
	mergedUserInfo := inputUserInfo[:colon+1] + previousUserInfo[previousColon+1:]
	return input[:inputSchemeEnd+3] + mergedUserInfo + inputAuthority[at:] + inputRest[inputEnd:]
}

func mergeRawURLPath(input, previous string) string {
	inputSchemeEnd := strings.Index(input, "://")
	previousSchemeEnd := strings.Index(previous, "://")
	if inputSchemeEnd < 0 || previousSchemeEnd < 0 {
		return input
	}
	inputPathStart := inputSchemeEnd + 3
	if slash := strings.Index(input[inputPathStart:], "/"); slash >= 0 {
		inputPathStart += slash
	} else {
		return input
	}
	previousPathStart := previousSchemeEnd + 3
	if slash := strings.Index(previous[previousPathStart:], "/"); slash >= 0 {
		previousPathStart += slash
	} else {
		return input
	}
	inputSegments := strings.Split(input[inputPathStart:], "/")
	previousSegments := strings.Split(previous[previousPathStart:], "/")
	for index, segment := range inputSegments {
		if segment != "REDACTED" || index >= len(previousSegments) {
			continue
		}
		inputSegments[index] = previousSegments[index]
	}
	return input[:inputPathStart] + strings.Join(inputSegments, "/")
}

func mergeRawURLQuery(input, previous string) string {
	if input == "" || previous == "" {
		return input
	}
	previousValues := map[string]string{}
	for _, part := range strings.Split(previous, "&") {
		separator := strings.Index(part, "=")
		if separator < 0 {
			continue
		}
		key, _ := url.QueryUnescape(part[:separator])
		previousValues[key] = part[separator+1:]
	}
	parts := strings.Split(input, "&")
	for index, part := range parts {
		separator := strings.Index(part, "=")
		if separator < 0 {
			continue
		}
		keyRaw := part[:separator]
		if part[separator+1:] != "REDACTED" {
			continue
		}
		key, _ := url.QueryUnescape(keyRaw)
		if previousValue, ok := previousValues[key]; ok {
			parts[index] = keyRaw + "=" + previousValue
		}
	}
	return strings.Join(parts, "&")
}
