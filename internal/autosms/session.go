package autosms

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

type httpResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	URL        string
}

type oauthSession struct {
	config            Config
	jar               http.CookieJar
	transport         *http.Transport
	deviceID          string
	sentinelSID       string
	reactListeningKey string
	reactContainerKey string
	reactResourcesKey string
}

func newOAuthSession(config Config) (*oauthSession, error) {
	jar, errJar := cookiejar.New(nil)
	if errJar != nil {
		return nil, errJar
	}
	proxyURL := trimSpace(config.ProxyURL)
	if proxyURL != "" {
		parsed, errParse := url.Parse(proxyURL)
		if errParse != nil || parsed.Host == "" {
			return nil, fmt.Errorf("invalid proxy URL")
		}
		if scheme := stringsLower(parsed.Scheme); scheme != "" && scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("unsupported proxy scheme %q；OAuth 仅支持 HTTP/HTTPS 代理", parsed.Scheme)
		}
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          20,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialTLSContext:        dialChromeTLSContext(config),
	}
	deviceID := randomUUID()
	session := &oauthSession{
		config:            config,
		jar:               jar,
		transport:         transport,
		deviceID:          deviceID,
		sentinelSID:       randomUUID(),
		reactListeningKey: "_reactListening" + randomHex(6),
		reactContainerKey: "__reactContainer$" + randomHex(6),
		reactResourcesKey: "__reactResources$" + randomHex(6),
	}
	for _, domain := range []string{"chatgpt.com", "auth.openai.com", "sentinel.openai.com"} {
		jar.SetCookies(&url.URL{Scheme: "https", Host: domain, Path: "/"}, []*http.Cookie{{
			Name:   "oai-did",
			Value:  deviceID,
			Domain: domain,
			Path:   "/",
		}})
	}
	return session, nil
}

func dialChromeTLSContext(config Config) func(context.Context, string, string) (net.Conn, error) {
	proxyURL := trimSpace(config.ProxyURL)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		var raw net.Conn
		var errDial error
		if proxyURL == "" {
			raw, errDial = dialer.DialContext(ctx, network, addr)
		} else {
			raw, errDial = dialProxyTunnel(ctx, dialer, proxyURL, addr)
		}
		if errDial != nil {
			return nil, errDial
		}
		conn, errTLS := chromeTLSHandshake(ctx, raw, addr)
		if errTLS != nil {
			_ = raw.Close()
			return nil, errTLS
		}
		return conn, nil
	}
}

func chromeTLSHandshake(ctx context.Context, raw net.Conn, addr string) (net.Conn, error) {
	host, _, errHost := net.SplitHostPort(addr)
	if errHost != nil {
		return nil, errHost
	}
	spec, errSpec := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if errSpec != nil {
		return nil, errSpec
	}
	for _, extension := range spec.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	conn := utls.UClient(raw, &utls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}, utls.HelloCustom)
	if errApply := conn.ApplyPreset(&spec); errApply != nil {
		return nil, errApply
	}
	if errHandshake := conn.HandshakeContext(ctx); errHandshake != nil {
		return nil, errHandshake
	}
	return conn, nil
}

func dialProxyTunnel(ctx context.Context, dialer *net.Dialer, proxyRaw, target string) (net.Conn, error) {
	proxyURL, errParse := url.Parse(proxyRaw)
	if errParse != nil || proxyURL.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	scheme := stringsLower(proxyURL.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	proxyHost := proxyURL.Hostname()
	proxyPort := proxyURL.Port()
	if proxyPort == "" {
		if scheme == "https" {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	raw, errDial := dialer.DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, proxyPort))
	if errDial != nil {
		return nil, errDial
	}
	conn := raw
	if scheme == "https" {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName: proxyHost,
			MinVersion: tls.VersionTLS12,
		})
		if errHandshake := tlsConn.HandshakeContext(ctx); errHandshake != nil {
			_ = raw.Close()
			return nil, errHandshake
		}
		conn = tlsConn
	}
	var request strings.Builder
	request.WriteString("CONNECT " + target + " HTTP/1.1\r\n")
	request.WriteString("Host: " + target + "\r\n")
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		secret, _ := proxyURL.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + secret))
		request.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	request.WriteString("\r\n")
	if _, errWrite := io.WriteString(conn, request.String()); errWrite != nil {
		_ = conn.Close()
		return nil, errWrite
	}
	reader := bufio.NewReader(conn)
	statusLine, errStatus := reader.ReadString('\n')
	if errStatus != nil {
		_ = conn.Close()
		return nil, errStatus
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || fields[1] != "200" {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, errHeader := reader.ReadString('\n')
		if errHeader != nil {
			_ = conn.Close()
			return nil, errHeader
		}
		if line == "\r\n" {
			break
		}
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (s *oauthSession) client(follow bool) *http.Client {
	timeout := time.Duration(s.config.RequestTimeout) * time.Second
	if timeout < 5*time.Second {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Transport: s.transport,
		Jar:       s.jar,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if isCodexCallback(req.URL) {
				return http.ErrUseLastResponse
			}
			if !follow {
				return http.ErrUseLastResponse
			}
			if len(via) >= 12 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
}

func (s *oauthSession) do(ctx context.Context, method, target string, headers map[string]string, body []byte, follow bool) (*httpResponse, error) {
	request, errRequest := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if errRequest != nil {
		return nil, errRequest
	}
	applyHeaders(request.Header, s.config, headers)
	resp, errDo := s.client(follow).Do(request)
	if errDo != nil {
		return nil, errDo
	}
	defer resp.Body.Close()
	raw, errRead := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if errRead != nil {
		return nil, errRead
	}
	return &httpResponse{
		StatusCode: resp.StatusCode,
		Header:     resp.Header.Clone(),
		Body:       raw,
		URL:        resp.Request.URL.String(),
	}, nil
}

func applyHeaders(dst http.Header, config Config, extra map[string]string) {
	dst.Set("User-Agent", firstNonEmpty(config.UserAgent, defaultConfig().UserAgent))
	language := firstNonEmpty(config.Locale, "en-US")
	dst.Set("Accept-Language", language+","+strings.Split(language, "-")[0]+";q=0.9,en;q=0.8")
	dst.Set("sec-ch-ua", `"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"`)
	dst.Set("sec-ch-ua-mobile", "?0")
	dst.Set("sec-ch-ua-platform", `"macOS"`)
	dst.Set("Priority", "u=1, i")
	for key, value := range extra {
		dst.Set(key, value)
	}
}

func (s *oauthSession) cookieHeader() string {
	domains := []string{"auth.openai.com", "chatgpt.com", "sentinel.openai.com"}
	pairs := []string{}
	seen := map[string]bool{}
	for _, domain := range domains {
		urlValue := &url.URL{Scheme: "https", Host: domain, Path: "/"}
		for _, cookie := range s.jar.Cookies(urlValue) {
			if cookie == nil || cookie.Name == "" || seen[cookie.Name+"="+cookie.Value] {
				continue
			}
			seen[cookie.Name+"="+cookie.Value] = true
			pairs = append(pairs, cookie.Name+"="+cookie.Value)
		}
	}
	if len(pairs) == 0 {
		return "oai-did=" + s.deviceID
	}
	return strings.Join(pairs, "; ")
}

func (s *oauthSession) cookie(name string) string {
	value := ""
	for _, domain := range []string{"auth.openai.com", "chatgpt.com"} {
		urlValue := &url.URL{Scheme: "https", Host: domain, Path: "/"}
		for _, cookie := range s.jar.Cookies(urlValue) {
			if cookie.Name == name {
				value = cookie.Value
			}
		}
	}
	return value
}

func isCodexCallback(value *url.URL) bool {
	if value == nil {
		return false
	}
	host := strings.ToLower(value.Hostname())
	return (host == "localhost" || host == "127.0.0.1") && value.Port() == "1455" && value.Path == "/auth/callback"
}

func randomUUID() string {
	raw := make([]byte, 16)
	if _, errRead := io.ReadFull(rand.Reader, raw); errRead != nil {
		return randomHex(16)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}
