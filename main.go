package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);

static const cliproxy_host_api* stored_host;

static void store_host_api(const cliproxy_host_api* host) {
	stored_host = host;
}

static int call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (stored_host == NULL || stored_host->call == NULL) {
		return 1;
	}
	return stored_host->call(stored_host->host_ctx, method, request, request_len, response);
}

static void free_host_buffer(void* ptr, size_t len) {
	if (stored_host != NULL && stored_host->free_buffer != NULL && ptr != NULL) {
		stored_host->free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"embed"
	"encoding/json"
	"net/http"
	"sync"
	"unsafe"

	"github.com/yourname/cpa-auto-sms/internal/autosms"
)

const (
	abiVersion    uint32 = 1
	schemaVersion uint32 = 6
	pluginID             = "cpa-auto-sms"
)

type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *envelopeError  `json:"error,omitempty"`
}

type envelopeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type lifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
}

type registration struct {
	SchemaVersion uint32                   `json:"schema_version"`
	Metadata      autosms.Metadata         `json:"metadata"`
	Capabilities  registrationCapabilities `json:"capabilities"`
}

type registrationCapabilities struct {
	ManagementAPI bool `json:"management_api"`
}

type managementRegistration struct {
	Resources []autosms.ResourceRoute   `json:"resources,omitempty"`
	Routes    []autosms.ManagementRoute `json:"routes,omitempty"`
}

var (
	managerOnce sync.Once
	manager     *autosms.Manager
	configMu    sync.Mutex
	configYAML  []byte
)

//go:embed assets/sentinel/sdk.js assets/sentinel/sentinel-runner.js
var sentinelFS embed.FS

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	C.store_host_api(host)
	plugin.abi_version = C.uint32_t(abiVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeResponse(response, errorEnvelope("invalid_method", "method is required"))
		return 1
	}
	var requestBytes []byte
	if request != nil && requestLen > 0 {
		requestBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	raw, errHandle := handleMethod(C.GoString(method), requestBytes)
	if errHandle != nil {
		writeResponse(response, errorEnvelope("plugin_error", errHandle.Error()))
		return 1
	}
	writeResponse(response, raw)
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, len C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
	_ = len
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	managerOnce.Do(func() {})
	if manager != nil {
		manager.Shutdown()
	}
}

func handleMethod(method string, request []byte) ([]byte, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		rememberPluginConfig(request)
		if method == "plugin.reconfigure" {
			var req lifecycleRequest
			if json.Unmarshal(request, &req) == nil {
				getManager().Reconfigure(req.ConfigYAML)
			}
		} else {
			getManager()
		}
		return okEnvelope(pluginRegistration())
	case "plugin.quiesce":
		getManager().Quiesce()
		return okEnvelope(map[string]any{})
	case "plugin.shutdown":
		getManager().Shutdown()
		return okEnvelope(map[string]any{})
	case "management.register":
		return okEnvelope(managementRegistration{
			Resources: []autosms.ResourceRoute{{
				Path:        "/dashboard",
				Menu:        "CPA Auto SMS",
				Description: "配置接码 API、导入账号并单线程验证 Codex OAuth。",
			}},
			Routes: []autosms.ManagementRoute{
				{Method: "GET", Path: "/plugins/" + pluginID + "/status", Description: "插件状态与账号列表"},
				{Method: "POST", Path: "/plugins/" + pluginID + "/config", Description: "保存插件与接码配置"},
				{Method: "POST", Path: "/plugins/" + pluginID + "/import", Description: "导入 email|password|TOTP"},
				{Method: "POST", Path: "/plugins/" + pluginID + "/action", Description: "启动、停止、重试或删除账号"},
			},
		})
	case "management.handle":
		return handleManagement(request)
	default:
		return errorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

func pluginRegistration() registration {
	return registration{
		SchemaVersion: schemaVersion,
		Metadata: autosms.Metadata{
			Name:             "CPA Auto SMS",
			Version:          "0.1.0",
			Author:           "CPA Auto SMS contributors",
			GitHubRepository: "https://github.com/yourname/cpa-auto-sms",
			Logo:             "",
			ConfigFields: []autosms.ConfigField{
				{Name: "home", Type: "string", Description: "插件状态目录；默认使用系统应用数据目录下的 cpa-auto-sms"},
				{Name: "auto_start", Type: "boolean", Default: true, Description: "加载后自动启动单线程队列"},
			},
		},
		Capabilities: registrationCapabilities{ManagementAPI: true},
	}
}

func handleManagement(request []byte) ([]byte, error) {
	var req autosms.ManagementRequest
	if len(request) > 0 {
		if errUnmarshal := json.Unmarshal(request, &req); errUnmarshal != nil {
			return nil, errUnmarshal
		}
	}
	status, headers, body := getManager().Handle(req)
	if headers == nil {
		headers = http.Header{}
	}
	headers.Set("Cache-Control", "no-store")
	headers.Set("X-Content-Type-Options", "nosniff")
	if headers.Get("Content-Type") == "" {
		headers.Set("Content-Type", "application/json; charset=utf-8")
	}
	return okEnvelope(autosms.ManagementResponse{
		StatusCode: status,
		Headers:    headers,
		Body:       body,
	})
}

type hostBridge struct{}

func (hostBridge) SaveAuth(name string, raw []byte) (string, error) {
	payload, errMarshal := json.Marshal(map[string]any{
		"name": name,
		"json": json.RawMessage(raw),
	})
	if errMarshal != nil {
		return "", errMarshal
	}
	result, errCall := callHost("host.auth.save", payload)
	if errCall != nil {
		return "", errCall
	}
	var resp struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if errUnmarshal := json.Unmarshal(result, &resp); errUnmarshal != nil {
		return "", errUnmarshal
	}
	return resp.Path, nil
}

func (hostBridge) Log(level, message string) {
	payload, _ := json.Marshal(map[string]string{"level": level, "message": message})
	_, _ = callHost("host.log", payload)
}

func getManager() *autosms.Manager {
	managerOnce.Do(func() {
		assets := map[string][]byte{}
		for _, name := range []string{"sdk.js", "sentinel-runner.js"} {
			data, errRead := sentinelFS.ReadFile("assets/sentinel/" + name)
			if errRead == nil {
				assets[name] = data
			}
		}
		options := autosms.OptionsFromConfigYAML(storedPluginConfig())
		options.SentinelAssets = assets
		manager = autosms.NewManager(hostBridge{}, options)
	})
	return manager
}

func rememberPluginConfig(request []byte) {
	var req lifecycleRequest
	if json.Unmarshal(request, &req) != nil {
		return
	}
	configMu.Lock()
	configYAML = append(configYAML[:0], req.ConfigYAML...)
	configMu.Unlock()
}

func storedPluginConfig() []byte {
	configMu.Lock()
	defer configMu.Unlock()
	return append([]byte(nil), configYAML...)
}

func callHost(method string, payload []byte) (json.RawMessage, error) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	var response C.cliproxy_buffer
	var reqPtr *C.uint8_t
	if len(payload) > 0 {
		cbuf := C.CBytes(payload)
		if cbuf == nil {
			return nil, &autosms.Error{Code: "alloc_failed", Message: "allocate host request"}
		}
		defer C.free(cbuf)
		reqPtr = (*C.uint8_t)(cbuf)
	}
	callCode := C.call_host_api(cMethod, reqPtr, C.size_t(len(payload)), &response)
	var rawResponse []byte
	if response.ptr != nil && response.len > 0 {
		rawResponse = C.GoBytes(response.ptr, C.int(response.len))
	}
	if response.ptr != nil {
		C.free_host_buffer(response.ptr, response.len)
	}
	if len(rawResponse) == 0 {
		return nil, &autosms.Error{
			Code:    "host_no_response",
			Message: "host callback returned no response: " + method,
		}
	}
	var env envelope
	if errUnmarshal := json.Unmarshal(rawResponse, &env); errUnmarshal != nil {
		return nil, errUnmarshal
	}
	if !env.OK {
		if env.Error != nil {
			return nil, &autosms.Error{Code: env.Error.Code, Message: env.Error.Message}
		}
		return nil, &autosms.Error{Code: "host_error", Message: method + " failed"}
	}
	if callCode != 0 {
		return nil, &autosms.Error{Code: "host_error", Message: method + " returned non-zero"}
	}
	return append(json.RawMessage(nil), env.Result...), nil
}

func okEnvelope(v any) ([]byte, error) {
	raw, errMarshal := json.Marshal(v)
	if errMarshal != nil {
		return nil, errMarshal
	}
	return json.Marshal(envelope{OK: true, Result: raw})
}

func errorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(envelope{OK: false, Error: &envelopeError{Code: code, Message: message}})
	return raw
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}
