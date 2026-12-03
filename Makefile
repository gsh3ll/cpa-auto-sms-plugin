PLUGIN_ID := cpa-auto-sms
DIST := dist

UNAME_S := $(shell uname -s | tr '[:upper:]' '[:lower:]')
UNAME_M := $(shell uname -m)
ARCH := $(UNAME_M)

ifeq ($(UNAME_M),x86_64)
ARCH := amd64
endif
ifeq ($(UNAME_M),aarch64)
ARCH := arm64
endif

ifeq ($(UNAME_S),darwin)
EXT := .dylib
OS_NAME := darwin
endif
ifeq ($(UNAME_S),linux)
EXT := .so
OS_NAME := linux
endif
ifeq ($(OS),Windows_NT)
EXT := .dll
OS_NAME := windows
endif
EXT ?= .so
OS_NAME ?= $(UNAME_S)

.PHONY: all build test vet fmt install clean build-linux

all: test build

build:
	mkdir -p $(DIST)
	CGO_ENABLED=1 go build -trimpath -buildmode=c-shared -o $(DIST)/$(PLUGIN_ID)$(EXT) .

test:
	CGO_ENABLED=0 go test ./internal/autosms

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

install: build
	@test -n "$(PLUGIN_DIR)" || (echo "usage: make install PLUGIN_DIR=/path/to/cpa/plugins" >&2; exit 1)
	mkdir -p "$(PLUGIN_DIR)/$(OS_NAME)/$(ARCH)"
	cp "$(DIST)/$(PLUGIN_ID)$(EXT)" "$(PLUGIN_DIR)/$(OS_NAME)/$(ARCH)/"

build-linux:
	mkdir -p $(DIST)
	docker run --rm --platform linux/amd64 \
		-v "$(CURDIR):/src" -w /src \
		-e CGO_ENABLED=1 -e GOOS=linux -e GOARCH=amd64 \
		golang:1.22-bookworm \
		go build -trimpath -buildmode=c-shared \
		-o $(DIST)/$(PLUGIN_ID)-linux-amd64.so .

clean:
	rm -f "$(DIST)/$(PLUGIN_ID)$(EXT)" "$(DIST)/$(PLUGIN_ID).h"
