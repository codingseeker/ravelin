
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
LDFLAGS ?=

GO      ?= go
GOFLAGS ?=

C_SRCS  := $(wildcard c-engine/*.c)
GO_SRCS := $(wildcard cmd/ravelin/*.go internal/orchestrator/*.go internal/api/*.go)

.PHONY: all c go clean

all: c go

c:
	$(MAKE) -C c-engine

go:
	@if [ -z '$(GO_SRCS)' ]; then \
		echo "error: no Go sources found in cmd/ravelin/ or internal/"; \
		echo "       Go daemon sources are added in a later prompt."; \
		exit 1; \
	fi
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -buildvcs=false $(GOFLAGS) -o bin/ravelin-daemon ./cmd/ravelinCGO_ENABLED=0 $(GO) build -buildvcs=false $(GOFLAGS) -o bin/ravelin-daemon ./cmd/ravelin

clean:
	rm -rf bin
