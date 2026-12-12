
C      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
LDFLAGS ?=

GO      ?= go
GOFLAGS ?=

C_SRCS  := $(wildcard c-engine/*.c)
GO_SRCS := $(wildcard cmd/ravelin/*.go internal/*/*.go)

.PHONY: all c go test clean

all: c go

c:
	$(MAKE) -C c-engine

test:
	$(MAKE) -C c-engine test
	$(GO) test ./...
	python3 -m unittest discover -s tests -v

go:
	@if [ -z '$(GO_SRCS)' ]; then \
		echo "error: no Go sources found in cmd/ravelin/ or internal/"; \
		echo "       Go daemon sources are added in a later prompt."; \
		exit 1; \
	fi
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -buildvcs=false -o bin/ravelin-daemon ./cmd/ravelin

clean:
	$(MAKE) -C c-engine clean
	rm -rf bin
