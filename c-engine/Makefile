CC ?= cc
FUZZ_CC ?= clang
PKG_CONFIG ?= pkg-config
ENABLE_PCRE2 ?= $(shell $(PKG_CONFIG) --exists libpcre2-8 2>/dev/null && echo 1 || echo 0)

CFLAGS = -O2 -Wall -Wextra -Werror -std=c11 -pthread
CFLAGS += $(shell $(PKG_CONFIG) --cflags libnetfilter_queue libmnl)
LDLIBS += $(shell $(PKG_CONFIG) --libs libnetfilter_queue libmnl) -pthread
TEST_CFLAGS = -O2 -Wall -Wextra -Werror -std=c11
TEST_LDLIBS =
FUZZ_CFLAGS = -O1 -g -Wall -Wextra -Werror -std=c11 -fsanitize=fuzzer,address,undefined
FUZZ_LDLIBS =

ifeq ($(ENABLE_PCRE2),1)
PCRE2_CFLAGS := $(shell $(PKG_CONFIG) --cflags libpcre2-8)
PCRE2_LIBS := $(shell $(PKG_CONFIG) --libs libpcre2-8)
CFLAGS += -DRAVELIN_ENABLE_PCRE2=1 $(PCRE2_CFLAGS)
LDLIBS += $(PCRE2_LIBS)
TEST_CFLAGS += -DRAVELIN_ENABLE_PCRE2=1 $(PCRE2_CFLAGS)
TEST_LDLIBS += $(PCRE2_LIBS)
FUZZ_CFLAGS += -DRAVELIN_ENABLE_PCRE2=1 $(PCRE2_CFLAGS)
FUZZ_LDLIBS += $(PCRE2_LIBS)
endif

BIN := ../bin/ravelin-engine
TEST_BIN := ../bin/ravelin-rules-test
FUZZ_BIN := ../bin/ravelin-fuzz
OBJS := main.o rules.o

.PHONY: all clean test fuzz fuzz-smoke deps-fedora deps-debian deps-arch

all: $(BIN)

$(BIN): $(OBJS) | ../bin
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

../bin:
	mkdir -p ../bin

main.o: main.c rules.h
	$(CC) $(CFLAGS) -c -o $@ main.c

rules.o: rules.c rules.h jsmn.h
	$(CC) $(CFLAGS) -c -o $@ rules.c

$(TEST_BIN): rules_test.c rules.o | ../bin
	$(CC) $(TEST_CFLAGS) -o $@ rules_test.c rules.o $(TEST_LDLIBS)

test: $(TEST_BIN)
	$(TEST_BIN)

$(FUZZ_BIN): fuzz_rules.c rules.c rules.h jsmn.h | ../bin
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ fuzz_rules.c rules.c $(FUZZ_LDLIBS)

fuzz: $(FUZZ_BIN)

fuzz-smoke: $(FUZZ_BIN)
	@tmpdir=$$(mktemp -d); \
	cp fuzz_corpus/* "$$tmpdir/"; \
	$(FUZZ_BIN) "$$tmpdir" -runs=2000; \
	rc=$$?; rm -rf "$$tmpdir"; exit $$rc

clean:
	rm -f $(OBJS) $(BIN) $(TEST_BIN) $(FUZZ_BIN)

deps-fedora:
	@echo "sudo dnf install libnetfilter_queue-devel libnfnetlink-devel libmnl-devel"

deps-debian:
	@echo "sudo apt install libnetfilter-queue-dev libnfnetlink-dev libmnl-dev"

deps-arch:
	@echo "sudo pacman -S libnetfilter_queue libnfnetlink libmnl"
