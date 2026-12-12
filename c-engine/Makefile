CC ?= cc
PKG_CONFIG ?= pkg-config

CFLAGS = -O2 -Wall -Wextra -Werror -std=c11 -pthread
CFLAGS += $(shell $(PKG_CONFIG) --cflags libnetfilter_queue libmnl)
LDLIBS += $(shell $(PKG_CONFIG) --libs libnetfilter_queue libmnl) -pthread

BIN := ../bin/ravelin-engine
TEST_BIN := ../bin/ravelin-rules-test
OBJS := main.o rules.o

.PHONY: all clean test deps-fedora deps-debian deps-arch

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
	$(CC) -O2 -Wall -Wextra -Werror -std=c11 -o $@ rules_test.c rules.o

test: $(TEST_BIN)
	$(TEST_BIN)

clean:
	rm -f $(OBJS) $(BIN) $(TEST_BIN)

deps-fedora:
	@echo "sudo dnf install libnetfilter_queue-devel libnfnetlink-devel libmnl-devel"

deps-debian:
	@echo "sudo apt install libnetfilter-queue-dev libnfnetlink-dev libmnl-dev"

deps-arch:
	@echo "sudo pacman -S libnetfilter_queue libnfnetlink libmnl"
