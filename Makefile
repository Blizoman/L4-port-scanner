CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE

EXECUTABLE = ipk-L4-scan
TEST_BIN = tests/test_main

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)

PCAP_CFLAGS := $(shell pkg-config --cflags libpcap 2>/dev/null)
PCAP_LIBS := $(shell pkg-config --libs libpcap 2>/dev/null)

ifeq ($(strip $(PCAP_CFLAGS)$(PCAP_LIBS)),)
PCAP_PCDIR := $(shell find /nix/store -name libpcap.pc 2>/dev/null | head -n1 | xargs -r dirname)
PCAP_CFLAGS := $(shell PKG_CONFIG_PATH=$(PCAP_PCDIR) pkg-config --cflags libpcap 2>/dev/null)
PCAP_LIBS := $(shell PKG_CONFIG_PATH=$(PCAP_PCDIR) pkg-config --libs libpcap 2>/dev/null)
endif

CFLAGS += $(PCAP_CFLAGS)
LDFLAGS += $(PCAP_LIBS)

VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/
SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

VALGRIND_FLAGS = --leak-check=full --show-leak-kinds=all --track-origins=yes --errors-for-leak-kinds=all --error-exitcode=1
VALGRIND_ARGS ?= -i lo -t 80 localhost

.PHONY: all clean test valgrind NixDevShellName sync run-vm format

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDFLAGS)
	chmod +x $(EXECUTABLE)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

NixDevShellName:
	@echo "c"

clean:
	rm -f $(EXECUTABLE) src/*.o $(TEST_BIN)

$(TEST_BIN): tests/test_main.c tests/parse_args.c tests/parse_ports.c tests/greatest.h src/parser.c src/net_utils.c
	$(CC) $(CFLAGS) -o $(TEST_BIN) tests/test_main.c src/parser.c src/net_utils.c -Itests -I./src $(LDFLAGS)

test: $(EXECUTABLE) $(TEST_BIN)
	./$(TEST_BIN) 2>/dev/null

valgrind: $(EXECUTABLE)
	valgrind $(VALGRIND_FLAGS) ./$(EXECUTABLE) $(VALGRIND_ARGS)

sync:
	scp -r -P $(VM_PORT) $(SSH_OPTS) Makefile src/ tests/ $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset

format:
	clang-format -i src/*.c src/*.h