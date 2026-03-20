CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE

# PCAP has a hard time being found on NixOS
# We need to manually find the .pc file and extract the include and lib paths from it
PCAP_PC := $(shell find /nix/store -name libpcap.pc 2>/dev/null | head -n1)
PCAP_PCDIR := $(dir $(PCAP_PC))

CFLAGS += $(shell pkg-config --cflags libpcap 2>/dev/null || PKG_CONFIG_PATH=$(PCAP_PCDIR) pkg-config --cflags libpcap 2>/dev/null)
LDFLAGS += $(shell pkg-config --libs libpcap 2>/dev/null || PKG_CONFIG_PATH=$(PCAP_PCDIR) pkg-config --libs libpcap 2>/dev/null)

EXECUTABLE = ipk-L4-scan

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)

VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/

SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

VALGRIND_FLAGS = --leak-check=full --show-leak-kinds=all --track-origins=yes --errors-for-leak-kinds=all --error-exitcode=1
VALGRIND_ARGS ?= -i lo -t 80 127.0.0.1

.PHONY: all clean test valgrind NixDevShellName

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDFLAGS)
	chmod +x $(EXECUTABLE)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

NixDevShellName:
	@echo "c"

clean:
	rm -f $(EXECUTABLE) src/*.o

test: $(EXECUTABLE)
	sudo python3 test_scanner.py -v

valgrind: $(EXECUTABLE)
	sudo valgrind $(VALGRIND_FLAGS) ./$(EXECUTABLE) $(VALGRIND_ARGS)

sync:
	scp -r -P $(VM_PORT) $(SSH_OPTS) Makefile src/ $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset