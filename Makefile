CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200112L -D_DEFAULT_SOURCE
LDLIBS = -lpcap

EXECUTABLE = ipk-L4-scan

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)

VM_PORT = 2222
VM_USER = student
VM_HOST = localhost
VM_DEST = /home/student/

SSH_OPTS = -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null

.PHONY: all clean test NixDevShellName

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(EXECUTABLE) $(LDLIBS)
	chmod +x $(EXECUTABLE)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

NixDevShellName:
	@echo "c"

clean:
	rm -f $(EXECUTABLE) src/*.o

test: $(EXECUTABLE)
	sudo python3 test_scanner.py -v

sync:
	scp -r -P $(VM_PORT) $(SSH_OPTS) Makefile src/ $(VM_USER)@$(VM_HOST):$(VM_DEST)

run-vm:
	nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" -- --no-build --no-reset