CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L
LDLIBS = -lpcap

EXECUTABLE = ipk-L4-scan

.PHONY: all clean test NixDevShellName

all: $(EXECUTABLE)

$(EXECUTABLE): src/main.c
	$(CC) $(CFLAGS) src/main.c -o $(EXECUTABLE) $(LDLIBS)

NixDevShellName:
	@echo "c"

clean:
	rm -f $(EXECUTABLE)

test:
	@echo "No tests yet"