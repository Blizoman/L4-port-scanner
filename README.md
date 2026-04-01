# IPK Project 1 - OMEGA: L4 Scanner

**Author:** Andrej Bližnák (xblizna00)  
**Date:** March 2026-03-21

## 1. Project Overview
`ipk-L4-scan` is a CLI L4 port scanner written in C17. It scans TCP and UDP ports for a given host (hostname or IPv4/IPv6 address) on a selected network interface. If a hostname resolves to multiple DNS answers, it scans all returned IP addresses.

The output written to `stdout` has the format:

```text
IP PORT PROTOCOL STATE
```

where state is `open`, `closed`, or `filtered` (according to the assignment).

## 2. Build and Run

### 2.1 Required Environment
This project is intended for the reference `x86_64-linux` environment with the Nix devShell.

The Makefile provides the required target:

```bash
make NixDevShellName
```

This target prints exactly:

```text
c
```

### 2.2 Build

```bash
make clean
make
```

This produces the `ipk-L4-scan` binary in the project root.

### 2.3 Running the Program
The scanner uses raw sockets and packet capture through pcap, so it should be run with superuser privileges.

```bash
sudo ./ipk-L4-scan -i lo -t 22 localhost
```

## 3. VM Workflow (run/sync)

Used workflow:

1. Start the VM in the first terminal:

```bash
make run-vm
```

2. Upload the project to the VM from a second terminal:

```bash
make sync
```

3. Inside the VM:

```bash
cd /home/student
make clean && make
sudo make test
```

Optional:

```bash
sudo make valgrind
```

Note: in the reference Nix environment used during testing, `valgrind` was not available by default, so `make valgrind` can fail with `command not found`.

## 4. Program Usage

### 4.1 Synopsis

```bash
./ipk-L4-scan -i INTERFACE [-u PORTS] [-t PORTS] HOST [-w TIMEOUT] [-h | --help]
./ipk-L4-scan -i
./ipk-L4-scan -h
./ipk-L4-scan --help
```

### 4.2 Arguments
- `-h`, `--help`: prints help to `stdout` and exits with code 0.
- `-i INTERFACE`: interface used for scanning (e.g., `eth0`, `lo`).
- `-i` without a value (and without other arguments): prints active interfaces to `stdout` and exits with code 0.
- `-t PORTS`: TCP ports (`22`, `1-65535`, `22,23,24`).
- `-u PORTS`: UDP ports (`53`, `53,67`, `1-65535`).
- `-w TIMEOUT`: timeout in milliseconds, default is `1000`.
- `HOST`: hostname or IPv4/IPv6 address.

Arguments can be provided in any order.

### 4.3 Examples

```bash
sudo ./ipk-L4-scan -i lo -t 21,22,143 -u 53,67 localhost
sudo ./ipk-L4-scan -i eth0 -w 1000 -t 80,443,8080 www.vutbr.cz
sudo ./ipk-L4-scan -i eth0 -u 53 2001:67c:1220:809::93e5:917
```

## 5. Implemented Features and Behavior

### 5.1 TCP SYN scan
- Only SYN packets are sent (without completing the 3-way handshake).
- `SYN+ACK` -> `open`
- `RST` -> `closed`
- no response after timeout -> second attempt, then `filtered`

### 5.2 UDP scan
- UDP packet is sent.
- ICMP `Destination Unreachable / Port Unreachable` (type 3 code 3, or ICMPv6 equivalent) -> `closed`
- other cases (no response) -> `open` (as required by assignment)

### 5.3 DNS and Multiple Addresses
- Hostnames are resolved with `getaddrinfo`.
- If multiple answers are returned, all IPv4/IPv6 addresses are scanned.

### 5.4 Signals and Termination
- The scanner handles `SIGINT` and `SIGTERM` and terminates scanning gracefully.

### 5.5 Output Format
Each output line on `stdout` has exactly:

```text
<ip> <port> <tcp|udp> <open|closed|filtered>
```

Line order is not fixed.

## 6. Important Implementation Decisions

1. **Raw sockets + libpcap:** packets are sent via socket API and responses are captured with `libpcap`.
2. **Module separation:** argument parsing, network utils, sniffer callback, TCP builder, UDP builder, and scanner core are split into separate files.
3. **Timeout logic:** response waiting is non-blocking (`pcap_setnonblock`) with polling interval, allowing signal interruption.
4. **Meaningful exit codes:** non-zero return codes on errors and zero on success, using `sysexits.h`.

## 7. Testing

The project includes custom automated C tests using `greatest.h`.
*(Note: The boilerplate C code for the test suite was generated with the assistance of AI based on my custom testing scenarios. See Section 9 for details).*

Framework selection:
- For C, assignment guidelines recommend using an idiomatic/native testing framework.
- `greatest.h` was selected because I already used it in a previous semester project (IFJcode25), where it proved reliable and easy to maintain.
- Tests are still executed uniformly through Makefile via `make test` as required.

Current test set contains **65 tests** split into:
- unit tests (port parser, argument parser, checksum, `get_interface_ip`)
- integration tests (CLI behavior, output format, scan scenarios)

Run tests with:

```bash
make test
```

or, typically in VM / for scan tests:

```bash
sudo make test
```

### 7.1 What Was Tested
- valid and invalid CLI arguments
- port parsing (`single`, `comma list`, `range`)
- checksum calculation (edge cases)
- interface IP resolution
- integration scenarios for help, interface listing, TCP/UDP scan, and output format

### 7.2 Why It Was Tested
- to cover mandatory assignment scenarios
- to ensure compatibility with automated evaluation
- to detect edge-case issues (invalid input, timeouts, permissions)

### 7.3 How It Was Tested
- `greatest` test binary is built and run via `make test`.
- Unit tests run with `make test`.
- Integration scan tests require elevated privileges, therefore the full suite is run with `sudo make test`.
- Integration tests run `./ipk-L4-scan` as a separate process and verify exit codes and output.

### 7.4 Testing Environment
- reference VM (`x86_64-linux`)
- Nix devShell `c`
- loopback interface `lo`
- superuser privileges (`sudo`) for scan tests
- FIT VPN connectivity
- host system: WSL2 Ubuntu on Windows (project development and VM interaction)

### 7.5 Inputs, Expected Outputs, and Actual Outputs
Example:

```bash
sudo ./ipk-L4-scan -i lo -t 21,22 -u 21,22 localhost
```

Expected:

```text
127.0.0.1 21 tcp closed
127.0.0.1 22 tcp open
127.0.0.1 21 udp closed
127.0.0.1 22 udp closed
```

Actual output during testing matched the expected output (line order may differ).

## 8. Known Limitations

1. The scanner requires privileged execution for raw sockets/pcap capture (without `sudo`, scan tests may fail on permissions).
2. Combined port specification forms like `-t 22,25-30,35` are not a priority implementation target (assignment does not explicitly require them).
3. UDP `open` state is inferred from absence of ICMP unreachable, which is standard UDP scan behavior.
4. The project was tested in the reference Linux VM setup; behavior on other operating systems was not validated.
5. Makefile contains fallback logic for locating `libpcap` in Nix store paths, because library paths are not always stable across VM sessions.

## 9. References & Acknowledgments

**Bibliography & Sources:**
- https://man7.org/linux/man-pages/man3/sysexits.h.3head.html
- https://nmap.org/book/synscan.html
- https://tldp.org/LDP/abs/html/exitcodes.html
- BRADEN, R., BORMAN, D. and PARTRIDGE, C., 1988. RFC 1071: Computing the Internet Checksum. Online. Request for Comments. Internet Engineering Task Force. [Accessed 21 March 2026].
- https://beej.us/guide/bgnet/
- https://www.tcpdump.org/pcap.html
- https://github.com/silentbicycle/greatest

**AI Usage Disclosure:**
In accordance with academic integrity guidelines, I acknowledge the use of the **Gemini 3.1 Pro** AI model during the development of this project. 

Please note that I`v used my personal account rather than the provided AI instance. I began working on the project immediately upon its release—prior to the faculty bot's availability—and chose to continue there to preserve the established context, custom instructions (Gems), and conversation history.

- **Tutoring:** Gemini was utilized as an interactive learning tool to help me understand complex networking concepts (e.g., raw sockets, packet crafting, and pcap capture).
- **Testing:** While the testing scenarios, edge-cases, and overall logic were entirely designed by me, the AI was used to generate the boilerplate C code for the `greatest.h` test functions, which I subsequently reviewed, modified, and integrated into the project.
- **Proofreading & Style:** The AI assisted in reviewing and refining the English grammar, stylistic phrasing, and Markdown formatting of the project documentation (`README.md` and `CHANGELOG.md`) to ensure a professional academic tone. The core technical content, engineering decisions, and explanations remain entirely my own original work.