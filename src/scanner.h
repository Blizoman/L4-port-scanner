/**
 * @file        scanner.h/.c
 * @brief       Core scanning logic for IPK L4 Scanner
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     Handles packet dispatching, timeout management, and iterating
 * through the target ports and IP addresses.
 */

#ifndef SCANNER_H
#define SCANNER_H

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "common.h"
#include "config.h"
#include "net_utils.h"
#include "sniffer.h"
#include "tcp.h"
#include "udp.h"

// Global flag to stop the scanner when the user press Ctrl+C
extern volatile sig_atomic_t stop_scanner;

// Pointer to our pcap session, needed to break the loop from the signal handler
extern pcap_t *pcap_ptr;

// --- SCANNER FUNCTIONS ---

/**
 * The main engine of the scanner.
 * Resolves the hostname, sets up raw sockets and pcap, and loops through
 * all target ports to send packets.
 * @param cfg Pointer to our CONFIG structure.
 * @return 0 if OK, or an error code if something fails.
 */
int run_scanner(struct Config *cfg);

/**
 * Waits for an answer from a specific port.
 * Uses pcap to catch packets and checks if they match with ours.
 * Stops waiting and returns FILTERED when the config timeout runs out.
 * @param handle Our active "pcap listening session".
 * @param port The target port we wait for an answer from.
 * @param protocol IPPROTO_TCP or IPPROTO_UDP.
 * @param timeout_ms How long to wait in milliseconds.
 * @param datalink Link type (Ethernet, VPN, ...) to skip headers correctly.
 * @param src_port The source port used to send the packet.
 * @return State of the port (STATE_OPEN, STATE_CLOSED, or STATE_FILTERED).
 */
int wait_for_port_response(pcap_t *handle, int port, int protocol, int timeout_ms, int datalink,
                           uint16_t src_port);

/**
 * Catches signals like SIGINT (Ctrl+C) and stops the scanner safely
 * without memory leaks or crashing.
 * * @param signal The received signal number.
 */
void handle_signal(int signal);

#endif