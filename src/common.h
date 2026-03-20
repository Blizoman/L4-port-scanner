/**
 * @file        common.h
 * @brief       Global constants and standard library includes
 * @author      Andrej Bližnák (xblizna00)
 * @date        20.3.2026
 * @details     Defines project-wide macros, network protocol constants,
 * port limits, and includes frequently used standard C libraries to
 * prevent repetitive inclusions across different modules.
 */

#ifndef COMMON_H
#define COMMON_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>

// --- PORT STATES ---
#define STATE_OPEN 0
#define STATE_CLOSED 1
#define STATE_FILTERED 2

// --- PORT LIMITS ---
#define MIN_PORT 1
#define MAX_PORT 65535
#define MAX_PORT_COUNT 65536
#define STRTOL_BASE 10

// --- NETWORK & PROTOCOL ---
#define DEFAULT_TIMEOUT 1000
#define IP_DEFAULT_TTL 64
#define TCP_DEFAULT_WINDOW 5840
#define TCP_ATTEMPTS 2
#define IPV6_HEADER_LEN 40

// --- ETHERNET TYPE ID ---
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD

// --- SCANNER & PCAP ---
#define SRC_PORT_BASE 40000
#define SRC_PORT_SPAN 20000
#define POLL_SLEEP_US 1000
#define PCAP_FILTER_MAX_LEN 256

#endif