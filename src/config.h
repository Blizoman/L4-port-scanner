/**
 * @file        config.h/.c
 * @brief       Configuration structure for the IPK L4 Scanner
 * @author      Andrej Bližnák (xblizna00)
 * @date        2026
 * @details     Defines the Config structure used to store parsed command-line
 * arguments. It holds all essential parameters for the scanning part,
 * including the target host, network interface, selected TCP/UDP ports,
 * and timeout settings.
 */

#ifndef CONFIG_H
#define CONFIG_H

#include "common.h"

// --- CONFIG STRUCTURE ---

/**
 * @struct Config
 * @brief Holds the global configuration for the scanner execution.
 */
struct Config
{
    char *interface;                    // Entered network interface to scan ("eth0", "lo")
    uint16_t tcp_ports[MAX_PORT_COUNT]; // Array of parsed TCP ports to be scanned
    size_t tcp_cnt;                     // Number of TCP ports stored in the array
    uint16_t udp_ports[MAX_PORT_COUNT]; // Array of parsed UDP ports to be scanned
    size_t udp_cnt;                     // Number of UDP ports stored in the array
    int timeout_ms;                     // Maximum time to wait for a packet response
    char *host;                         // Target hostname, IPv4, or IPv6 address
};

#endif