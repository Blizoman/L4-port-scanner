#ifndef CONFIG_H
#define CONFIG_H

#include <stdbool.h>

struct Config {
    char *interface;
    int tcp_ports[65536];
    int tcp_cnt;
    int udp_ports[65536];
    int udp_cnt;
    int timeout_ms;
    char *host;
    
};

#endif