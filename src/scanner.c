#define _POSIX_C_SOURCE 200112L // vymazat neskor (kvoli VSc chybam inak je v MF)
#include "scanner.h"

int run_scanner(struct Config *cfg){
    struct addrinfo *result, hints, *rider;
    int status;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_RAW;

    if ((status = getaddrinfo(cfg->host, NULL, &hints, &result)) != 0) {
        return 6; // ERROR
    }

    for (rider = result; rider != NULL; rider = rider->ai_next) {
        char ip_str[INET6_ADDRSTRLEN]; // IPV6 ma max lenght 45 znakov
        if (rider->ai_family == AF_INET){
            struct sockaddr_in *ipv4 = (struct sockaddr_in *)rider->ai_addr;
            inet_ntop(AF_INET, &(ipv4->sin_addr), ip_str, sizeof(ip_str));
        }
        else if (rider->ai_family == AF_INET6){
            struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)rider->ai_addr;
            inet_ntop(AF_INET6, &(ipv6->sin6_addr), ip_str, sizeof(ip_str));
        }

        for (int i = 0; i < cfg->tcp_cnt; i++){
            printf("%s %d tcp ...\n", ip_str, cfg->tcp_ports[i]);
        }

        for (int i = 0; i < cfg->udp_cnt; i++){
            printf("%s %d udp ...\n", ip_str, cfg->udp_ports[i]);
        }
    }

    freeaddrinfo(result);
    return 0;
}