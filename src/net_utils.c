#include "net_utils.h"

int get_interface_ip(const char *interface, int family, struct sockaddr_storage *result) {
    struct ifaddrs *interfaces, *current_if;

    if (getifaddrs(&interfaces) == -1) {
        fprintf(stderr, "Error: getifaddrs failed\n");
        return EX_OSERR;
    }

    for (current_if = interfaces; current_if != NULL; current_if = current_if->ifa_next) {

        if (current_if->ifa_addr == NULL)
            continue;

        // Zhoda s interfacom 
        if (strcmp(current_if->ifa_name, interface) != 0)
            continue;

        // IPv4 or IPv6
        if (current_if->ifa_addr->sa_family == family) {

            if (family == AF_INET) {
                struct sockaddr_in *addr = (struct sockaddr_in *)current_if->ifa_addr;
                memcpy(result, addr, sizeof(struct sockaddr_in));
            }
            else if (family == AF_INET6) {
                struct sockaddr_in6 *addr = (struct sockaddr_in6 *)current_if->ifa_addr;
                memcpy(result, addr, sizeof(struct sockaddr_in6));
            }

            freeifaddrs(interfaces);
            return 0;
        }
    }

    freeifaddrs(interfaces);
    return -1;
}

uint16_t calculate_checksum(void *addr, int len) {
    uint32_t sum = 0;   //overflow preistotu :d
    uint16_t *ptr = (uint16_t *)addr;   //po 2B naraz

    while (len > 1) {   
        sum += *ptr++;
        len -= 2;
    }

    // ODD treba doplnit dvoj-nulou
    if (len > 0) {
        sum += (*(uint8_t *)ptr) << 8;
    }

    // carry folding
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // negacia complementu cez ~ 
    return (uint16_t)~sum;
}
