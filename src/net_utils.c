#include "net_utils.h"

int get_interface_ip(const char *interface, int family, struct sockaddr_storage *result)
{
    struct ifaddrs *interfaces, *current_if;

    // Gets all interfaces
    if (getifaddrs(&interfaces) == -1)
    {
        fprintf(stderr, "Error: getifaddrs failed\n");
        return EX_OSERR;
    }
    // Loop trough every interface in our "interface" list
    for (current_if = interfaces; current_if != NULL; current_if = current_if->ifa_next)
    {
        // Interface without IP/IPs is skipped
        if (current_if->ifa_addr == NULL)
            continue;

        // Interface that is not our is obviously skipped
        if (strcmp(current_if->ifa_name, interface) != 0)
            continue;

        // Selecting only IPv4 and IPv6
        if (current_if->ifa_addr->sa_family == family)
        {
            // For IPv4
            if (family == AF_INET)
            {
                struct sockaddr_in *addr = (struct sockaddr_in *)current_if->ifa_addr;
                memcpy(result, addr, sizeof(struct sockaddr_in));
            }
            // For IPv6
            else if (family == AF_INET6)
            {
                struct sockaddr_in6 *addr = (struct sockaddr_in6 *)current_if->ifa_addr;
                memcpy(result, addr, sizeof(struct sockaddr_in6));
            }
            // Free the mem and return success
            freeifaddrs(interfaces);
            return 0;
        }
    }
    // Free the mem and return failure
    freeifaddrs(interfaces);
    return -1;
}
// ==========================================================================

// ==========================================================================
uint16_t calculate_checksum(void *addr, int len)
{
    uint32_t sum = 0;                 // Prevency for overflow (16->32b)
    uint16_t *ptr = (uint16_t *)addr; // Step will be set to 2B (when ptr++ is made)

    // Until we have atleast 2B for reading, 16 bit number is added to SUM and moved
    // by defined step to another 16bit number.
    while (len > 1)
    {
        sum += *ptr++;
        len -= 2;
    }

    // If length of packet is ODD, there is chance that cycle above left for us few
    // bites that could lead to seg-fault, so we need to cast our ptr to "uint8_t *"
    // (1B reading), using SHIFT-LEFT (logical), than added to our SUM.
    if (len > 0)
    {
        sum += (*(uint8_t *)ptr) << 8;
    }

    // Becasue of prevency of overflow at beggining, the 4B variable is set. At the end,
    // a network "checksum" must have size of 2B. So the SUM of lower 16 bits is summed
    // with upper 16 bits representing overflowed values. In between those additions,
    // a new overflow can happen, so it is iterating until there not an overflow.
    while (sum >> 16)
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // At the end, the result is transformed to "One`s complement" by flipping all bits.
    return (uint16_t)~sum;
}
