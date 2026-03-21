#include "net_utils.h"

int get_interface_ip(const char *interface, int family, struct sockaddr_storage *result)
{
    struct ifaddrs *interfaces, *current_if;

    // This helper supports only IP families used by scanner logic.
    if (family != AF_INET && family != AF_INET6)
    {
        return -1;
    }

    // NULL address
    if (result == NULL || interface == NULL) {
        return -1; 
    }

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
    // Use a 32 bit "storage" to catch overflows (carries).
    uint32_t sum = 0;

    // Cast to "uint8_t *" for safe byte reading.
    uint8_t *data = (uint8_t *)addr;

    // Process the buffer in 2 byte (16-bit) pieces.
    while (len > 1)
    {   
        // Construct the 16 bit word in Big Endian format.
        // This ensures the calculation is mathematically identical across all CPU architectures.
        uint16_t word = (data[0] << 8) | data[1];
        sum += word;

        // Fold 32 bit SUM to 16 bits.
        if (sum > 0xFFFF)
            sum = (sum & 0xFFFF) + 1;

        data += 2;
        len -= 2;
    }

    
    // If the data length is ODD, dictates we pad last byte 
    // with (virtual) zero byte to form a 16 bit word.
    if (len > 0)
    {
        sum += data[0] << 8; // Zero pad: (data[0] << 8) | 0x00

        // Final carry handler.
        if (sum > 0xFFFF) 
        {
            sum = (sum & 0xFFFF) + 1;
        }
    }


    // At the end, the result is transformed to "One`s complement" by flipping all bits.
    return (uint16_t)~sum;
}
