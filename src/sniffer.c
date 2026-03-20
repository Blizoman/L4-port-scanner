#include "sniffer.h"

void process_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    struct packet_args *pkt_args = (struct packet_args *)args;
    if (!pkt_args)
    {
        return;
    }

    struct port_result *result = pkt_args->result;
    if (!result)
    {
        return;
    }

    int datalink = pkt_args->datalink; // Type of link layer

    unsigned int ip_offset = 0; // Offset for IP header
    uint16_t ethtype = 0;       // type of protocol

    // ==========================================================================
    // --- IP header offset settings depends on type of link layer ---
    // ==========================================================================

    // Classic Ethernet (eth0, wlan0, ...)
    if (datalink == DLT_EN10MB)
    {
        if (header->caplen < sizeof(struct ether_header))
            return;
        struct ether_header *eth = (struct ether_header *)packet;
        ethtype = ntohs(eth->ether_type);        // Payload type
        ip_offset = sizeof(struct ether_header); // 14B
    }
    // VPN (tun0), ...
    else if (datalink == DLT_RAW)
    {
        // No ethernet header, starts straight with IP header.
        if (header->caplen < 1)
        {
            return;
        }

        ip_offset = 0;

        // Gets the version of IP (v4/v6) from first 4 bites
        uint8_t version = (packet[0] >> 4);
        if (version == 4)
            ethtype = ETH_P_IP;
        else if (version == 6)
            ethtype = ETH_P_IPV6;
    }
    else
    {
        return; // Other (unsupported) types of link layer
    }

    // ==========================================================================
    // ------------------------------ IPv4 ------------------------------
    // ==========================================================================
    if (ethtype == ETH_P_IP)
    {
        if (header->caplen < ip_offset + sizeof(struct iphdr))
            return;
        struct iphdr *ip = (struct iphdr *)(packet + ip_offset);
        int ip_header_len = ip->ihl * 4; // Real length of IP header

        // ==========================================================================
        // ------------------------------ TCP ------------------------------
        // ==========================================================================
        if (ip->protocol == IPPROTO_TCP)
        {
            int tcp_offset = ip_offset + ip_header_len;

            if (header->caplen < tcp_offset + sizeof(struct tcphdr))
            {
                return;
            }

            struct tcphdr *tcp = (struct tcphdr *)(packet + tcp_offset);

            // Check if OUR source port is TARGET destination port
            if (ntohs(tcp->dest) != pkt_args->src_port)
            {
                return;
            }

            // OPEN (SYN + ACK)
            if (tcp->syn && tcp->ack)
            {
                result->port = ntohs(tcp->source);
                result->state = STATE_OPEN;
                result->protocol = IPPROTO_TCP;
            }
            // CLOSED (RST)
            else if (tcp->rst)
            {
                result->port = ntohs(tcp->source);
                result->state = STATE_CLOSED;
                result->protocol = IPPROTO_TCP;
            }
        }

        // ==========================================================================
        // ------------------------------ ICMP (UDP) ------------------------------
        // ==========================================================================
        else if (ip->protocol == IPPROTO_ICMP)
        {
            int icmp_offset = ip_offset + ip_header_len;
            if (header->caplen < icmp_offset + sizeof(struct icmphdr))
                return;
            struct icmphdr *icmp = (struct icmphdr *)(packet + icmp_offset);

            // Look for "Destination Unreachable" and "Port Unreachable" (Type 3, Code 3)
            if (icmp->type == ICMP_DEST_UNREACH && icmp->code == ICMP_PORT_UNREACH)
            {
                // ICMP error contains the original IP header + 8 bytes of the original UDP header
                if (header->caplen < icmp_offset + sizeof(struct icmphdr) + sizeof(struct iphdr))
                {
                    return;
                }

                struct iphdr *inner_ip =
                    (struct iphdr *)(packet + icmp_offset + sizeof(struct icmphdr));
                int inner_ip_len = inner_ip->ihl * 4;

                // Check of UDP header
                if (header->caplen <
                    icmp_offset + sizeof(struct icmphdr) + inner_ip_len + sizeof(struct udphdr))
                {
                    return;
                }

                struct udphdr *inner_udp =
                    (struct udphdr *)((unsigned char *)inner_ip + inner_ip_len);

                // Check if OUR source port is TARGET destination port
                if (ntohs(inner_udp->source) != pkt_args->src_port)
                {
                    return;
                }

                result->port = ntohs(inner_udp->dest);
                result->state = STATE_CLOSED;
                result->protocol = IPPROTO_UDP;
            }
        }
    }

    // ==========================================================================
    // -------------------------- IPv6 Processing ---------------------------
    // ==========================================================================
    else if (ethtype == ETH_P_IPV6)
    {
        if (header->caplen < ip_offset + IPV6_HEADER_LEN)
        {
            return;
        }
        struct ip6_hdr *ip6 = (struct ip6_hdr *)(packet + ip_offset);

        // ==========================================================================
        // ------------------------------ TCP ------------------------------
        // ==========================================================================
        if (ip6->ip6_nxt == IPPROTO_TCP)
        {
            int tcp_offset = ip_offset + IPV6_HEADER_LEN;
            if (header->caplen < tcp_offset + sizeof(struct tcphdr))
            {
                return;
            }
            struct tcphdr *tcp = (struct tcphdr *)(packet + tcp_offset);
            if (ntohs(tcp->dest) != pkt_args->src_port)
            {
                return;
            }

            // OPEN
            if (tcp->syn && tcp->ack)
            {
                result->port = ntohs(tcp->source);
                result->state = STATE_OPEN;
                result->protocol = IPPROTO_TCP;
            }
            // CLOSED
            else if (tcp->rst)
            {
                result->port = ntohs(tcp->source);
                result->state = STATE_CLOSED;
                result->protocol = IPPROTO_TCP;
            }
        }

        // ==========================================================================
        // ------------------------------ ICMPv6 (UDP) ------------------------------
        // ==========================================================================
        else if (ip6->ip6_nxt == IPPROTO_ICMPV6)
        {
            int icmp6_offset = ip_offset + IPV6_HEADER_LEN;
            if (header->caplen < icmp6_offset + sizeof(struct icmp6_hdr))
            {
                return;
            }
            struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)(packet + icmp6_offset);

            // Look for ICMPv6 Port Unreachable error
            if (icmp6->icmp6_type == ICMP6_DST_UNREACH &&
                icmp6->icmp6_code == ICMP6_DST_UNREACH_NOPORT)
            {
                int inner_offset = icmp6_offset + sizeof(struct icmp6_hdr);
                if (header->caplen < inner_offset + sizeof(struct ip6_hdr) + sizeof(struct udphdr))
                {
                    return;
                }
                struct ip6_hdr *inner_ip6 = (struct ip6_hdr *)(packet + inner_offset);
                struct udphdr *inner_udp =
                    (struct udphdr *)(packet + inner_offset + sizeof(struct ip6_hdr));
                (void)inner_ip6;
                if (ntohs(inner_udp->source) != pkt_args->src_port)
                {
                    return;
                }

                result->port = ntohs(inner_udp->dest);
                result->state = STATE_CLOSED;
                result->protocol = IPPROTO_UDP;
            }
        }
    }
}