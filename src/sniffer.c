#include "sniffer.h"

void process_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct port_result *result = (struct port_result *)args;
    if (!result) { return;}

    if (header->caplen < sizeof(struct ether_header)) return;
    struct ether_header *eth = (struct ether_header *)packet;
    (void)header;  //kvoli compileru

    // IPv4
    if ((ntohs(eth->ether_type)) == 0x0800) {
        struct iphdr *ip = (struct iphdr *)(packet + sizeof(struct ether_header));//prvych 14B je ETHhead
        int ip_header_len = ip->ihl * 4;

        if (header->caplen < sizeof(struct ether_header) + ip_header_len) { return;}

        if (ip->protocol == IPPROTO_TCP) {
            if (header->caplen < sizeof(struct ether_header) + ip_header_len + sizeof(struct tcphdr)) { return;}
            struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct ether_header) + ip_header_len);
            // TODO: TCP Ipv4 (syn+ack rst) (lepsie cez bitove maksy?)

            // OPEN
            if (tcp->syn && tcp->ack) {
                result->port = ntohs(tcp->source);
                result->state = 0; // OPEN
                result->protocol = IPPROTO_TCP;
            } 
            // CLOSED
            else if (tcp->rst) {
                result->port = ntohs(tcp->source);
                result->state = 1; // CLOSED
                result->protocol = IPPROTO_TCP;
            }
        }
        else if(ip->protocol == IPPROTO_ICMP) {
            struct icmphdr *icmp = (struct icmphdr *)(packet + sizeof(struct ether_header) + ip_header_len);
            if (icmp->type == ICMP_DEST_UNREACH && icmp->code == ICMP_PORT_UNREACH) {
                // TODO: port je CLOSED behavior
                struct iphdr *inner_ip = (
                    struct iphdr *)(packet + sizeof(struct ether_header) + 
                    ip_header_len + sizeof(struct icmphdr)
                );
                int inner_ip_len = inner_ip->ihl * 4;
                struct udphdr *inner_udp = (struct udphdr *)((unsigned char *)inner_ip + inner_ip_len);

                result->port = ntohs(inner_udp->dest);
                result->state = 1; // CLOSED
                result->protocol = IPPROTO_UDP;
            }
        }
    }

    // IPv6
    else if(ntohs(eth->ether_type) == 0x86DD) {
        if (header->caplen < sizeof(struct ether_header) + 40) { return;}
        struct ip6_hdr *ip6 = (struct ip6_hdr *)(packet + sizeof(struct ether_header));
        int ip6_header_len = 40; //fixna size 

        if (ip6->ip6_nxt == IPPROTO_TCP) {
            if (header->caplen < sizeof(struct ether_header) + ip6_header_len + sizeof(struct tcphdr)) { return;}
            struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct ether_header) + ip6_header_len);

            // OPEN
            if (tcp->syn && tcp->ack) {
                result->port = ntohs(tcp->source);
                result->state = 0; 
                result->protocol = IPPROTO_TCP;
            } 
            // CLOSED
            else if (tcp->rst) {
                result->port = ntohs(tcp->source);
                result->state = 1; 
                result->protocol = IPPROTO_TCP;
            }
        }
        else if(ip6->ip6_nxt == IPPROTO_ICMPV6){
            struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)(packet + sizeof(struct ether_header) + ip6_header_len);
            if (icmp6->icmp6_type == ICMP6_DST_UNREACH && icmp6->icmp6_code == ICMP6_DST_UNREACH_NOPORT) {
                struct udphdr *inner_udp = 
                    (struct udphdr *)(packet + sizeof(struct ether_header) + 
                    ip6_header_len + sizeof(struct icmp6_hdr) + sizeof(struct ip6_hdr));
                result->port = ntohs(inner_udp->dest);
                result->state = 1; 
                result->protocol = IPPROTO_UDP;
            }
        }
    }

}