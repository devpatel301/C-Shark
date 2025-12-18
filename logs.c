/*
 * logs.c
 * Protocol parsing, display formatting, and UI functions
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/if_arp.h>

#include "cshark.h"
#include "logs.h"

// max bytes to show in hex dump
#define MAX_FRAME_HEX_DUMP 512

// color codes for terminal output
#define C_RESET       0
#define C_RED         1
#define C_GREEN       2
#define C_YELLOW      3
#define C_BLUE        4
#define C_MAGENTA     5
#define C_CYAN        6
#define C_WHITE       7
#define C_BRIGHT_RED      8
#define C_BRIGHT_GREEN    9
#define C_BRIGHT_YELLOW   10
#define C_BRIGHT_BLUE     11
#define C_BRIGHT_MAGENTA  12
#define C_BRIGHT_CYAN     13
#define C_BG_CYAN         14

// ansi escape sequences
static const char *color_codes[] = {
    "\033[0m",       // reset
    "\033[0;31m",    // red
    "\033[0;32m",    // green
    "\033[0;33m",    // yellow
    "\033[0;34m",    // blue
    "\033[0;35m",    // magenta
    "\033[0;36m",    // cyan
    "\033[0;37m",    // white
    "\033[1;31m",    // bright red
    "\033[1;32m",    // bright green
    "\033[1;33m",    // bright yellow
    "\033[1;34m",    // bright blue
    "\033[1;35m",    // bright magenta
    "\033[1;36m",    // bright cyan
    "\033[46m",      // bg cyan
};

#define COLOR(c) color_codes[c]

// flag for interrupting packet inspection
static volatile sig_atomic_t inspection_interrupted = 0;

// handler for ctrl c during inspection
static void inspection_sigint_handler(int sig) {
    (void)sig;
    inspection_interrupted = 1;
}

// format timestamp as HH:MM:SS.microseconds
static void format_timestamp(struct timespec ts, char *buf, size_t len) {
    struct tm *tm_info = localtime(&ts.tv_sec);
    size_t written = strftime(buf, len, "%H:%M:%S", tm_info);
    snprintf(buf + written, len - written, ".%06ld", ts.tv_nsec / 1000);
}

// format mac address as xx:xx:xx:xx:xx:xx
static void format_mac(const uint8_t *mac, char *buf, size_t len) {
    snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// map port number to service name
static const char *port_to_service(uint16_t port) {
    switch (port) {
        case 20:  return "FTP-DATA";
        case 21:  return "FTP";
        case 22:  return "SSH";
        case 23:  return "Telnet";
        case 25:  return "SMTP";
        case 53:  return "DNS";
        case 67:  return "DHCP-Server";
        case 68:  return "DHCP-Client";
        case 80:  return "HTTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 443: return "HTTPS";
        case 993: return "IMAPS";
        case 995: return "POP3S";
        default:  return NULL;
    }
}

// print hex dump with ascii, limited to max_bytes
static void print_hex_dump_limited(const uint8_t *data, uint32_t len, uint32_t max_bytes) {
    uint32_t display_len = (len < max_bytes) ? len : max_bytes;

    for (uint32_t i = 0; i < display_len; i += 16) {
        // offset
        printf("  %s%04x%s  ", COLOR(C_WHITE), i, COLOR(C_RESET));

        // hex bytes
        for (uint32_t j = 0; j < 16; j++) {
            if (i + j < display_len) {
                printf("%02x ", data[i + j]);
            } else {
                printf("   ");
            }
            if (j == 7) printf(" ");
        }

        printf(" ");

        // ascii representation
        for (uint32_t j = 0; j < 16 && (i + j) < display_len; j++) {
            uint8_t c = data[i + j];
            printf("%c", isprint(c) ? c : '.');
        }

        printf("\n");
    }

    if (len > max_bytes) {
        printf("  %s... (%u more bytes)%s\n", COLOR(C_WHITE), len - max_bytes, COLOR(C_RESET));
    }
}

// display main menu with ascii art banner
void display_menu(void) {
    printf("\n");
    printf("%s╔══════════════════════════════════════════════════════════════════════╗%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s   ██████╗███████╗██╗  ██╗ █████╗ ██████╗ ██╗  ██╗                   %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s  ██╔════╝██╔════╝██║  ██║██╔══██╗██╔══██╗██║ ██╔╝                   %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s  ██║     ███████╗███████║███████║██████╔╝█████╔╝                    %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s  ██║     ╚════██║██╔══██║██╔══██║██╔══██╗██╔═██╗                    %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s  ╚██████╗███████║██║  ██║██║  ██║██║  ██║██║  ██╗                   %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║%s   ╚═════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝                   %s║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_BRIGHT_GREEN), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s╚══════════════════════════════════════════════════════════════════════╝%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("\n");
    printf("  %s[1]%s Start Capture\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
    printf("  %s[2]%s Inspect Session %s(%u packets)%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET), COLOR(C_WHITE), session.count, COLOR(C_RESET));
    printf("  %s[3]%s Clear Session\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
    printf("  %s[0]%s Exit\n\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
}

// get menu choice from user
int get_menu_choice(void) {
    int choice;
    printf("%s┌─[%sSelect Option%s]%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_WHITE), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s└──>%s ", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));

    if (scanf("%d", &choice) != 1) {
        if (feof(stdin)) {
            return -1;
        }
        while (getchar() != '\n');
        return 0;
    }
    while (getchar() != '\n');

    return choice;
}

// display filter menu and get selection
int get_filter_choice(char *filter, size_t len) {
    printf("\n%s╔══════ FILTER SELECTION ══════╗%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
    printf("\n");
    printf("  %s[1]%s HTTP      %s(tcp port 80)%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %s[2]%s HTTPS     %s(tcp port 443)%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %s[3]%s DNS       %s(udp port 53)%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %s[4]%s ARP\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("  %s[5]%s TCP       %s(all)%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %s[6]%s UDP       %s(all)%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %s[0]%s Cancel\n\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s┌─[%sSelect Filter%s]%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_WHITE), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s└──>%s ", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));

    int choice;
    if (scanf("%d", &choice) != 1) {
        if (feof(stdin)) {
            return -2;
        }
        while (getchar() != '\n');
        return -1;
    }
    while (getchar() != '\n');

    switch (choice) {
        case 1: strncpy(filter, "tcp port 80", len - 1); break;
        case 2: strncpy(filter, "tcp port 443", len - 1); break;
        case 3: strncpy(filter, "udp port 53", len - 1); break;
        case 4: strncpy(filter, "arp", len - 1); break;
        case 5: strncpy(filter, "tcp", len - 1); break;
        case 6: strncpy(filter, "udp", len - 1); break;
        case 0: return -1;
        default:
            printf("%s[!] Invalid choice.%s\n", COLOR(C_RED), COLOR(C_RESET));
            return -1;
    }

    filter[len - 1] = '\0';
    return 0;
}

// forward declarations for layer parsers
static void parse_ethernet(const uint8_t *data, uint32_t len, uint16_t *ethertype_out);
static void parse_ipv4(const uint8_t *data, uint32_t len);
static void parse_ipv6(const uint8_t *data, uint32_t len);
static void parse_arp(const uint8_t *data, uint32_t len);
static void parse_tcp(const uint8_t *data, uint32_t len, const char *src_ip, const char *dst_ip);
static void parse_udp(const uint8_t *data, uint32_t len, const char *src_ip, const char *dst_ip);

// parse and display packet summary line
void parse_and_display_packet(const uint8_t *data, uint32_t len, uint32_t pkt_id, struct timespec ts) {
    char time_str[64];
    format_timestamp(ts, time_str, sizeof(time_str));

    printf("%s[PKT#%u]%s %s%s%s %s|%s %u bytes %s|%s ",
           COLOR(C_BRIGHT_GREEN), pkt_id, COLOR(C_RESET),
           COLOR(C_BRIGHT_CYAN), time_str, COLOR(C_RESET),
           COLOR(C_WHITE), COLOR(C_RESET),
           len,
           COLOR(C_WHITE), COLOR(C_RESET));

    // show first 16 bytes in hex
    for (uint32_t i = 0; i < 16 && i < len; i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

// display detailed packet analysis
void display_packet_detail(uint32_t pkt_id) {
    if (pkt_id < 1 || pkt_id > session.count) {
        printf("%s[!] Invalid Packet ID.%s\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    // install temporary sigint handler for inspection mode
    struct sigaction sa, old_sa;
    sa.sa_handler = inspection_sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, &old_sa);
    inspection_interrupted = 0;

    PacketInfo *pkt = &session.packets[pkt_id - 1];
    char time_str[64];
    format_timestamp(pkt->timestamp, time_str, sizeof(time_str));

    // header
    printf("\n");
    printf("%s", COLOR(C_BG_CYAN));
    printf("═══════════════════════════════════════════════════════════════════════");
    printf("%s\n", COLOR(C_RESET));

    printf("%s", COLOR(C_BG_CYAN));
    printf("      C-SHARK DETAILED PACKET ANALYSIS - Packet #%-5u             ", pkt_id);
    printf("%s\n", COLOR(C_RESET));

    printf("%s", COLOR(C_BG_CYAN));
    printf("═══════════════════════════════════════════════════════════════════════");
    printf("%s\n\n", COLOR(C_RESET));

    // packet summary
    printf("%s[PACKET SUMMARY]%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
    printf("  %sPacket ID      :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), pkt_id);
    printf("  %sTimestamp      :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), time_str);
    printf("  %sCaptured Length:%s %u bytes\n\n", COLOR(C_CYAN), COLOR(C_RESET), pkt->caplen);

    // hex dump
    printf("%s[COMPLETE FRAME HEX DUMP]%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
    print_hex_dump_limited(pkt->data, pkt->caplen, MAX_FRAME_HEX_DUMP);
    printf("\n");

    // layer by layer analysis
    printf("%s[LAYER-BY-LAYER ANALYSIS]%s\n\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));

    // parse layers starting from ethernet
    parse_ethernet(pkt->data, pkt->caplen, NULL);

    printf("\n");

    // restore original sigint handler
    sigaction(SIGINT, &old_sa, NULL);
}

// parse ethernet frame
static void parse_ethernet(const uint8_t *data, uint32_t len, uint16_t *ethertype_out) {
    if (len < sizeof(struct ether_header)) {
        printf("%s● ETHERNET II FRAME (Layer 2)%s\n", COLOR(C_BRIGHT_BLUE), COLOR(C_RESET));
        printf("  %sIncomplete Ethernet header%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct ether_header *eth = (struct ether_header *)data;
    uint16_t ethertype = ntohs(eth->ether_type);
    if (ethertype_out) *ethertype_out = ethertype;

    char src_mac[32], dst_mac[32];
    format_mac(eth->ether_shost, src_mac, sizeof(src_mac));
    format_mac(eth->ether_dhost, dst_mac, sizeof(dst_mac));

    const char *type_str = "Unknown";
    if (ethertype == ETHERTYPE_IP) type_str = "IPv4";
    else if (ethertype == ETHERTYPE_IPV6) type_str = "IPv6";
    else if (ethertype == ETHERTYPE_ARP) type_str = "ARP";

    printf("%s● ETHERNET II FRAME (Layer 2)%s\n", COLOR(C_BRIGHT_BLUE), COLOR(C_RESET));
    printf("  %sDestination MAC:%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), dst_mac);
    printf("  %sSource MAC     :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), src_mac);
    printf("  %sEtherType      :%s 0x%04x %s(%s)%s\n\n",
           COLOR(C_CYAN), COLOR(C_RESET), ethertype,
           COLOR(C_BRIGHT_CYAN), type_str, COLOR(C_RESET));

    const uint8_t *payload = data + sizeof(struct ether_header);
    uint32_t payload_len = len - sizeof(struct ether_header);

    // parse layer 3
    if (ethertype == ETHERTYPE_IP) {
        parse_ipv4(payload, payload_len);
    } else if (ethertype == ETHERTYPE_IPV6) {
        parse_ipv6(payload, payload_len);
    } else if (ethertype == ETHERTYPE_ARP) {
        parse_arp(payload, payload_len);
    }
}

// parse ipv4 header
static void parse_ipv4(const uint8_t *data, uint32_t len) {
    if (len < sizeof(struct ip)) {
        printf("%s● IPv4 HEADER (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
        printf("  %sIncomplete IPv4 header%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct ip *iph = (struct ip *)data;
    uint8_t ihl = iph->ip_hl * 4;
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &(iph->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(iph->ip_dst), dst_ip, INET_ADDRSTRLEN);

    const char *proto_str = "Other";
    if (iph->ip_p == IPPROTO_TCP) proto_str = "TCP";
    else if (iph->ip_p == IPPROTO_UDP) proto_str = "UDP";
    else if (iph->ip_p == IPPROTO_ICMP) proto_str = "ICMP";

    uint16_t flags_offset = ntohs(iph->ip_off);
    int df = (flags_offset & IP_DF) ? 1 : 0;
    int mf = (flags_offset & IP_MF) ? 1 : 0;
    uint16_t offset = flags_offset & IP_OFFMASK;

    printf("%s● IPv4 HEADER (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
    printf("  %sVersion        :%s 4 %s(4-bit field)%s\n", COLOR(C_CYAN), COLOR(C_RESET), COLOR(C_WHITE), COLOR(C_RESET));
    printf("    %s└─ Hex: 0x%02x (upper 4 bits = 4)%s\n", COLOR(C_WHITE), data[0], COLOR(C_RESET));
    printf("  %sHeader Length  :%s %u bytes %s(IHL=%u * 4)%s\n", COLOR(C_CYAN), COLOR(C_RESET), ihl, COLOR(C_WHITE), iph->ip_hl, COLOR(C_RESET));
    printf("  %sTotal Length   :%s %u bytes\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(iph->ip_len));
    printf("  %sIdentification :%s %u %s(0x%04x)%s\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(iph->ip_id), COLOR(C_WHITE), ntohs(iph->ip_id), COLOR(C_RESET));
    printf("  %sFlags          :%s DF=%d MF=%d\n", COLOR(C_CYAN), COLOR(C_RESET), df, mf);
    printf("  %sFragment Offset:%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), offset);
    printf("  %sTTL            :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), iph->ip_ttl);
    printf("  %sProtocol       :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), iph->ip_p, COLOR(C_BRIGHT_CYAN), proto_str, COLOR(C_RESET));
    printf("  %sChecksum       :%s 0x%04x\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(iph->ip_sum));
    printf("  %sSource IP      :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), src_ip);
    printf("  %sDestination IP :%s %s\n\n", COLOR(C_CYAN), COLOR(C_RESET), dst_ip);

    // parse layer 4
    if (len > ihl) {
        const uint8_t *payload = data + ihl;
        uint32_t payload_len = len - ihl;

        if (iph->ip_p == IPPROTO_TCP) {
            parse_tcp(payload, payload_len, src_ip, dst_ip);
        } else if (iph->ip_p == IPPROTO_UDP) {
            parse_udp(payload, payload_len, src_ip, dst_ip);
        }
    }
}

// parse ipv6 header
static void parse_ipv6(const uint8_t *data, uint32_t len) {
    if (len < sizeof(struct ip6_hdr)) {
        printf("%s● IPv6 HEADER (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
        printf("  %sIncomplete IPv6 header%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct ip6_hdr *ip6 = (struct ip6_hdr *)data;
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];

    inet_ntop(AF_INET6, &(ip6->ip6_src), src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &(ip6->ip6_dst), dst_ip, INET6_ADDRSTRLEN);

    uint32_t flow = ntohl(ip6->ip6_flow);
    uint8_t tc = (flow >> 20) & 0xFF;
    uint32_t fl = flow & 0xFFFFF;

    const char *proto_str = "Other";
    if (ip6->ip6_nxt == IPPROTO_TCP) proto_str = "TCP";
    else if (ip6->ip6_nxt == IPPROTO_UDP) proto_str = "UDP";
    else if (ip6->ip6_nxt == IPPROTO_ICMPV6) proto_str = "ICMPv6";

    printf("%s● IPv6 HEADER (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
    printf("  %sVersion        :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), (flow >> 28));
    printf("  %sTraffic Class  :%s 0x%02x\n", COLOR(C_CYAN), COLOR(C_RESET), tc);
    printf("  %sFlow Label     :%s 0x%05x\n", COLOR(C_CYAN), COLOR(C_RESET), fl);
    printf("  %sPayload Length :%s %u bytes\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(ip6->ip6_plen));
    printf("  %sNext Header    :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), ip6->ip6_nxt, COLOR(C_BRIGHT_CYAN), proto_str, COLOR(C_RESET));
    printf("  %sHop Limit      :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), ip6->ip6_hlim);
    printf("  %sSource IP      :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), src_ip);
    printf("  %sDestination IP :%s %s\n\n", COLOR(C_CYAN), COLOR(C_RESET), dst_ip);

    // parse layer 4
    if (len > sizeof(struct ip6_hdr)) {
        const uint8_t *payload = data + sizeof(struct ip6_hdr);
        uint32_t payload_len = len - sizeof(struct ip6_hdr);

        if (ip6->ip6_nxt == IPPROTO_TCP) {
            parse_tcp(payload, payload_len, src_ip, dst_ip);
        } else if (ip6->ip6_nxt == IPPROTO_UDP) {
            parse_udp(payload, payload_len, src_ip, dst_ip);
        }
    }
}

// parse arp packet
static void parse_arp(const uint8_t *data, uint32_t len) {
    if (len < sizeof(struct arphdr) + 20) {
        printf("%s● ARP PACKET (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
        printf("  %sIncomplete ARP packet%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct arphdr *arp = (struct arphdr *)data;
    const uint8_t *arp_data = data + sizeof(struct arphdr);

    const uint8_t *sender_mac = arp_data;
    const uint8_t *sender_ip = arp_data + 6;
    const uint8_t *target_mac = arp_data + 10;
    const uint8_t *target_ip = arp_data + 16;

    char sender_mac_str[32], target_mac_str[32];
    format_mac(sender_mac, sender_mac_str, sizeof(sender_mac_str));
    format_mac(target_mac, target_mac_str, sizeof(target_mac_str));

    char sender_ip_str[INET_ADDRSTRLEN], target_ip_str[INET_ADDRSTRLEN];
    snprintf(sender_ip_str, INET_ADDRSTRLEN, "%u.%u.%u.%u",
             sender_ip[0], sender_ip[1], sender_ip[2], sender_ip[3]);
    snprintf(target_ip_str, INET_ADDRSTRLEN, "%u.%u.%u.%u",
             target_ip[0], target_ip[1], target_ip[2], target_ip[3]);

    const char *op_str = "Unknown";
    uint16_t op = ntohs(arp->ar_op);
    if (op == ARPOP_REQUEST) op_str = "Request";
    else if (op == ARPOP_REPLY) op_str = "Reply";

    printf("%s● ARP PACKET (Layer 3)%s\n", COLOR(C_BRIGHT_GREEN), COLOR(C_RESET));
    printf("  %sHardware Type  :%s %u %s(Ethernet)%s\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(arp->ar_hrd), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %sProtocol Type  :%s 0x%04x %s(IPv4)%s\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(arp->ar_pro), COLOR(C_WHITE), COLOR(C_RESET));
    printf("  %sHardware Length:%s %u bytes\n", COLOR(C_CYAN), COLOR(C_RESET), arp->ar_hln);
    printf("  %sProtocol Length:%s %u bytes\n", COLOR(C_CYAN), COLOR(C_RESET), arp->ar_pln);
    printf("  %sOperation      :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), op, COLOR(C_BRIGHT_CYAN), op_str, COLOR(C_RESET));
    printf("  %sSender MAC     :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), sender_mac_str);
    printf("  %sSender IP      :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), sender_ip_str);
    printf("  %sTarget MAC     :%s %s\n", COLOR(C_CYAN), COLOR(C_RESET), target_mac_str);
    printf("  %sTarget IP      :%s %s\n\n", COLOR(C_CYAN), COLOR(C_RESET), target_ip_str);
}

// parse tcp header
static void parse_tcp(const uint8_t *data, uint32_t len, const char *src_ip, const char *dst_ip) {
    (void)src_ip;
    (void)dst_ip;

    if (len < sizeof(struct tcphdr)) {
        printf("%s● TCP HEADER (Layer 4)%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
        printf("  %sIncomplete TCP header%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct tcphdr *tcp = (struct tcphdr *)data;
    uint16_t src_port = ntohs(tcp->th_sport);
    uint16_t dst_port = ntohs(tcp->th_dport);
    uint8_t hlen = tcp->th_off * 4;

    const char *src_service = port_to_service(src_port);
    const char *dst_service = port_to_service(dst_port);

    char flags_str[128] = "";
    char flags_short[64] = "[";
    int first = 1;

    if (tcp->th_flags & TH_URG) { strcat(flags_str, "URG "); if (!first) strcat(flags_short, ","); strcat(flags_short, "URG"); first = 0; }
    if (tcp->th_flags & TH_ACK) { strcat(flags_str, "ACK "); if (!first) strcat(flags_short, ","); strcat(flags_short, "ACK"); first = 0; }
    if (tcp->th_flags & TH_PUSH) { strcat(flags_str, "PSH "); if (!first) strcat(flags_short, ","); strcat(flags_short, "PSH"); first = 0; }
    if (tcp->th_flags & TH_RST) { strcat(flags_str, "RST "); if (!first) strcat(flags_short, ","); strcat(flags_short, "RST"); first = 0; }
    if (tcp->th_flags & TH_SYN) { strcat(flags_str, "SYN "); if (!first) strcat(flags_short, ","); strcat(flags_short, "SYN"); first = 0; }
    if (tcp->th_flags & TH_FIN) { strcat(flags_str, "FIN "); if (!first) strcat(flags_short, ","); strcat(flags_short, "FIN"); first = 0; }
    strcat(flags_short, "]");

    printf("%s● TCP HEADER (Layer 4)%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));

    if (src_service) {
        printf("  %sSource Port    :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), src_port, COLOR(C_BRIGHT_CYAN), src_service, COLOR(C_RESET));
    } else {
        printf("  %sSource Port    :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), src_port);
    }

    if (dst_service) {
        printf("  %sDest Port      :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), dst_port, COLOR(C_BRIGHT_CYAN), dst_service, COLOR(C_RESET));
    } else {
        printf("  %sDest Port      :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), dst_port);
    }

    printf("  %sSequence Number:%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), ntohl(tcp->th_seq));
    printf("  %sAck Number     :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), ntohl(tcp->th_ack));
    printf("  %sHeader Length  :%s %u bytes %s(Data Offset=%u * 4)%s\n", COLOR(C_CYAN), COLOR(C_RESET), hlen, COLOR(C_WHITE), tcp->th_off, COLOR(C_RESET));
    printf("  %sFlags          :%s %s %s%s%s\n", COLOR(C_CYAN), COLOR(C_RESET), flags_str, COLOR(C_BRIGHT_MAGENTA), flags_short, COLOR(C_RESET));
    printf("    %s└─ Bits: URG:%d ACK:%d PSH:%d RST:%d SYN:%d FIN:%d%s\n",
           COLOR(C_WHITE),
           (tcp->th_flags & TH_URG) ? 1 : 0,
           (tcp->th_flags & TH_ACK) ? 1 : 0,
           (tcp->th_flags & TH_PUSH) ? 1 : 0,
           (tcp->th_flags & TH_RST) ? 1 : 0,
           (tcp->th_flags & TH_SYN) ? 1 : 0,
           (tcp->th_flags & TH_FIN) ? 1 : 0,
           COLOR(C_RESET));
    printf("  %sWindow Size    :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(tcp->th_win));
    printf("  %sChecksum       :%s 0x%04x\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(tcp->th_sum));
    printf("  %sUrgent Pointer :%s %u\n\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(tcp->th_urp));

    // parse application layer payload
    if (len > hlen) {
        const uint8_t *payload = data + hlen;
        uint32_t payload_len = len - hlen;

        const char *app_proto = "Unknown";
        uint16_t app_port = 0;

        if (src_port == 80 || dst_port == 80) {
            app_proto = "HTTP";
            app_port = 80;
        } else if (src_port == 443 || dst_port == 443) {
            app_proto = "HTTPS/TLS";
            app_port = 443;
        } else if (src_port == 53 || dst_port == 53) {
            app_proto = "DNS";
            app_port = 53;
        }

        printf("%s● APPLICATION DATA (Layer 5-7)%s\n", COLOR(C_BRIGHT_MAGENTA), COLOR(C_RESET));
        if (strcmp(app_proto, "Unknown") != 0) {
            printf("  %sL7 (Payload): Identified as %s%s%s on port %s%u%s - %s%u bytes%s\n\n",
                   COLOR(C_WHITE), COLOR(C_BRIGHT_CYAN), app_proto, COLOR(C_WHITE),
                   COLOR(C_BRIGHT_YELLOW), app_port, COLOR(C_WHITE),
                   COLOR(C_WHITE), payload_len, COLOR(C_RESET));
        } else {
            printf("  %sL7 (Payload): Unknown - %s%u bytes%s\n\n",
                   COLOR(C_WHITE), COLOR(C_WHITE), payload_len, COLOR(C_RESET));
        }

        if (payload_len > 0) {
            printf("  %sFirst 64 bytes of payload:%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
            print_hex_dump_limited(payload, payload_len, 64);
        }
    }
}

// parse udp header
static void parse_udp(const uint8_t *data, uint32_t len, const char *src_ip, const char *dst_ip) {
    (void)src_ip;
    (void)dst_ip;

    if (len < sizeof(struct udphdr)) {
        printf("%s● UDP HEADER (Layer 4)%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
        printf("  %sIncomplete UDP header%s\n\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    struct udphdr *udp = (struct udphdr *)data;
    uint16_t src_port = ntohs(udp->uh_sport);
    uint16_t dst_port = ntohs(udp->uh_dport);

    const char *src_service = port_to_service(src_port);
    const char *dst_service = port_to_service(dst_port);

    printf("%s● UDP HEADER (Layer 4)%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));

    if (src_service) {
        printf("  %sSource Port    :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), src_port, COLOR(C_BRIGHT_CYAN), src_service, COLOR(C_RESET));
    } else {
        printf("  %sSource Port    :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), src_port);
    }

    if (dst_service) {
        printf("  %sDest Port      :%s %u %s(%s)%s\n", COLOR(C_CYAN), COLOR(C_RESET), dst_port, COLOR(C_BRIGHT_CYAN), dst_service, COLOR(C_RESET));
    } else {
        printf("  %sDest Port      :%s %u\n", COLOR(C_CYAN), COLOR(C_RESET), dst_port);
    }

    printf("  %sLength         :%s %u bytes\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(udp->uh_ulen));
    printf("  %sChecksum       :%s 0x%04x\n\n", COLOR(C_CYAN), COLOR(C_RESET), ntohs(udp->uh_sum));

    // parse application layer payload
    if (len > sizeof(struct udphdr)) {
        const uint8_t *payload = data + sizeof(struct udphdr);
        uint32_t payload_len = len - sizeof(struct udphdr);

        const char *app_proto = "Unknown";
        uint16_t app_port = 0;

        if (src_port == 53 || dst_port == 53) {
            app_proto = "DNS";
            app_port = 53;
        }

        printf("%s● APPLICATION DATA (Layer 5-7)%s\n", COLOR(C_BRIGHT_MAGENTA), COLOR(C_RESET));
        if (strcmp(app_proto, "Unknown") != 0) {
            printf("  %sL7 (Payload): Identified as %s%s%s on port %s%u%s - %s%u bytes%s\n\n",
                   COLOR(C_WHITE), COLOR(C_BRIGHT_CYAN), app_proto, COLOR(C_WHITE),
                   COLOR(C_BRIGHT_YELLOW), app_port, COLOR(C_WHITE),
                   COLOR(C_WHITE), payload_len, COLOR(C_RESET));
        } else {
            printf("  %sL7 (Payload): Unknown - %s%u bytes%s\n\n",
                   COLOR(C_WHITE), COLOR(C_WHITE), payload_len, COLOR(C_RESET));
        }

        if (payload_len > 0) {
            printf("  %sFirst 64 bytes of payload:%s\n", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
            print_hex_dump_limited(payload, payload_len, 64);
        }
    }
}

// interactive session inspection
void inspect_session(void) {
    if (session.count == 0) {
        printf("\n%s[!] No packets in current session.%s\n", COLOR(C_RED), COLOR(C_RESET));
        return;
    }

    printf("\n%s╔══════════════════════════════════════════════════╗%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s║           SESSION SUMMARY                        ║%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("%s╚══════════════════════════════════════════════════╝%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
    printf("\n%sTotal packets captured: %s%u%s\n\n", COLOR(C_WHITE), COLOR(C_BRIGHT_GREEN), session.count, COLOR(C_RESET));

    printf("%s%-8s %-18s %-10s %-20s%s\n", COLOR(C_BRIGHT_YELLOW), "Pkt ID", "Timestamp", "Length", "First 16 Bytes", COLOR(C_RESET));
    printf("%s%.*s%s\n", COLOR(C_WHITE), 80, "────────────────────────────────────────────────────────────────────────────────", COLOR(C_RESET));

    // show first 100 packets
    uint32_t display_count = (session.count < 100) ? session.count : 100;
    for (uint32_t i = 0; i < display_count; i++) {
        PacketInfo *pkt = &session.packets[i];
        char time_str[64];
        format_timestamp(pkt->timestamp, time_str, sizeof(time_str));

        printf("%s%-8u%s %-18s %-10u ", COLOR(C_BRIGHT_CYAN), pkt->packet_id, COLOR(C_RESET), time_str, pkt->caplen);
        for (uint32_t j = 0; j < 16 && j < pkt->caplen; j++) {
            printf("%02x ", pkt->data[j]);
        }
        printf("\n");
    }

    if (session.count > 100) {
        printf("%s... (%u more packets)%s\n", COLOR(C_WHITE), session.count - 100, COLOR(C_RESET));
    }

    printf("\n");

    // packet detail loop
    while (1) {
        printf("%s┌─[%sEnter Packet ID (0 to return)%s]%s\n", COLOR(C_BRIGHT_CYAN), COLOR(C_WHITE), COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));
        printf("%s└──>%s ", COLOR(C_BRIGHT_CYAN), COLOR(C_RESET));

        uint32_t pkt_id;
        if (scanf("%u", &pkt_id) != 1) {
            if (feof(stdin)) {
                printf("\n");
                return;
            }
            while (getchar() != '\n');
            printf("%s[!] Invalid input.%s\n", COLOR(C_RED), COLOR(C_RESET));
            continue;
        }
        while (getchar() != '\n');

        if (pkt_id == 0) {
            break;
        }

        if (pkt_id < 1 || pkt_id > session.count) {
            printf("%s[!] Invalid Packet ID. Must be between 1 and %u.%s\n", COLOR(C_RED), session.count, COLOR(C_RESET));
            continue;
        }

        display_packet_detail(pkt_id);

        printf("\n%s[ Press Enter to continue ]%s ", COLOR(C_BRIGHT_YELLOW), COLOR(C_RESET));
        if (getchar() == EOF) {
            printf("\n");
            return;
        }
    }
}
