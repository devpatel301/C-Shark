/*
 * cshark.h
 * Shared data structures and constants for C-Shark packet sniffer
 */

#ifndef CSHARK_H
#define CSHARK_H

#include <stdint.h>
#include <time.h>
#include <pcap.h>

// capture limits
#define MAX_PACKETS 10000
#define SNAP_LEN 65535

// packet info stored for each captured packet
typedef struct {
    uint32_t packet_id;         // sequential packet number
    struct timespec timestamp;  // capture time
    uint32_t caplen;           // captured length in bytes
    uint8_t data[SNAP_LEN];    // raw packet data
} PacketInfo;

// session holds all captured packets
typedef struct {
    PacketInfo packets[MAX_PACKETS];
    uint32_t count;
} PacketSession;

// global session accessed by all modules
extern PacketSession session;

// sniffer functions
void init_session(void);
void clear_session(void);
int select_device(char *device, size_t len);
int start_capture(const char *device);

// display functions
void display_menu(void);
int get_menu_choice(void);
int get_filter_choice(char *filter, size_t len);
void parse_and_display_packet(const uint8_t *data, uint32_t len, uint32_t pkt_id, struct timespec ts);
void display_packet_detail(uint32_t pkt_id);
void inspect_session(void);

#endif
