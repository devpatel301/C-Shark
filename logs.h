/*
 * logs.h
 * Display and protocol parsing function declarations
 */

#ifndef LOGS_H
#define LOGS_H

#include <stdint.h>
#include <time.h>
#include <stddef.h>

// show main menu banner and options
void display_menu(void);

// get user menu selection, returns choice or -1 on EOF
int get_menu_choice(void);

// show filter menu and get selection
// writes BPF filter string to buffer, returns 0 on success
int get_filter_choice(char *filter, size_t len);

// parse packet and display summary line
void parse_and_display_packet(const uint8_t *data, uint32_t len, uint32_t pkt_id, struct timespec ts);

// show detailed layer by layer analysis of packet
void display_packet_detail(uint32_t pkt_id);

// interactive session browser, list packets and inspect
void inspect_session(void);

#endif
