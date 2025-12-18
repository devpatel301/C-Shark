/*
 * sniffer.h
 * Packet capture and session management declarations
 */

#ifndef SNIFFER_H
#define SNIFFER_H

#include <stddef.h>

// initialize empty packet session
void init_session(void);

// clear all captured packets from session
void clear_session(void);

// show available interfaces and let user select one
// returns 0 on success, device name written to buffer
int select_device(char *device, size_t len);

// start capturing packets on specified device
// returns 0 on success, captures until Ctrl+C
int start_capture(const char *device);

#endif
