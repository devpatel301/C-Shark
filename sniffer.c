/*
 * sniffer.c
 * Packet capture engine and session management
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <pcap.h>

#include "cshark.h"
#include "sniffer.h"
#include "logs.h"

// global packet session
PacketSession session;

// pcap handle for active capture
static pcap_t *pcap_handle = NULL;

// flag to stop capture on ctrl c
static volatile sig_atomic_t stop_capture = 0;

// initialize empty session
void init_session(void) {
    memset(&session, 0, sizeof(session));
    session.count = 0;
}

// clear all packets from session
void clear_session(void) {
    session.count = 0;
}

// add packet to session storage
static void add_packet(const uint8_t *data, uint32_t len, struct timespec ts) {
    if (session.count >= MAX_PACKETS) {
        return;  // session full
    }

    PacketInfo *pkt = &session.packets[session.count];
    pkt->packet_id = session.count + 1;
    pkt->timestamp = ts;
    pkt->caplen = (len > SNAP_LEN) ? SNAP_LEN : len;
    memcpy(pkt->data, data, pkt->caplen);

    session.count++;
}

// signal handler to stop capture
static void stop_capture_handler(int sig) {
    (void)sig;
    stop_capture = 1;
    if (pcap_handle) {
        pcap_breakloop(pcap_handle);
    }
}

// callback for each captured packet
static void packet_handler(u_char *user, const struct pcap_pkthdr *hdr, const u_char *data) {
    (void)user;

    if (stop_capture) {
        return;
    }

    // get timestamp
    struct timespec ts;
    ts.tv_sec = hdr->ts.tv_sec;
    ts.tv_nsec = hdr->ts.tv_usec * 1000;

    // store packet
    add_packet(data, hdr->caplen, ts);

    // display summary
    parse_and_display_packet(data, hdr->caplen, session.count, ts);
}

// list network interfaces and let user choose
int select_device(char *device, size_t len) {
    pcap_if_t *alldevs, *d;
    char errbuf[PCAP_ERRBUF_SIZE];

    // find all devices
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return -1;
    }

    if (alldevs == NULL) {
        fprintf(stderr, "No network interfaces found\n");
        return -1;
    }

    // display device list
    printf("\n\033[1;36m╔══════ AVAILABLE INTERFACES ══════╗\033[0m\n\n");

    int count = 0;
    for (d = alldevs; d != NULL; d = d->next) {
        count++;
        printf("  \033[1;33m[%d]\033[0m %s", count, d->name);
        if (d->description) {
            printf(" \033[0;37m(%s)\033[0m", d->description);
        }
        printf("\n");
    }
    printf("  \033[1;33m[0]\033[0m Cancel\n\n");

    // get user selection
    printf("\033[1;36m┌─[\033[0mSelect Interface\033[1;36m]\033[0m\n");
    printf("\033[1;36m└──>\033[0m ");

    int choice;
    if (scanf("%d", &choice) != 1) {
        while (getchar() != '\n');
        pcap_freealldevs(alldevs);
        return -1;
    }
    while (getchar() != '\n');

    if (choice == 0 || choice < 0 || choice > count) {
        pcap_freealldevs(alldevs);
        return -1;
    }

    // find selected device
    d = alldevs;
    for (int i = 1; i < choice; i++) {
        d = d->next;
    }

    strncpy(device, d->name, len - 1);
    device[len - 1] = '\0';

    printf("\n\033[1;32m[*] Selected: %s\033[0m\n", device);

    pcap_freealldevs(alldevs);
    return 0;
}

// start packet capture on device
int start_capture(const char *device) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char filter[256] = "";

    // get filter from user
    int filter_result = get_filter_choice(filter, sizeof(filter));
    if (filter_result == -2) {
        // ctrl d
        return -1;
    }

    // open device for capture
    pcap_handle = pcap_open_live(device, SNAP_LEN, 1, 1000, errbuf);
    if (pcap_handle == NULL) {
        fprintf(stderr, "Error opening device: %s\n", errbuf);
        return -1;
    }

    // compile and apply filter if specified
    if (filter[0] != '\0') {
        struct bpf_program fp;
        if (pcap_compile(pcap_handle, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            fprintf(stderr, "Error compiling filter: %s\n", pcap_geterr(pcap_handle));
            pcap_close(pcap_handle);
            pcap_handle = NULL;
            return -1;
        }
        if (pcap_setfilter(pcap_handle, &fp) == -1) {
            fprintf(stderr, "Error setting filter: %s\n", pcap_geterr(pcap_handle));
            pcap_freecode(&fp);
            pcap_close(pcap_handle);
            pcap_handle = NULL;
            return -1;
        }
        pcap_freecode(&fp);
        printf("\n\033[1;32m[*] Filter applied: %s\033[0m\n", filter);
    }

    printf("\n\033[1;36m╔══════ CAPTURING ON %s ══════╗\033[0m\n\n", device);
    printf("Press Ctrl+C to stop capture and return to menu\n\n");

    // set up stop handler
    stop_capture = 0;
    signal(SIGINT, stop_capture_handler);

    // start capture loop
    pcap_loop(pcap_handle, -1, packet_handler, NULL);

    pcap_close(pcap_handle);
    pcap_handle = NULL;

    printf("\n\033[1;33mCapture stopped. Captured %u packets.\033[0m\n\n", session.count);

    return 0;
}
