/*
 * main.c
 * C-Shark entry point and main menu loop
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

#include "cshark.h"
#include "sniffer.h"
#include "logs.h"

// currently selected network interface
static char current_device[256] = "";

// handle ctrl c in main menu (just ignore it)
static void main_sigint_handler(int sig) {
    (void)sig;
    printf("\n");
}

int main(void) {
    // need root for raw sockets
    if (geteuid() != 0) {
        fprintf(stderr, "Error: C-Shark requires root privileges\n");
        fprintf(stderr, "Run with: sudo ./cshark\n");
        return 1;
    }

    init_session();

    // set up signal handler for main menu
    struct sigaction sa;
    sa.sa_handler = main_sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);

    // main menu loop
    while (1) {
        display_menu();
        int choice = get_menu_choice();

        if (choice == -1) {
            // ctrl d pressed, exit
            printf("\nGoodbye!\n");
            break;
        }

        switch (choice) {
            case 1:
                // start capture
                if (current_device[0] == '\0') {
                    if (select_device(current_device, sizeof(current_device)) != 0) {
                        printf("\n[!] No device selected\n");
                        break;
                    }
                }
                start_capture(current_device);
                break;

            case 2:
                // inspect captured packets
                inspect_session();
                break;

            case 3:
                // clear session
                clear_session();
                printf("\n[*] Session cleared\n");
                break;

            case 0:
                // exit
                printf("\nGoodbye!\n");
                return 0;

            default:
                printf("\n[!] Invalid option\n");
                break;
        }
    }

    return 0;
}
