\#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <errno.h>
#include "SLC_C.h"

#define TUN_DEVICE "/dev/net/tun"

static int tun_alloc(char *dev) {
    struct ifreq ifr;
    int fd, err;
    if ((fd = open(TUN_DEVICE, O_RDWR)) < 0) {
        perror("Opening /dev/net/tun");
        return fd;
    }
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (*dev) strncpy(ifr.ifr_name, dev, IFNAMSIZ);
    if ((err = ioctl(fd, TUNSETIFF, (void *)&ifr)) < 0) {
        perror("ioctl(TUNSETIFF)");
        close(fd);
        return err;
    }
    strcpy(dev, ifr.ifr_name);
    printf("[SLC_test] TUN interface %s created\n", dev);
    return fd;
}

void *udp_thread(void *arg) {
    int sock;
    struct sockaddr_in addr, src_addr;
    socklen_t addrlen = sizeof(src_addr);

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(E2SL_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;
    bind(sock, (struct sockaddr *)&addr, sizeof(addr));
    printf("[SLC_test] Listening on UDP port %d\n", E2SL_PORT);

    while (1) {
        struct nr_sidelink_ctrl_element msg_in, msg_out;
        memset(&msg_in,  0, sizeof(msg_in));
        memset(&msg_out, 0, sizeof(msg_out));

        ssize_t n = recvfrom(sock, &msg_in, sizeof(msg_in), 0,
                             (struct sockaddr *)&src_addr, &addrlen);
        if (n < 0) { perror("recvfrom"); break; }

        switch (msg_in.type) {

            case NR_RRCReconfigurationRequest:
                printf("[SLC_test] Received RRCReconfigurationRequest\n");
                msg_out.type = NR_RRCReconfigurationAccept;
                msg_out.nr_sidelinkPrimitive.pc5_rrcreconfiguration_rsp =
                    NR_RRC_RECONFIGURATION_OK;
                sendto(sock, &msg_out, sizeof(msg_out), 0,
                       (struct sockaddr *)&src_addr, addrlen);
                printf("[SLC_test] Sent RRCReconfigurationAccept\n");

                memset(&msg_in, 0, sizeof(msg_in));
                recvfrom(sock, &msg_in, sizeof(msg_in), 0,
                         (struct sockaddr *)&src_addr, &addrlen);

                if (msg_in.type == NR_RRCReconfigurationSetup) {
                    printf("[SLC_test] Received RRCReconfigurationSetup\n");
                    printf("[SLC_test]   QFI=%d priority=%d\n",
                        msg_in.nr_sidelinkPrimitive.pc5_rrc_config
                              .sl_radioBearerConfig.slrb_Uu_ConfigIndex_r16,
                        msg_in.nr_sidelinkPrimitive.pc5_rrc_config
                              .sl_RLC_BearerConfig
                              .sl_MAC_LogicalChannelConfig_r16.sl_Priority_r16);
                } else {
                    printf("[SLC_test] ERROR: expected Setup, got type %d\n",
                           msg_in.type);
                    break;
                }
                memset(&msg_out, 0, sizeof(msg_out));
                msg_out.type = NR_RRCReconfigurationConfirm;
                msg_out.nr_sidelinkPrimitive.pc5_rrcreconfiguration_rsp =
                    NR_RRC_RECONFIGURATION_OK;
                sendto(sock, &msg_out, sizeof(msg_out), 0,
                       (struct sockaddr *)&src_addr, addrlen);
                printf("[SLC_test] Sent RRCReconfigurationConfirm\n");
                break;

            case NR_MACReconfigurationRequest:
                printf("[SLC_test] Received MACReconfigurationRequest\n");
                printf("[SLC_test]   action=%d sfid=0x%02x\n",
                    msg_in.nr_sidelinkPrimitive.pc5_scheduler_config.map.action,
                    msg_in.nr_sidelinkPrimitive.pc5_scheduler_config.map.sfid);
                memset(&msg_out, 0, sizeof(msg_out));
                msg_out.type = NR_MACReconfigurationConfirm;
                msg_out.nr_sidelinkPrimitive.pc5_scheduler_config.map.action =
                    msg_in.nr_sidelinkPrimitive.pc5_scheduler_config.map.action;
                msg_out.nr_sidelinkPrimitive.pc5_scheduler_config.map.sfid =
                    msg_in.nr_sidelinkPrimitive.pc5_scheduler_config.map.sfid;
                sendto(sock, &msg_out, sizeof(msg_out), 0,
                       (struct sockaddr *)&src_addr, addrlen);
                printf("[SLC_test] Sent MACReconfigurationConfirm\n");
                break;

            default:
                printf("[SLC_test] Unknown message type: %d\n", msg_in.type);
                break;
        }
    }
    close(sock);
    return NULL;
}

// thread to read packets from TUN and display them
void *tun_thread(void *arg) {
    int tun_fd = *(int *)arg;
    char buffer[1500];
    while (1) {
        int nread = read(tun_fd, buffer, sizeof(buffer));
        if (nread < 0) { perror("TUN read"); break; }
        struct iphdr *iph = (struct iphdr *)buffer;
        uint8_t slcu_hdr = iph->tos >> 2;
        uint8_t nas_qfi  = (slcu_hdr >> 3) & 0x07;
        uint8_t nas_pduid = slcu_hdr & 0x07;
        printf("[SLC_test][SDAP] RX %d bytes QFI=%d PDUID=%d\n",
               nread, nas_qfi, nas_pduid);
    }
    return NULL;
}

int main() {
    pthread_t slc_tid, tun_tid;
    char tun_name[IFNAMSIZ] = "oai0";

    // create TUN interface like real OAI
    int tun_fd = tun_alloc(tun_name);
    if (tun_fd < 0) {
        fprintf(stderr, "Failed to create TUN - running without TUN\n");
    } else {
        pthread_create(&tun_tid, NULL, tun_thread, &tun_fd);
    }

    // start SLC listener
    pthread_create(&slc_tid, NULL, udp_thread, NULL);
    printf("[SLC_test] Running - press Enter to quit\n");
    getchar();
    return 0;
}
