#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/udp.h>

unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    unsigned short result;
    for (sum = 0; len > 1; len -= 2) sum += *buf++;
    if (len == 1) sum += *(unsigned char*)buf;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    result = ~sum;
    return result;
}

int send_packet(int sock, uint8_t tos, int seq) {
    char packet[4096];
    memset(packet, 0, sizeof(packet));
    struct iphdr  *iph  = (struct iphdr *)packet;
    struct udphdr *udph = (struct udphdr *)(packet + sizeof(struct iphdr));
    char *data = packet + sizeof(struct iphdr) + sizeof(struct udphdr);
    const char *payload = "JEROME_TEST_PACKET";
    int payload_len = strlen(payload);
    memcpy(data, payload, payload_len);

    iph->ihl      = 5;
    iph->version  = 4;
    iph->tos      = tos;
    iph->tot_len  = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + payload_len);
    iph->id       = htons(seq);
    iph->ttl      = 64;
    iph->protocol = IPPROTO_UDP;
    iph->saddr    = inet_addr("127.0.0.1");
    iph->daddr    = inet_addr("10.0.0.2");
    iph->check    = checksum((unsigned short *)iph, sizeof(struct iphdr)/2);

    udph->source  = htons(12345);
    udph->dest    = htons(3002);
    udph->len     = htons(sizeof(struct udphdr) + payload_len);
    udph->check   = 0;

    struct sockaddr_in dest;
    dest.sin_family      = AF_INET;
    dest.sin_port        = htons(3002);
    dest.sin_addr.s_addr = inet_addr("127.0.0.1");

    return sendto(sock, packet, ntohs(iph->tot_len), 0,
                  (struct sockaddr *)&dest, sizeof(dest));
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("Usage: %s <tos_hex> <count>\n", argv[0]);
        printf("  ex: %s 0x10 10   (QFI3, 10 paquets)\n", argv[0]);
        printf("  ex: %s 0x00 10   (QFI1, 10 paquets)\n", argv[0]);
        return 1;
    }

    uint8_t tos   = (uint8_t)strtol(argv[1], NULL, 16);
    int     count = atoi(argv[2]);

    int sock;
    if ((sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP)) < 0) {
        perror("socket"); exit(EXIT_FAILURE);
    }
    int one = 1;
    setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

    printf("=== Envoi %d paquets TOS=0x%02x @ 10Hz vers SLC_U ===\n", count, tos);
    for (int i = 0; i < count; i++) {
        int r = send_packet(sock, tos, i);
        printf("Paquet %2d/%d  TOS=0x%02x  sent=%d\n", i+1, count, tos, r);
        usleep(100000);  // 100ms = 10Hz
    }
    printf("=== Done ===\n");
    close(sock);
    return 0;
}
