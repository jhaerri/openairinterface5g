#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip.h>   // struct iphdr
#include <netinet/udp.h>  // struct udphdr

// Checksum calculation for IP header
unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    unsigned short result;

    for (sum = 0; len > 1; len -= 2)
        sum += *buf++;
    if (len == 1)
        sum += *(unsigned char*)buf;

    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    result = ~sum;
    return result;
}

int main() {
    int sock;
    char packet[4096];
    struct iphdr *iph = (struct iphdr *)packet;
    struct udphdr *udph = (struct udphdr *)(packet + sizeof(struct iphdr));
    char *data = packet + sizeof(struct iphdr) + sizeof(struct udphdr);
    const char *payload = "Hello over raw IP!";
    int payload_len = strlen(payload);

    // Create raw socket
    if ((sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP)) < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    // Tell kernel we provide our own IP header
    int one = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("setsockopt");
        close(sock);
        exit(EXIT_FAILURE);
    }

    // Zero out packet buffer
    memset(packet, 0, sizeof(packet));

    // Copy payload
    memcpy(data, payload, payload_len);

    // Fill in IP header
    iph->ihl = 5;
    iph->version = 4;
    iph->tos = 0x10;   // Example TOS value
    iph->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + payload_len);
    iph->id = htons(54321);
    iph->frag_off = 0;
    iph->ttl = 64;
    iph->protocol = IPPROTO_UDP;
    iph->saddr = inet_addr("127.0.0.1");  // source IP
    iph->daddr = inet_addr("127.0.0.1");  // destination IP
   // iph->check = checksum((unsigned short *)packet, sizeof(struct iphdr));
    iph->check = checksum((unsigned short *)iph, sizeof(struct iphdr)/2);
    
    // Fill in UDP header
    udph->source = htons(12345);
    udph->dest = htons(3002);
    udph->len = htons(sizeof(struct udphdr) + payload_len);
    udph->check = 0; // skipping UDP checksum for simplicity

    // Destination struct
    struct sockaddr_in dest;
    dest.sin_family = AF_INET;
    //dest.sin_port = udph->dest;
    dest.sin_port = htons(3002);
    dest.sin_addr.s_addr = iph->daddr;

    // Send packet
    if (sendto(sock, packet, ntohs(iph->tot_len), 0,
               (struct sockaddr *)&dest, sizeof(dest)) < 0) {
        perror("sendto");
        close(sock);
        exit(EXIT_FAILURE);
    }

    struct in_addr lsrc_addr, ldst_addr;
    lsrc_addr.s_addr = iph->saddr;
    ldst_addr.s_addr = iph->daddr;
    printf("Source: %s\n", inet_ntoa(lsrc_addr));
    printf("Destination: %s\n", inet_ntoa(ldst_addr));
    printf("TOS: 0x%02x (%d)\n", iph->tos, iph->tos);

    close(sock);
    return 0;
}
