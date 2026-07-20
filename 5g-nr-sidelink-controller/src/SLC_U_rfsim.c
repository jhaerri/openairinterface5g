/*
 * SLC_U_rfsim.c - Sidelink Controller User Plane (RFSim version)
 *
 * Reads packets from slcu0 TUN/TAP interface, classifies by TOS+dest_ip,
 * tags QFI into the TOS field, and forwards to OAI via leaky bucket.
 *
 * Mappings received from SLC_C via UDP on port E1SL_PORT (4001).
 *
 * Usage:
 *   ./SLC_U_RF --mode tun|tap --in slcu0 --out oaitun_ue1
 *
 * Notes:
 *   - Must run inside the same network namespace as OAI and SLC_C
 *   - OAI owns oaitun_ue1 fd exclusively; --out will fail with EBUSY.
 *     In that case fd_out=-1 and the leaky bucket falls back to raw socket.
 *     Use the internal OAI QoS table (Option C) to avoid this conflict.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <arpa/inet.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <pthread.h>
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <signal.h>
#include <sys/un.h>
#include <sys/un.h>
#include <stdatomic.h>

/* ---- compile-time constants ---- */
#define E1SL_PORT      4001
#define MAX_BUFFER_SIZE 1500
#define MAX_BUCKETS    4
#define MAX_MAPPINGS   32
#define ETH_HEADER_LEN 14

/* ---- interface mode ---- */
typedef enum { MODE_TUN, MODE_TAP } iface_mode_t;
static iface_mode_t g_mode = MODE_TUN;          /* default TUN */
static char g_in_iface[IFNAMSIZ]  = "slcu0";
static char g_out_iface[IFNAMSIZ] = "oaitun_ue1";
static int  fd_in  = -1;
static int  fd_out = -1;

atomic_bool running = true;

void handle_sigint(int sig) {
    (void)sig;
    printf("\n[SLC_U] Shutting down...\n");
    running = false;
}

/* ---- TUN/TAP open ---- */
static int open_iface(const char *name, iface_mode_t mode) {
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) { perror("open /dev/net/tun"); return -1; }
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (mode == MODE_TAP ? IFF_TAP : IFF_TUN) | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("ioctl TUNSETIFF"); close(fd); return -1;
    }
    printf("[SLC_U] %s %s opened (fd=%d)\n",
           mode == MODE_TAP ? "TAP" : "TUN", name, fd);
    return fd;
}

/* ---- IP checksum ---- */
static unsigned short checksum(unsigned short *buf, int nwords) {
    unsigned long sum = 0;
    for (; nwords > 0; nwords--) sum += *buf++;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (unsigned short)(~sum);
}

/* ================================================================
 * QoS mapping table
 * Populated by SLC_C via UDP on port E1SL_PORT.
 * Must match the QoSMapping struct in SLC_C.h exactly.
 * ================================================================ */
typedef struct {
    uint8_t  action;    /* 0=add, 1=remove */
    uint8_t  tos;       /* raw IP TOS value from curl (hex parsed) */
    uint32_t dest_ip;   /* destination IP (network byte order)     */
    int      priority;  /* leaky bucket priority                   */
    uint8_t  qfi;       /* QoS Flow Identifier                     */
    uint8_t  pduid;     /* PDU session ID (always 0 for sidelink)  */
    double   leak_rate; /* leaky bucket drain rate (pkts/sec)      */
} QoSMapping;

static QoSMapping mappings[MAX_MAPPINGS];
static int        num_mappings = 0;
static pthread_mutex_t mappings_mutex = PTHREAD_MUTEX_INITIALIZER;

static void remove_mapping(uint8_t tos, uint32_t dest_ip) {
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].tos == tos && mappings[i].dest_ip == dest_ip) {
            for (int j = i; j < num_mappings - 1; j++)
                mappings[j] = mappings[j+1];
            num_mappings--;
            printf("[SLC_U] Removed mapping TOS=0x%02x\n", tos);
            break;
        }
    }
    pthread_mutex_unlock(&mappings_mutex);
}

/* Returns 1 and fills out params if mapping found, 0 otherwise. */
static int get_priority_mapping(uint8_t tos, uint32_t dest_ip,
                                int *priority, uint8_t *qfi,
                                uint8_t *pduid, double *leak_rate) {
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].tos == tos && mappings[i].dest_ip == dest_ip) {
            *priority  = mappings[i].priority;
            *qfi       = mappings[i].qfi;
            *pduid     = mappings[i].pduid;
            *leak_rate = mappings[i].leak_rate;
            pthread_mutex_unlock(&mappings_mutex);
            return 1;
        }
    }
    pthread_mutex_unlock(&mappings_mutex);
    return 0;
}

/* ================================================================
 * Leaky bucket
 * ================================================================ */
typedef struct {
    uint8_t buffer[MAX_BUFFER_SIZE];
    size_t  len;
} Packet;

typedef struct {
    Packet  *packets;
    int      capacity;
    int      size;
    int      head;
    int      tail;
    pthread_mutex_t mutex;
    pthread_cond_t  cond;
    bool     stop;
    int      sock_N3SL;  /* fallback raw socket when fd_out unavailable */
    double   leak_rate;
    pthread_t thread;
    int      priority;
} LeakyBucket;

typedef struct {
    LeakyBucket *buckets;
    int          num_buckets;
    int          capacity;
    pthread_mutex_t mutex;
} BucketManager;

static BucketManager bucket_manager;
static pthread_mutex_t socket_mutex = PTHREAD_MUTEX_INITIALIZER;
static int current_priority = -1;

/* forward declarations */
static LeakyBucket *find_or_create_bucket(int, double, int, bool *);
static void destroy_leaky_bucket(LeakyBucket *);
static void destroy_bucket_if_unused(int, double);

/* leak thread - drains one packet per leak interval */
static void *leak(void *arg) {
    LeakyBucket *bucket = (LeakyBucket *)arg;
    struct timespec interval = {
        .tv_sec  = 0,
        .tv_nsec = (long)(1.0 / bucket->leak_rate * 1e9)
    };

    while (running) {
        nanosleep(&interval, NULL); /* wait BEFORE sending */
        pthread_mutex_lock(&bucket->mutex);
        while (bucket->size == 0 && !bucket->stop && running)
            pthread_cond_wait(&bucket->cond, &bucket->mutex);

        if ((bucket->stop && bucket->size == 0) || !running) {
            pthread_mutex_unlock(&bucket->mutex);
            break;
        }

        if (bucket->size > 0) {
            Packet pkt = bucket->packets[bucket->head];
            bucket->head = (bucket->head + 1) % bucket->capacity;
            bucket->size--;
            pthread_mutex_unlock(&bucket->mutex);

            /* priority arbitration */
            pthread_mutex_lock(&socket_mutex);
            while (current_priority != -1 &&
                   current_priority > bucket->priority) {
                pthread_mutex_unlock(&socket_mutex);
                usleep(1000);
                pthread_mutex_lock(&socket_mutex);
            }
            current_priority = bucket->priority;
            pthread_mutex_unlock(&socket_mutex);

            /* ---- fix IP header pointer for TAP mode ----
             * In TAP mode the buffer starts with a 14-byte Ethernet header.
             * The IP header begins at buffer + ETH_HEADER_LEN.
             * TOS was already tagged in the main loop so we only need to
             * recompute the IP checksum here. */
            struct iphdr *liph;
            if (g_mode == MODE_TAP && pkt.len > ETH_HEADER_LEN)
                liph = (struct iphdr *)(pkt.buffer + ETH_HEADER_LEN);
            else
                liph = (struct iphdr *)pkt.buffer;

            liph->check = 0;
            liph->check = checksum((unsigned short *)liph,
                                   sizeof(struct iphdr) / 2);

            /* write tagged packet to output interface */
            ssize_t nw;
            if (fd_out >= 0) {
                nw = write(fd_out, pkt.buffer, pkt.len);
                if (nw > 0) printf("[SLC_U] write OK %zd bytes fd=%d\n", nw, fd_out);
                else perror("[SLC_U] write FAIL");
                if (nw > 0) printf("[SLC_U] write OK %zd bytes fd=%d\n", nw, fd_out);
                else perror("[SLC_U] write FAIL");
            } else {
                /* fallback: raw socket */
                struct sockaddr_in dst = {0};
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = liph->daddr;
                nw = sendto(bucket->sock_N3SL, pkt.buffer, pkt.len,
                            0, (struct sockaddr *)&dst, sizeof(dst));
            }

            if (nw < 0)
                perror("[SLC_U] write/sendto output");
            else
                printf("[SLC_U] Leaked %zd bytes (priority=%d qfi via TOS)\n",
                       nw, bucket->priority);
            /* timestamp log */
            struct timespec _ts;
            clock_gettime(CLOCK_MONOTONIC, &_ts);
            long _ms = _ts.tv_sec * 1000 + _ts.tv_nsec / 1000000;
            fprintf(stderr, "[PKT] t=%ldms QFI=%d\n", _ms, bucket->priority);

            pthread_mutex_lock(&socket_mutex);
            current_priority = -1;
            pthread_mutex_unlock(&socket_mutex);
        } else {
            pthread_mutex_unlock(&bucket->mutex);
        }
    }
    return NULL;
}

static bool add_packet(LeakyBucket *bucket, const char *data, size_t len) {
    pthread_mutex_lock(&bucket->mutex);
    if (bucket->size < bucket->capacity) {
        memcpy(bucket->packets[bucket->tail].buffer, data, len);
        bucket->packets[bucket->tail].len = len;
        bucket->tail = (bucket->tail + 1) % bucket->capacity;
        bucket->size++;
        pthread_cond_signal(&bucket->cond);
        pthread_mutex_unlock(&bucket->mutex);
        return true;
    }
    pthread_mutex_unlock(&bucket->mutex);
    return false;  /* bucket full - drop */
}

static void init_leaky_bucket(LeakyBucket *b, int cap, double rate,
                               int sock_fd, int prio) {
    b->packets  = malloc(cap * sizeof(Packet));
    b->capacity = cap;
    b->size = b->head = b->tail = 0;
    b->stop = false;
    b->sock_N3SL = sock_fd;
    b->leak_rate = rate;
    b->priority  = prio;
    pthread_mutex_init(&b->mutex, NULL);
    pthread_cond_init(&b->cond, NULL);
    pthread_create(&b->thread, NULL, leak, b);
}

static LeakyBucket *find_or_create_bucket(int priority, double rate,
                                           int sock_fd, bool *created) {
    pthread_mutex_lock(&bucket_manager.mutex);
    for (int i = 0; i < bucket_manager.num_buckets; i++) {
        if (bucket_manager.buckets[i].priority == priority &&
            bucket_manager.buckets[i].leak_rate == rate) {
            pthread_mutex_unlock(&bucket_manager.mutex);
            *created = false;
            return &bucket_manager.buckets[i];
        }
    }
    if (bucket_manager.num_buckets == bucket_manager.capacity) {
        bucket_manager.capacity *= 2;
        bucket_manager.buckets = realloc(bucket_manager.buckets,
                                         bucket_manager.capacity *
                                         sizeof(LeakyBucket));
    }
    LeakyBucket *b = &bucket_manager.buckets[bucket_manager.num_buckets];
    init_leaky_bucket(b, 1, rate, sock_fd, priority);
    bucket_manager.num_buckets++;
    *created = true;
    pthread_mutex_unlock(&bucket_manager.mutex);
    printf("[SLC_U] Created bucket priority=%d rate=%.1f\n", priority, rate);
    return b;
}

static void destroy_leaky_bucket(LeakyBucket *b) {
    pthread_mutex_lock(&b->mutex);
    b->stop = true;
    pthread_cond_signal(&b->cond);
    pthread_mutex_unlock(&b->mutex);
    pthread_join(b->thread, NULL);
    free(b->packets);
}

static void destroy_bucket_if_unused(int priority, double rate) {
    pthread_mutex_lock(&bucket_manager.mutex);
    bool used = false;
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].priority == priority &&
            mappings[i].leak_rate == rate) { used = true; break; }
    }
    pthread_mutex_unlock(&mappings_mutex);

    if (!used) {
        for (int i = 0; i < bucket_manager.num_buckets; i++) {
            if (bucket_manager.buckets[i].priority == priority &&
                bucket_manager.buckets[i].leak_rate == rate) {
                destroy_leaky_bucket(&bucket_manager.buckets[i]);
                for (int j = i; j < bucket_manager.num_buckets - 1; j++)
                    bucket_manager.buckets[j] = bucket_manager.buckets[j+1];
                bucket_manager.num_buckets--;
                break;
            }
        }
    }
    pthread_mutex_unlock(&bucket_manager.mutex);
}

static void init_bucket_manager(int cap) {
    bucket_manager.buckets     = malloc(cap * sizeof(LeakyBucket));
    bucket_manager.num_buckets = 0;
    bucket_manager.capacity    = cap;
    pthread_mutex_init(&bucket_manager.mutex, NULL);
}

static void destroy_all_buckets(void) {
    pthread_mutex_lock(&bucket_manager.mutex);
    for (int i = 0; i < bucket_manager.num_buckets; i++)
        destroy_leaky_bucket(&bucket_manager.buckets[i]);
    free(bucket_manager.buckets);
    bucket_manager.num_buckets = bucket_manager.capacity = 0;
    pthread_mutex_unlock(&bucket_manager.mutex);
    pthread_mutex_destroy(&bucket_manager.mutex);
}

/* ================================================================
 * SLC_C listener thread
 * Receives QoSMapping structs from SLC_C on UDP port E1SL_PORT.
 * Must run INSIDE the same namespace as SLC_C.
 * ================================================================ */
static void *slc_c_thread(void *arg) {
    int sock_N3SL = *(int *)arg;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("[SLC_U] socket E1SL"); return NULL; }

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(E1SL_PORT),
        .sin_addr.s_addr = INADDR_ANY
    };
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[SLC_U] bind E1SL"); close(sock); return NULL;
    }

    /* set receive timeout so the thread can notice running=false */
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    printf("[SLC_U] Listening for SLC_C mappings on port %d\n", E1SL_PORT);

    while (running) {
        QoSMapping m;
        ssize_t n = recv(sock, &m, sizeof(m), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue; /* timeout */
            perror("[SLC_U] recv E1SL"); continue;
        }
        if ((size_t)n < sizeof(m)) {
            fprintf(stderr, "[SLC_U] Short recv %zd < %zu, ignored\n",
                    n, sizeof(m));
            continue;
        }

        printf("[SLC_U] Mapping received: action=%u TOS=0x%02x IP=%s "
               "priority=%d QFI=%u PDUID=%u rate=%.1f\n",
               m.action, m.tos,
               inet_ntoa(*(struct in_addr *)&m.dest_ip),
               m.priority, m.qfi, m.pduid, m.leak_rate);

        if (m.action == 0) {
            /* add mapping */
            pthread_mutex_lock(&mappings_mutex);
            bool exists = false;
            for (int i = 0; i < num_mappings; i++) {
                if (mappings[i].tos == m.tos &&
                    mappings[i].dest_ip == m.dest_ip) {
                    mappings[i] = m;   /* update existing */
                    exists = true; break;
                }
            }
            if (!exists && num_mappings < MAX_MAPPINGS)
                mappings[num_mappings++] = m;
            pthread_mutex_unlock(&mappings_mutex);

            if (!exists) {
                bool created;
                find_or_create_bucket(m.priority, m.leak_rate,
                                      sock_N3SL, &created);
            }
        } else if (m.action == 1) {
            remove_mapping(m.tos, m.dest_ip);
            destroy_bucket_if_unused(m.priority, m.leak_rate);
        } else {
            fprintf(stderr, "[SLC_U] Unknown action %u\n", m.action);
        }
    }
    close(sock);
    return NULL;
}

/* ================================================================
 * main
 * ================================================================ */
int main(int argc, char *argv[]) {

    /* argument parsing */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i+1 < argc) {
            i++;
            if (strcmp(argv[i], "tap") == 0)
                g_mode = MODE_TAP;
            else if (strcmp(argv[i], "tun") == 0)
                g_mode = MODE_TUN;
            else { fprintf(stderr, "Unknown mode %s\n", argv[i]); exit(1); }
        } else if (strcmp(argv[i], "--in") == 0 && i+1 < argc) {
            strncpy(g_in_iface,  argv[++i], IFNAMSIZ-1);
        } else if (strcmp(argv[i], "--out") == 0 && i+1 < argc) {
            strncpy(g_out_iface, argv[++i], IFNAMSIZ-1);
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--mode tun|tap] [--in <iface>] [--out <iface>]\n",
                   argv[0]);
            return 0;
        }
    }

    signal(SIGINT, handle_sigint);

    printf("[SLC_U] Mode: %s | In: %s | Out: %s\n",
           g_mode == MODE_TAP ? "TAP" : "TUN",
           g_in_iface, g_out_iface);

    /* open input interface - must succeed */
    fd_in = open_iface(g_in_iface, g_mode);
    if (fd_in < 0) {
        fprintf(stderr, "[SLC_U] Fatal: cannot open input %s\n", g_in_iface);
        exit(1);
    }

    /* open output interface - OAI may own it; failure is non-fatal */
    fd_out = open_iface(g_out_iface, g_mode);
    if (fd_out < 0) {
        /* SCM_RIGHTS: receive OAI TUN fd via Unix socket */
        int scm_sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (scm_sock >= 0) {
            struct sockaddr_un sa;
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            const char *scm_idx = getenv("SCM_IDX");
            char scm_path[64];
            snprintf(scm_path, sizeof(scm_path), "/tmp/oai_fd_sock_%s", scm_idx ? scm_idx : "0");
            strncpy(sa.sun_path, scm_path, sizeof(sa.sun_path)-1);
            if (connect(scm_sock, (struct sockaddr*)&sa, sizeof(sa)) == 0) {
                union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
                char dummy = 0;
                struct iovec iov = { &dummy, 1 };
                struct msghdr mh;
                memset(&mh, 0, sizeof(mh));
                mh.msg_iov = &iov;
                mh.msg_iovlen = 1;
                mh.msg_control = u.buf;
                mh.msg_controllen = sizeof(u.buf);
                if (recvmsg(scm_sock, &mh, 0) > 0) {
                    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
                    if (cm && cm->cmsg_type == SCM_RIGHTS) {
                        memcpy(&fd_out, CMSG_DATA(cm), sizeof(int));
                        printf("[SLC_U] Opened OAI TUN via SCM_RIGHTS (fd=%d)\n", fd_out);
                    }
                }
                /* Send fd_in to OAI on same connection */
                union { char buf2[CMSG_SPACE(sizeof(int))]; struct cmsghdr align2; } u2;
                char dummy2 = 0;
                struct iovec iov2 = { &dummy2, 1 };
                struct msghdr mh2;
                memset(&mh2, 0, sizeof(mh2));
                mh2.msg_iov = &iov2;
                mh2.msg_iovlen = 1;
                mh2.msg_control = u2.buf2;
                mh2.msg_controllen = sizeof(u2.buf2);
                struct cmsghdr *cm2 = CMSG_FIRSTHDR(&mh2);
                cm2->cmsg_level = SOL_SOCKET;
                cm2->cmsg_type = SCM_RIGHTS;
                cm2->cmsg_len = CMSG_LEN(sizeof(int));
                memcpy(CMSG_DATA(cm2), &fd_in, sizeof(int));
                int sr = sendmsg(scm_sock, &mh2, 0);
                printf("[SLC_U] Sent fd_in=%d to OAI (ret=%d)\n", fd_in, sr);
                if (sr < 0) perror("[SLC_U] sendmsg fd_in");
            }
            close(scm_sock);
        }
    }
    if (fd_out < 0) {
        fprintf(stderr, "[SLC_U] Warning: cannot open output %s "
                "(OAI may own it). Falling back to raw socket.\n",
                g_out_iface);
    }


    /* fallback raw socket for output when fd_out unavailable */
    int sock_N3SL = -1;
    if (fd_out < 0) {
        sock_N3SL = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (sock_N3SL < 0)
            perror("[SLC_U] raw socket fallback");
        else {
            int one = 1;
            setsockopt(sock_N3SL, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
            setsockopt(sock_N3SL, SOL_SOCKET, SO_BINDTODEVICE, g_out_iface, strlen(g_out_iface)+1);
        }
    }

    /* start SLC_C listener AFTER sock_N3SL is initialised */
    pthread_t slc_c_tid;
    pthread_create(&slc_c_tid, NULL, slc_c_thread, &sock_N3SL);

    init_bucket_manager(MAX_BUCKETS);

    /* ---- main packet loop ---- */
    char buffer[MAX_BUFFER_SIZE];
    while (running) {
        ssize_t len = read(fd_in, buffer, sizeof(buffer));
        if (len < 0) {
            if (errno == EINTR) continue;
            perror("[SLC_U] read"); continue;
        }

        /* ---- frame parsing: extract IP header ---- */
        struct iphdr *iph;
        if (g_mode == MODE_TAP) {
            if (len < ETH_HEADER_LEN) goto passthrough;
            uint16_t eth_type = ntohs(*(uint16_t *)(buffer + 12));
            if (eth_type != 0x0800) {
                /* non-IP (ARP, batman OGM 0x4305, etc.) - forward unchanged */
                printf("[SLC_U] Non-IP ethertype=0x%04x, passthrough\n",
                       eth_type);
                goto passthrough;
            }
            if (len < ETH_HEADER_LEN + (ssize_t)sizeof(struct iphdr))
                goto passthrough;
            iph = (struct iphdr *)(buffer + ETH_HEADER_LEN);
        } else {
            if (len < (ssize_t)sizeof(struct iphdr)) goto passthrough;
            iph = (struct iphdr *)buffer;
        }

        {
            uint8_t  raw_tos = iph->tos;
            uint32_t dest_ip = iph->daddr;
            struct in_addr dst_a; dst_a.s_addr = dest_ip;

            struct in_addr src_a;
            src_a.s_addr = iph->saddr;

            printf("[SLC_U][DEBUG] ver=%u ihl=%u proto=%u src=%s dst=%s raw_tos=0x%02x first_bytes=%02x %02x %02x %02x\\n",
                   iph->version,
                   iph->ihl,
                   iph->protocol,
                   inet_ntoa(src_a),
                   inet_ntoa(dst_a),
                   raw_tos,
                   ((unsigned char *)iph)[0],
                   ((unsigned char *)iph)[1],
                   ((unsigned char *)iph)[2],
                   ((unsigned char *)iph)[3]);

            printf("[SLC_U] Packet → %s TOS=0x%02x\n",
                   inet_ntoa(dst_a), raw_tos);

            int     priority  = 0;
            uint8_t qfi       = 0;
            uint8_t pduid     = 0;
            double  leak_rate = 1.0;

            if (get_priority_mapping(raw_tos, dest_ip,
                                     &priority, &qfi, &pduid, &leak_rate)) {
                printf("[SLC_U] Match → QFI=%u PDUID=%u priority=%d "
                       "rate=%.1f\n", qfi, pduid, priority, leak_rate);
            } else {
                printf("[SLC_U] No mapping (num_mappings=%d) "
                       "→ default QFI=0\n", num_mappings);
                /* packet still forwarded with QFI=0 (default bearer) */
            }

            /* encode QFI + PDUID into TOS field
             * slcu_hdr = [QFI(3bits) | PDUID(3bits)]
             * TOS      = [slcu_hdr(6bits) | ECN(2bits)] */
            uint8_t slcu_hdr = ((qfi & 0x07) << 3) | (pduid & 0x07);
            iph->tos = (iph->tos & 0x03) | (slcu_hdr << 2);

            bool created;
            LeakyBucket *bucket = find_or_create_bucket(priority, leak_rate,
                                                         sock_N3SL, &created);
            add_packet(bucket, buffer, (size_t)len);
            continue;
        }

passthrough:
        if (fd_out >= 0)
            write(fd_out, buffer, len);
    }

    destroy_all_buckets();
    pthread_join(slc_c_tid, NULL);
    if (fd_in  >= 0) close(fd_in);
    if (fd_out >= 0) close(fd_out);
    if (sock_N3SL >= 0) close(sock_N3SL);
    printf("[SLC_U] Shutdown complete.\n");
    return 0;
}
