#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <pthread.h>
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <signal.h>
#include <stdatomic.h>

#define SLC_U_PORT 3002       // Port to listen on for the SLC_U user plane
#define SLC_U_IP "127.0.0.1"
#define E1SL_PORT 4001       // Port to listen on for the SLC_U user plane
#define MAX_BUFFER_SIZE 1500 // max IP packet size
#define MAX_BUCKETS 4  // e.g., for 4 priority levels
#define PDU_SESSION_ID 10       // PDU Session ID fixed value
#define MAX_MAPPINGS 32      // TODO: adjust 

const char *iface = "oai0"; // will be overwritten on command line

atomic_bool running = true;  // Global flag to control program execution

void handle_sigint(int sig) {
    printf("\nReceived SIGINT (Ctrl+C). Shutting down gracefully...\n");
    running = false;  // Signal threads to stop
}

/* 
 ******************************************
 * Begin: Function Declaration for
 * Leaky Bucket part of the SLC_U 
 *
 ******************************************
*/

typedef struct {
    uint8_t buffer[MAX_BUFFER_SIZE];
    size_t len;
} Packet;

typedef struct {
    Packet *packets;
    int capacity;
    int size;
    int head;
    int tail;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    bool stop;
    int sock_N3SL;
    double leak_rate;  // e.g., packets per second
    pthread_t thread;
    int priority;  // 0 = lowest, 3 = highest
} LeakyBucket;


typedef struct {
    LeakyBucket *buckets;
    int num_buckets;
    int capacity;
    pthread_mutex_t mutex;  // Protects the buckets array
} BucketManager;

// Create the dynamic buckete manager 
BucketManager bucket_manager;

// Global socket mutex and priority queue
pthread_mutex_t socket_mutex = PTHREAD_MUTEX_INITIALIZER; // to make sure that two buckets cannot access the TUN at the same time
int current_priority = -1;  // -1 = no bucket currently sending
// forward declaration...
LeakyBucket *find_or_create_bucket(int, double, int, bool*);
void destroy_leaky_bucket(LeakyBucket *);
void destroy_bucket_if_unused(int, double);

// Simple IP checksum
unsigned short checksum(unsigned short *buf, int nwords) {
    unsigned long sum = 0;
    for (; nwords > 0; nwords--) sum += *buf++;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (unsigned short)(~sum);
}

/* 
 ******************************************
 * End: Functio Declaration for
 * Leaky Bucket part of the SLC_U 
 *
 ******************************************
*/


/* 
 ******************************************
 * Begin: Function Declaration for 
 *        SLC_C socket thread 
 *
 ******************************************
*/
typedef struct {
    uint8_t action;        // 0 = add, 1 = remove
    uint8_t tos;            // Type of Service (QoS) field
    uint32_t dest_ip;       // Destination IP (network byte order)
    int priority;           // Priority (bucket ID)
    uint8_t qfi;            // QoS Flow Identifier
    uint8_t pduid;          // PDUSession ID
    double leak_rate;       // Leak rate (packets per second): target the GBR of a 5QI
} QoSMapping;

QoSMapping mappings[MAX_MAPPINGS];
int num_mappings = 0;
pthread_mutex_t mappings_mutex = PTHREAD_MUTEX_INITIALIZER;

void remove_mapping(uint8_t, uint32_t);

/* 
 ******************************************
 * end: Function Declaration for 
 *        SLC_C socket thread 
 *
 ******************************************
*/



/* 
 ******************************************
 * Begin: SLC_C socket thread 
 *
 ******************************************
*/
void *slc_c_thread(void *arg) {
    int sock_N3SL = *(int *)arg;
    int sock_E1SL = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(E1SL_PORT),  
        .sin_addr.s_addr = INADDR_ANY
    };

    bind(sock_E1SL, (struct sockaddr *)&addr, sizeof(addr));

    while (running) {
        if (sock_E1SL == -1) {
            if (!running) 
              break;  // Exit if stopped by SIGINT
            perror("recv");
            continue;
        }
        
        QoSMapping mapping;
        recv(sock_E1SL, &mapping, sizeof(mapping), 0);
	
	if (mapping.action == 0) {
 	  bool mapping_exists = false;
          pthread_mutex_lock(&mappings_mutex);
          // check if the mapping already exists
          for (int i = 0; i < num_mappings; i++) {
            if (mappings[i].tos == mapping.tos &&
                mappings[i].dest_ip == mapping.dest_ip) {
                mapping_exists = true;
                break;
            }
          }
          // Create a new mapping
          if (!mapping_exists && num_mappings < MAX_MAPPINGS) {
            mappings[num_mappings++] = mapping;
            printf("Added mapping: ToS=%u, IP=%s, Priority=%d, QFI=%u, leakRate=%f\n",
                   mapping.tos, inet_ntoa(*(struct in_addr *)&mapping.dest_ip),
                   mapping.priority, mapping.qfi, mapping.leak_rate);
          }
          pthread_mutex_unlock(&mappings_mutex);
          printf("mutex unlocked\n");
          // only create a bucket is the mapping did not already exist
          if (!mapping_exists) {
            bool bucket_created;
            printf("calling find_or_create_bucket\n");
            LeakyBucket *bucket = find_or_create_bucket(mapping.priority, mapping.leak_rate, *(int *)arg, &bucket_created);
            printf("done...\n");
            if (bucket_created) {
              printf("Created new bucket: Priority=%d, Rate=%.1f\n",mapping.priority, mapping.leak_rate);
            }
          }
        }
        else if (mapping.action == 1) {
          // Remove mapping
          remove_mapping(mapping.tos, mapping.dest_ip);
          destroy_bucket_if_unused(mapping.priority, mapping.leak_rate);
        }
        else {
          printf("SLC_U - slc_c_thread - invalid E1SL action command %d \n",mapping.action);
        }
    }
    close(sock_E1SL);
    return NULL;
}

int get_priority_mapping(uint8_t tos, uint32_t dest_ip, int *priority, uint8_t *qfi, uint8_t *pduid, double *leak_rate) {
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].tos == tos && mappings[i].dest_ip == dest_ip) {
            *priority = mappings[i].priority;
            *qfi = mappings[i].qfi;
            *pduid = mappings[i].pduid;
            *leak_rate = mappings[i].leak_rate;
            pthread_mutex_unlock(&mappings_mutex);
            return 1;  // Success
        }
    }
    pthread_mutex_unlock(&mappings_mutex);
    return 0;  // No mapping found
}

void remove_mapping(uint8_t tos, uint32_t dest_ip) {
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].tos == tos && mappings[i].dest_ip == dest_ip) {
            // Shift remaining mappings to fill the gap
            for (int j = i; j < num_mappings - 1; j++) {
                mappings[j] = mappings[j + 1];
            }
            num_mappings--;
            printf("Removed mapping: ToS=%u, IP=%s\n",
                   tos, inet_ntoa(*(struct in_addr *)&dest_ip));
            break;
        }
    }
    pthread_mutex_unlock(&mappings_mutex);
}

/* 
 ******************************************
 * End: SLC_C socket thread 
 *
 ******************************************
*/

/* 
 ******************************************
 * Begin: Leaky Bucket part of the SLC_U
 *
 ******************************************
*/


// bucket main leak function...
void *leak(void *arg) {
    LeakyBucket *bucket = (LeakyBucket *)arg;

    double interval_sec = 1.0 / bucket->leak_rate;
    struct timespec leak_interval = {
        .tv_sec = (time_t)interval_sec,
        .tv_nsec = (long)((interval_sec - (time_t)interval_sec) * 1000000000L)
    };

    while (running) {
        pthread_mutex_lock(&bucket->mutex);

        while (bucket->size == 0 && !bucket->stop && running) {
            pthread_cond_wait(&bucket->cond, &bucket->mutex);
        }

        if ((bucket->stop && bucket->size == 0) || !running) {
            pthread_mutex_unlock(&bucket->mutex);
            break;
        }

        if (bucket->size > 0) {
            /*
             * Important:
             * Sleep BEFORE removing the packet from the bucket.
             * This keeps the bucket occupied during the leak interval.
             * If new packets arrive while capacity=1, they are dropped.
             */
            pthread_mutex_unlock(&bucket->mutex);

            nanosleep(&leak_interval, NULL);

            pthread_mutex_lock(&bucket->mutex);

            if (bucket->size == 0) {
                pthread_mutex_unlock(&bucket->mutex);
                continue;
            }

            Packet packet = bucket->packets[bucket->head];
            bucket->head = (bucket->head + 1) % bucket->capacity;
            bucket->size--;

            printf("Leaked packet (len=%zu) from bucket (rate=%.1f)\n",
                   packet.len, bucket->leak_rate);

            pthread_mutex_unlock(&bucket->mutex);

            // Wait for socket access based on priority
            // mechanism to ensure the strick priority order access to the TUN IF (so that if a low and a high priority bucket leak at the same time,
            // the high priority gets access first.
            pthread_mutex_lock(&socket_mutex);
            while (current_priority != -1 && current_priority > bucket->priority) {
                // Wait if a higher-priority bucket is sending
                pthread_mutex_unlock(&socket_mutex);
                usleep(1000);  // Small delay to avoid busy-waiting
                pthread_mutex_lock(&socket_mutex);
            }
            // Mark this bucket as the current sender
            current_priority = bucket->priority;
            pthread_mutex_unlock(&socket_mutex);

            //aquire the lock to avoid joint access between different buckets
            //pthread_mutex_lock(&socket_mutex);

            // dirty trick to replace the local IP with the TUN IP addresses
            struct iphdr *liph = (struct iphdr *)packet.buffer;

            /*struct in_addr lsrc_addr, ldst_addr;
            lsrc_addr.s_addr = liph->saddr;
            ldst_addr.s_addr = liph->daddr;

            printf("Leaked Packet with Source Address: %s\n", inet_ntoa(lsrc_addr));
            printf("Leaked Packet with Destination Address: %s\n", inet_ntoa(ldst_addr));*/

            liph->saddr = inet_addr("10.0.0.1");      // source is TUN local address
            liph->daddr = inet_addr("10.0.0.2");      // destination reachable via TUN

            /*struct in_addr nsrc_addr, ndst_addr;
            nsrc_addr.s_addr = liph->saddr;
            ndst_addr.s_addr = liph->daddr;
            printf("Leaked Packet with New Source Address: %s\n", inet_ntoa(nsrc_addr));
            printf("Leaked Packet with New Destination Address: %s\n", inet_ntoa(ndst_addr));*/

            liph->check = 0;
            liph->check = checksum((unsigned short *)liph, sizeof(struct iphdr)/2);

            struct sockaddr_in new_dest;
            memset(&new_dest, 0, sizeof(new_dest));
            new_dest.sin_family = AF_INET;
            new_dest.sin_addr.s_addr = liph->daddr;   // MUST match new destination IP
            //dest.sin_port = udph->dest;             // optional for raw sockets
            ssize_t nwrite = sendto(bucket->sock_N3SL, packet.buffer, packet.len, 0,
                                    (struct sockaddr *)&new_dest, sizeof(new_dest));

            // this call is wrong, as the raw socket is not connected...
            // ssize_t nwrite = send(bucket->sock_N3SL, packet.buffer, packet.len, 0);

            // this would only work if we receive the TUN sock_N3SL from OAI rather than opening it...
            //ssize_t nwrite = write(bucket->sock_N3SL, packet.buffer, packet.len);

            if (nwrite < 0) {
                perror("sendto");
            } else {
                printf("Sent %zd bytes to oai0 IF \n", nwrite);
            }

            // Reset current priority
            pthread_mutex_lock(&socket_mutex);
            current_priority = -1;
            pthread_cond_broadcast(&socket_cond);
            pthread_mutex_unlock(&socket_mutex);
        }
    }

    return NULL;
}

void init_leaky_bucket(LeakyBucket *bucket, int capacity, double leak_rate, int sock_fd, int priority) {
    bucket->packets = malloc(capacity * sizeof(Packet));
    bucket->capacity = capacity;
    bucket->size = 0;
    bucket->head = 0;
    bucket->tail = 0;
    bucket->stop = false;
    bucket->sock_N3SL = sock_fd;
    bucket->leak_rate = leak_rate;
    bucket->priority = priority;
    pthread_mutex_init(&bucket->mutex, NULL);
    pthread_cond_init(&bucket->cond, NULL);
    pthread_create(&bucket->thread, NULL, leak, bucket);
}

LeakyBucket *find_or_create_bucket(int priority, double leak_rate, int sock_fd, bool *bucket_created) {
    printf("in find_or_create_bucket\n");
    pthread_mutex_lock(&bucket_manager.mutex);
printf("taking lock\n");
    // Check if a bucket with this priority and rate already exists
    for (int i = 0; i < bucket_manager.num_buckets; i++) {
        printf("find_or_create_bucket\n");
        if (bucket_manager.buckets[i].priority == priority &&
            bucket_manager.buckets[i].leak_rate == leak_rate) {
            printf("existing bucket\n");
            pthread_mutex_unlock(&bucket_manager.mutex);
            *bucket_created = false;  // Bucket already exists
            return &bucket_manager.buckets[i];
        }
    }
    printf("no existing bucket\n");
    // If not, create a new bucket
    if (bucket_manager.num_buckets == bucket_manager.capacity) {
        // Resize the array if needed
        bucket_manager.capacity *= 2;
          printf("creating bucket allocating memory\n");
        bucket_manager.buckets = realloc(bucket_manager.buckets,
                                          bucket_manager.capacity * sizeof(LeakyBucket));
        printf("...done\n");
    }

    printf("...configuring bucket\n");
    LeakyBucket *bucket = &bucket_manager.buckets[bucket_manager.num_buckets];
     printf("...initializing bucket\n");
    init_leaky_bucket(bucket, 1, leak_rate, sock_fd, priority);  // Capacity set to 1 for strict rate limiting  // Default capacity = 100
    printf("...initialization done\n");
    bucket_manager.num_buckets++;
    *bucket_created = true;  // Bucket was created
    pthread_mutex_unlock(&bucket_manager.mutex);
    printf("...returning bucket\n");
    return bucket;
}

void destroy_bucket_if_unused(int priority, double leak_rate) {
    pthread_mutex_lock(&bucket_manager.mutex);

    // Check if any mapping uses this bucket
    bool bucket_used = false;
    pthread_mutex_lock(&mappings_mutex);
    for (int i = 0; i < num_mappings; i++) {
        if (mappings[i].priority == priority && mappings[i].leak_rate == leak_rate) {
            bucket_used = true;
            break;
        }
    }
    pthread_mutex_unlock(&mappings_mutex);

    // If not used, destroy the bucket
    if (!bucket_used) {
        for (int i = 0; i < bucket_manager.num_buckets; i++) {
            if (bucket_manager.buckets[i].priority == priority &&
                bucket_manager.buckets[i].leak_rate == leak_rate) {

                // Stop and destroy the bucket
                destroy_leaky_bucket(&bucket_manager.buckets[i]);

                // Shift remaining buckets to fill the gap
                for (int j = i; j < bucket_manager.num_buckets - 1; j++) {
                    bucket_manager.buckets[j] = bucket_manager.buckets[j + 1];
                }
                bucket_manager.num_buckets--;
                printf("Destroyed unused bucket: Priority=%d, Rate=%.1f\n", priority, leak_rate);
                break;
            }
        }
    }

    pthread_mutex_unlock(&bucket_manager.mutex);
}

void init_bucket_manager(int initial_capacity) {
    bucket_manager.buckets = malloc(initial_capacity * sizeof(LeakyBucket));
    bucket_manager.num_buckets = 0;
    bucket_manager.capacity = initial_capacity;
    pthread_mutex_init(&bucket_manager.mutex, NULL);
}

void destroy_leaky_bucket(LeakyBucket *bucket) {
    pthread_mutex_lock(&bucket->mutex);
    bucket->stop = true;
    pthread_cond_signal(&bucket->cond);  // Wake up the thread
    pthread_mutex_unlock(&bucket->mutex);

    // Wait for the thread to finish
    pthread_join(bucket->thread, NULL);
    free(bucket->packets);
}

void destroy_all_buckets() {
    pthread_mutex_lock(&bucket_manager.mutex);

    for (int i = 0; i < bucket_manager.num_buckets; i++) {
        destroy_leaky_bucket(&bucket_manager.buckets[i]);
    }

    // Free the buckets array
    free(bucket_manager.buckets);
    bucket_manager.num_buckets = 0;
    bucket_manager.capacity = 0;

    pthread_mutex_unlock(&bucket_manager.mutex);
    pthread_mutex_destroy(&bucket_manager.mutex);
}



/* 
 ******************************************
 * End Leaky Bucket part of the SLC_U
 *
 ******************************************
*/


/*
    JHNOTE: this is the Sidelink Control User Plane. In V2X realm, this correspond to the V2X service and packet filter; 
            the SLC receives tunnel opening (PDUSession) from the SLC_C entity and does the following tasks
              - It creates or configures the packet filter;
              - stores the mapping between QoS Flow and QFI...(QoS -> QFI; Service type/dest ID -> PDUID)
              - open a TUN IF to receive packets listens on TUN IF
              - open packet receiption, extract packet (note: bridge mode would mean this is a tun read not a socket read)
              - tag packet with QFI and PDUID then add it to the right packet filter (and leaky bucket): corresponding to a mapping between 5QI and QFI.
              - when packet leaks, send it to the OAI RAN TUN IF (note: in the future, this will be a socket tunnel)
*/

int main() {
    int sock_slcu, sock_N3SL;
    struct sockaddr_in server_addr, client_addr;
    char buffer[MAX_BUFFER_SIZE];
    socklen_t client_len = sizeof(client_addr);
    socklen_t len;
    int priority = 0; // lowest bucket priority by default
    uint8_t qfi = 0; // lowest QoS Flow ID
    uint8_t pduid = 0; // default PDU ID
    double leak_rate = 1.0;  // Default rate
    
    // Set up SIGINT handler
    signal(SIGINT, handle_sigint);
    
    // E1SL interface socket with SLC_C on its own thread 
    pthread_t slc_c_tid;
    pthread_create(&slc_c_tid, NULL, slc_c_thread, &sock_N3SL);
    
    // creates the userplane socket for SLC_U
    if ((sock_slcu = socket(AF_INET, SOCK_RAW, IPPROTO_UDP)) < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    // Bind socket to server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SLC_U_PORT);
    if (inet_aton(SLC_U_IP, &server_addr.sin_addr) == 0) {
        fprintf(stderr, "Invalid server IP address\n");
        close(sock_slcu);
        exit(EXIT_FAILURE);
    }
    
     if (bind(sock_slcu, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(sock_slcu);
        exit(EXIT_FAILURE);
    }
   
    // creates the socket to TUN IF
    if ((sock_N3SL = socket(AF_INET, SOCK_RAW, IPPROTO_UDP)) < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    // Tell kernel we provide our own IP header
    int one = 1;
    if (setsockopt(sock_N3SL, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("setsockopt");
        close(sock_N3SL);
        exit(EXIT_FAILURE);
    }
    
    // init bucket manager (assuming 4 initial bucket capacity); the bucker manager acts as a multi-packet filter
    init_bucket_manager(4); 
  
    printf("SLC_U waiting for user place traffic on port %d...\n", SLC_U_PORT);
    // TODO: should be replaceced by a TUN and the whole SLC_U operating as a bridge between SLC_U_TUN and OAI_TUN
    while (1) {
        // Receive UDP packet
        ssize_t received_len = recvfrom(sock_slcu, buffer, MAX_BUFFER_SIZE, 0, NULL, NULL);
        if (received_len < 0) {
            perror("Receive failed");
            continue;
        }

        // Extract IP header (assuming IPv4)
        struct iphdr *iph = (struct iphdr *)buffer;
        uint8_t tos = iph->tos;
        uint32_t dest_ip = iph->daddr;
        
        
        struct in_addr lsrc_addr, ldst_addr;
        ldst_addr.s_addr = iph->daddr;
        printf("SLC_U received packet to dest: %s with TOS: 0x%02x (%d)\n", inet_ntoa(ldst_addr), iph->tos, iph->tos);
       
        // Get priority and QFI from mappings
        if (get_priority_mapping(tos, dest_ip, &priority, &qfi, &pduid, &leak_rate)) {
          printf("Packet: ToS=%u, IP=%s, Priority=%d, QFI=%u, PDUID=%u, leak_rate=%f\n",
               tos, inet_ntoa(*(struct in_addr *)&dest_ip), priority, qfi, pduid, leak_rate);
        } 
        else {
          priority = 0;  // Default priority
          qfi = 0;       // Default QFI
          pduid = 0;     // Default PDU ID
          leak_rate = 1.0; // Default bucket leak_rate
        }
        
        uint8_t slcu_hdr = ((qfi & 0x07) << 3) | (pduid & 0x07);
        iph->tos = (iph->tos & 0x03) | (slcu_hdr << 2);
         
        printf("SLC_U Entity QFI: %u \n", qfi);
    	printf("SLC_U Entity PDU_ID:   %u \n", pduid);
        
        bool bucket_created;
        LeakyBucket *bucket = find_or_create_bucket(priority, leak_rate, sock_N3SL,&bucket_created);
        add_packet(bucket, buffer, (size_t)received_len);
       
    }
    // cleanup and closing
    printf("Cleaning up...\n");
    destroy_all_buckets();
    close(sock_N3SL);
    close(sock_slcu);
    printf("Shutdown complete.\n");
    return 0;
}
