#include "SLC_C.h"

/*
    
Dynamic Opening of RBIDs and SL_PDUSessions
      - REST POST API tells us of the creation of a QoS with a specific 5QI (so far, hard coded for testing)
        - SLC_C maps 5QI to a QFI; Creates a new PDUID per dest ID (or use or create one for all broadcast traffic)
        - SLC_C contactds RRC to open the RBID with QFI and for PDUID
        - SLC_C calls SLC_U to assign QoS (in IP packet) with QFI; and PDUID wiht dest IP
          - SLC_U will extract IPHeader dest addr + QoS and retrieve locally  the QFI and PDUID; 
          - Adds a SLCU_header to the packet and sends to OAI RAN
        - SLC_C REST API POST ends.
   
*/

#define EXPECTED_MSG1 "RRCReconfigurationAccept"  // Expected message
#define EXPECTED_MSG2 "RRCReconfigurationConfirm"  
#define ACK_MESSAGE "ACK"

//Jin add for RFSim address
static char g_rrc_ip[16] = "127.0.0.1";
static int  g_http_port  = 8081;

int sock_E1SL = -1;
int sock_N2SL = -1;
struct sockaddr_in slcu_server_addr;
struct sockaddr_in rrc_server_addr;


// Helper function to create an MHD response
struct MHD_Response *create_response(const char *message, int status_code) {
    struct MHD_Response *response;
    response = MHD_create_response_from_buffer(strlen(message), (void *)message, MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(response, "Content-Type", "text/plain");
    return response;
}

//Jin add for resourcepool
enum MHD_Result set_rpool_resources(void *cls, struct MHD_Connection *connection,
                                    const char *url, const char *method,
                                    const char *version, const char *upload_data,
                                    long unsigned int *upload_data_size, void **con_cls);

// REST endpoint: Add a mapping
enum MHD_Result add_pk_filter(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls;    
    const char *tos_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "tos");
    const char *ip_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "ip");
    const char *priority_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "priority");
    const char *qfi_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "qfi");
    const char *rate_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "rate");

    if (!tos_str || !ip_str || !priority_str) {
        struct MHD_Response *response = create_response("Missing required parameters: tos, ip, priority", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    QoSMapping mapping = {
        .action = 0,  // Add/update
        .tos = (uint8_t)strtol(tos_str, NULL, 16),
        .dest_ip = inet_addr(ip_str),
        .priority = atoi(priority_str),
        .qfi = qfi_str ? (uint8_t)atoi(qfi_str) : 0,
        .leak_rate = rate_str ? atof(rate_str) : 1.0
    };

    // first create the packet filters in the SLC_U
    configure_pkt_filter(&mapping);
    // second create the QFIs at RRC
    configure_qfi(mapping.qfi, mapping.priority);
    struct MHD_Response *response = create_response("Mapping added successfully", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}

// REST endpoint: Remove a mapping
enum MHD_Result remove_pk_filter(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls; 
    const char *tos_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "tos");
    const char *ip_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "ip");
    const char *priority_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "priority");

    if (!tos_str || !ip_str || !priority_str) {
         struct MHD_Response *response = create_response(
            "Missing required parameters: tos, ip, priority", MHD_HTTP_BAD_REQUEST
        );
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    QoSMapping mapping = {
        .action = 1,  // Remove
        .tos = (uint8_t)strtol(tos_str, NULL, 16),
        .dest_ip = inet_addr(ip_str),
        .priority = atoi(priority_str),
        .qfi = 0,  // Ignored for removal
        .leak_rate = 0.0  // Ignored for removal
    };

    configure_pkt_filter(&mapping);
    struct MHD_Response *response = create_response("Mapping removed successfully", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}

// Send a mapping to the UDP server
void configure_pkt_filter(QoSMapping *mapping) {
    if (sock_E1SL == -1) {
        sock_E1SL = socket(AF_INET, SOCK_DGRAM, 0);
        slcu_server_addr.sin_family = AF_INET;
        slcu_server_addr.sin_port = htons(E1SL_PORT);
        slcu_server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    }

    sendto(sock_E1SL, mapping, sizeof(QoSMapping), 0, (struct sockaddr *)&slcu_server_addr, sizeof(slcu_server_addr));
}

void configure_qfi(uint8_t QFI, int PRIORITY) {
    
    if (sock_N2SL == -1) {
      sock_N2SL = socket(AF_INET, SOCK_DGRAM, 0);
      rrc_server_addr.sin_family = AF_INET;
      rrc_server_addr.sin_addr.s_addr = inet_addr(g_rrc_ip); // Address
      rrc_server_addr.sin_port = htons(E2SL_PORT); // Port
    }
    socklen_t len_N2SL = sizeof(rrc_server_addr);
    
    char send_buf[BUFFER_SIZE], receive_buf[BUFFER_SIZE];
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_recv = NULL;
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_send = NULL;
    
    //fill the message
    sl_ctrl_msg_send = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    sl_ctrl_msg_send->type = NR_RRCReconfigurationRequest;

    // creating the matching RRC configuration for the QFI, PDUID and target UE IP
    printf("[SLC_C] ------------------------------------------------\n");
    printf("[SLC_C] Send RRCReconfigurationRequest\n");
    
    memcpy((void *)send_buf, (void *)sl_ctrl_msg_send, sizeof(struct nr_sidelink_ctrl_element));
    free(sl_ctrl_msg_send);
    // send the message to OAI
    if(sendto(sock_N2SL, (char *)send_buf, sizeof(struct nr_sidelink_ctrl_element), 0, (struct sockaddr *)&rrc_server_addr, len_N2SL) < 0) { 
	perror("[SLC_C] Send of RRCReconfigurationRequest failed");
    }
    
    // Receive the RRCReconfigurationAccept
    ssize_t n = recvfrom(sock_N2SL, &receive_buf, sizeof(receive_buf), 0, (struct sockaddr *)&rrc_server_addr, &len_N2SL); 
    if (n < 0) {
    	perror("[SLC_C] Reception of RRCReconfigurationAccept failed");
    }
    
    sl_ctrl_msg_recv = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    memcpy((void *)sl_ctrl_msg_recv, (void *)receive_buf, sizeof(struct nr_sidelink_ctrl_element));
            
    // Check if the received message matches "RRCReconfigurationAccept"
    if (sl_ctrl_msg_recv->type == NR_RRCReconfigurationAccept){ 
       printf("[SLC_C] ------------------------------------------------\n");
       printf("[SLC_C] Received RRCReconfigurationAccept\n"); 
    }

    printf("[SLC_C] ------------------------------------------------\n");
    printf("[SLC_C] Send RRCReconfigurationSetup\n");

    memset(send_buf,0,BUFFER_SIZE);
    memset(receive_buf,0,BUFFER_SIZE);
    //fill the message
    sl_ctrl_msg_send = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    sl_ctrl_msg_send->type = NR_RRCReconfigurationSetup;
    
    /******************************************* Setup of the NR_SL_RadioBearerConfig *******************************************/
            
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_radioBearerConfig.slrb_Uu_ConfigIndex_r16 = QFI; //[1-5]
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_radioBearerConfig.sl_PDCP_Config_r16.sl_DiscardTimer_r16 = 3; //[1-17]
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_radioBearerConfig.sl_PDCP_Config_r16.sl_PDCP_SN_Size_r16 = 0; //[0,1]


    /******************************************* Setup of the NR_SL_RLC_BearerConfig *******************************************/
            
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_RLC_BearerConfigIndex_r16 = 1;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_ServedRadioBearer_r16 = QFI;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_RLC_Config_r16.present = 2;  // NR_SL_RLC_Config_r16_PR_sl_UM_RLC_r16 -->2, NR_SL_RLC_Config_r16_PR_sl_AM_RLC_r16 -->1, NR_SL_RLC_Config_r16_PR_NOTHING-->0
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_RLC_Config_r16.sl_SN_FieldLengthUM_r16 = 0; //[6, 12]
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_Priority_r16 = PRIORITY;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_PrioritisedBitRate_r16 = 0; //[0,1]
    if(QFI == 3) 
    	sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_BucketSizeDuration_r16 = 8; //[5,6]
    else 
    	sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_BucketSizeDuration_r16 = 5;

    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_HARQ_FeedbackEnabled_r16 = 1; //Enable 1, disable 0
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_rrc_config.sl_RLC_BearerConfig.sl_MAC_LogicalChannelConfig_r16.sl_LogicalChannelGroup_r16 = 1;

    /****************************** Send the RRCReconfigurationSetup *******************************/ 
    memcpy((void *)send_buf, (void *)sl_ctrl_msg_send, sizeof(struct nr_sidelink_ctrl_element));
    free(sl_ctrl_msg_send);
    
    // send the message to OAI
    if(sendto(sock_N2SL, (char *)send_buf, sizeof(struct nr_sidelink_ctrl_element), 0, (struct sockaddr *)&rrc_server_addr, len_N2SL) < 0) { 
	perror("[SLC_C] Send of RRCReconfigurationSetup  failed");
    }


    /****************************** Receive the RRCReconfigurationAccept *******************************/ 
    n = recvfrom(sock_N2SL, &receive_buf, sizeof(receive_buf), 0, (struct sockaddr *)&rrc_server_addr, &len_N2SL); 
    if (n < 0) {
    	perror("[SLC_C] Reception of RRCReconfigurationAccept failed");
    }
    
    sl_ctrl_msg_recv = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    memcpy((void *)sl_ctrl_msg_recv, (void *)receive_buf, sizeof(struct nr_sidelink_ctrl_element));
    

    // Check if the received message matches "RRCReconfigurationAccept"
    if (sl_ctrl_msg_recv->type == NR_RRCReconfigurationConfirm){  
       printf("[SLC_C] ------------------------------------------------\n");
       printf("[SLC_C] Received RRCReconfigurationConfirm\n");
    }
    
    free(sl_ctrl_msg_recv);
    memset(send_buf,0,BUFFER_SIZE);
    memset(receive_buf,0,BUFFER_SIZE);

    printf("[SLC_C] RRC Configuration completed!\n");
    
}


// REST endpoint: Add a mapping
/*
enum MHD_Result add_scheduler_resources(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls;    
    const char *sfid_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "sfid");

    if (!sfid_str) {
        struct MHD_Response *response = create_response("Missing required parameters: sfid", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    RBMapping mapping = {
        .action = 1,  // Add resources
        .sfid = (uint8_t)atoi(sfid_str),
    };
    
    // send scheduler configuration info to E5 agent at UE RAN
    configure_scheduler(&mapping);

    struct MHD_Response *response = create_response("Mapping added successfully", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}
*/
enum MHD_Result add_scheduler_resources(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls;

    const char *ue_str   = MHD_lookup_connection_value(connection,
                               MHD_GET_ARGUMENT_KIND, "ue");
    const char *slot_str = MHD_lookup_connection_value(connection,
                               MHD_GET_ARGUMENT_KIND, "slot");

    if (!ue_str || !slot_str) {
        struct MHD_Response *response = create_response(
            "Missing required parameters: ue, slot", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    uint8_t ue_id   = (uint8_t)atoi(ue_str);
    uint8_t slot_id = (uint8_t)atoi(slot_str);

    if (ue_id > 7 || slot_id > 7) {
        struct MHD_Response *response = create_response(
            "ue and slot must both be 0-7", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    // encode: upper 4 bits = ue_id, lower 4 bits = slot_id
    uint8_t sfid = (ue_id << 4) | (slot_id & 0x0F);

    RBMapping mapping = {
        .action = 1,
        .sfid   = sfid,
    };

    printf("[SLC_C] Assigning UE%d to slot %d (sfid=0x%02x)\n",
           ue_id, slot_id, sfid);
    configure_scheduler(&mapping);

    struct MHD_Response *response = create_response(
        "Scheduler mapping added", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}


// REST endpoint: Remove a mapping
enum MHD_Result release_scheduler_resources(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls; 
     const char *sfid_str = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "sfid");

    if (!sfid_str) {
        struct MHD_Response *response = create_response("Missing required parameters: sfid", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    RBMapping mapping = {
        .action = 0,  // Release resources
        .sfid = (uint8_t)atoi(sfid_str),
    };
    
    // send scheduler configuration info to E5 agent at UE RAN
    configure_scheduler(&mapping);
    
    struct MHD_Response *response = create_response("Mapping removed successfully", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}

void configure_scheduler(RBMapping *mapping) {
    
    if (sock_N2SL == -1) {
      sock_N2SL = socket(AF_INET, SOCK_DGRAM, 0);
      rrc_server_addr.sin_family = AF_INET;
      rrc_server_addr.sin_addr.s_addr = inet_addr(g_rrc_ip); // Address
      rrc_server_addr.sin_port = htons(E2SL_PORT); // Port
    }
    socklen_t len_N2SL = sizeof(rrc_server_addr);
    
    char send_buf[BUFFER_SIZE], receive_buf[BUFFER_SIZE];
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_recv = NULL;
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_send = NULL;
      
    //fill the message
    sl_ctrl_msg_send = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    sl_ctrl_msg_send->type = NR_MACReconfigurationRequest;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_scheduler_config.map.action = mapping->action;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.pc5_scheduler_config.map.sfid = mapping->sfid;
    
    memcpy((void *)send_buf, (void *)sl_ctrl_msg_send, sizeof(struct nr_sidelink_ctrl_element));
    free(sl_ctrl_msg_send);
    // send the message to OAI
    if(sendto(sock_N2SL, (char *)send_buf, sizeof(struct nr_sidelink_ctrl_element), 0, (struct sockaddr *)&rrc_server_addr, len_N2SL) < 0) { 
	perror("[SLC_C] Send of NR_MACReconfigurationRequest failed");
    }

    // Receive the RRCReconfigurationAccept
    ssize_t n = recvfrom(sock_N2SL, &receive_buf, sizeof(receive_buf), 0, (struct sockaddr *)&rrc_server_addr, &len_N2SL); 
    if (n < 0) {
    	perror("[SLC_C] Reception of NR_MACReconfigurationConfirm failed");
    }
    
    sl_ctrl_msg_recv = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    memcpy((void *)sl_ctrl_msg_recv, (void *)receive_buf, sizeof(struct nr_sidelink_ctrl_element));
     
    // Check if the received message matches "NR_MACReconfigurationConfirm"
    if (sl_ctrl_msg_recv->type == NR_MACReconfigurationConfirm){ 
       printf("[SLC_C] ------------------------------------------------\n");
       printf("[SLC_C] Received NR_MACReconfigurationConfirm \n"); 
    }
    free (sl_ctrl_msg_recv);
    memset(send_buf,0,BUFFER_SIZE);
    memset(receive_buf,0,BUFFER_SIZE);
    printf("[SLC_C] MAC Configuration completed!\n");
}

void configure_rpool(uint8_t start_rb, uint8_t rb_number, uint8_t num_subchannel) {

    if (sock_N2SL == -1) {
        sock_N2SL = socket(AF_INET, SOCK_DGRAM, 0);
        rrc_server_addr.sin_family = AF_INET;
        rrc_server_addr.sin_addr.s_addr = inet_addr(g_rrc_ip);
        rrc_server_addr.sin_port = htons(E2SL_PORT);
    }
    socklen_t len_N2SL = sizeof(rrc_server_addr);

    char send_buf[BUFFER_SIZE], receive_buf[BUFFER_SIZE];
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_recv = NULL;
    struct nr_sidelink_ctrl_element *sl_ctrl_msg_send = NULL;

    sl_ctrl_msg_send = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    sl_ctrl_msg_send->type = NR_ResourcePoolReconfigRequest;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.rpool_config.start_rb       = start_rb;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.rpool_config.rb_number      = rb_number;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.rpool_config.num_subchannel = num_subchannel;
    sl_ctrl_msg_send->nr_sidelinkPrimitive.rpool_config.valid          = 1;

    printf("[SLC_C] ------------------------------------------------\n");
    printf("[SLC_C] Send NR_ResourcePoolReconfigRequest: start=%u rb=%u nsc=%u\n",
           start_rb, rb_number, num_subchannel);

    memcpy((void *)send_buf, (void *)sl_ctrl_msg_send,
           sizeof(struct nr_sidelink_ctrl_element));
    free(sl_ctrl_msg_send);

    if (sendto(sock_N2SL, (char *)send_buf,
               sizeof(struct nr_sidelink_ctrl_element), 0,
               (struct sockaddr *)&rrc_server_addr, len_N2SL) < 0) {
        perror("[SLC_C] Send of NR_ResourcePoolReconfigRequest failed");
    }

    ssize_t n = recvfrom(sock_N2SL, &receive_buf, sizeof(receive_buf), 0,
                         (struct sockaddr *)&rrc_server_addr, &len_N2SL);
    if (n < 0) {
        perror("[SLC_C] Reception of NR_ResourcePoolReconfigConfirm failed");
    }

    sl_ctrl_msg_recv = calloc(1, sizeof(struct nr_sidelink_ctrl_element));
    memcpy((void *)sl_ctrl_msg_recv, (void *)receive_buf,
           sizeof(struct nr_sidelink_ctrl_element));

    if (sl_ctrl_msg_recv->type == NR_ResourcePoolReconfigConfirm) {
        printf("[SLC_C] ------------------------------------------------\n");
        printf("[SLC_C] Received NR_ResourcePoolReconfigConfirm\n");
    }

    free(sl_ctrl_msg_recv);
    memset(send_buf, 0, BUFFER_SIZE);
    memset(receive_buf, 0, BUFFER_SIZE);
    printf("[SLC_C] Resource Pool Configuration completed!\n");
}
enum MHD_Result set_rpool_resources(void *cls,
                              struct MHD_Connection *connection,
                              const char *url,
                              const char *method,
                              const char *version,
                              const char *upload_data,
                              long unsigned int *upload_data_size,
                              void **con_cls)
{
    (void)cls; (void)connection; (void)url; (void)method;
    (void)version; (void)upload_data; (void)upload_data_size; (void)con_cls;

    const char *s_start = MHD_lookup_connection_value(connection,
                              MHD_GET_ARGUMENT_KIND, "start");
    const char *s_rb    = MHD_lookup_connection_value(connection,
                              MHD_GET_ARGUMENT_KIND, "rb");
    const char *s_nsc   = MHD_lookup_connection_value(connection,
                              MHD_GET_ARGUMENT_KIND, "nsc");

    if (!s_start || !s_rb || !s_nsc) {
        struct MHD_Response *response = create_response(
            "Missing required parameters: start, rb, nsc", MHD_HTTP_BAD_REQUEST);
        int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, response);
        MHD_destroy_response(response);
        return ret;
    }

    uint8_t start_rb       = (uint8_t)atoi(s_start);
    uint8_t rb_number      = (uint8_t)atoi(s_rb);
    uint8_t num_subchannel = (uint8_t)atoi(s_nsc);

    printf("[SLC_C] setrpool: start=%u rb=%u nsc=%u\n",
           start_rb, rb_number, num_subchannel);
    configure_rpool(start_rb, rb_number, num_subchannel);

    struct MHD_Response *response = create_response(
        "Resource pool configured", MHD_HTTP_OK);
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}



static enum MHD_Result handle_request(void *cls,
                                      struct MHD_Connection *connection,
                                      const char *url,
                                      const char *method,
                                      const char *version,
                                      const char *upload_data,
                                      long unsigned int *upload_data_size,
                                      void **con_cls)
{
    // E5 agent UE QoS control 
    if (strcmp(url, "/addflt") == 0)
        return add_pk_filter(cls, connection, url, method, version, upload_data, upload_data_size, con_cls);
    else if (strcmp(url, "/removeflt") == 0)
        return remove_pk_filter(cls, connection, url, method, version, upload_data, upload_data_size, con_cls);
   // E5 agent UE scheduler control      
   else if (strcmp(url, "/addsched") == 0)
        return add_scheduler_resources(cls, connection, url, method, version, upload_data, upload_data_size, con_cls);
   else if (strcmp(url, "/relsched") == 0)
        return release_scheduler_resources(cls, connection, url, method, version, upload_data, upload_data_size, con_cls);
   else if (strcmp(url, "/setrpool") == 0)
    	return set_rpool_resources(cls, connection, url, method, version, upload_data, upload_data_size, con_cls);

    const char *msg = "Not found";
    struct MHD_Response *res = MHD_create_response_from_buffer(strlen(msg), (void *)msg, MHD_RESPMEM_MUST_COPY);
    enum MHD_Result ret = MHD_queue_response(connection, MHD_HTTP_NOT_FOUND, res);
    MHD_destroy_response(res);
    return ret;
}

 


int main(int argc, char *argv[]) {
    const char *rrc_ip = "127.0.0.1";  // default
    int http_port = 8081;              // default

    // parse args: ./SLC_C --rrc-ip 10.201.1.1 --port 8081
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--rrc-ip") == 0 && i+1 < argc)
            rrc_ip = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i+1 < argc)
            http_port = atoi(argv[++i]);
    }

    // pass rrc_ip to configure_qfi and configure_scheduler
    // store globally
    strncpy(g_rrc_ip, rrc_ip, 16);
    g_http_port = http_port;
    struct MHD_Daemon *daemon;

    // Start REST server with our handler
    daemon = MHD_start_daemon(
        MHD_USE_INTERNAL_POLLING_THREAD,   // Background thread with poll()
        g_http_port,                            // Port number
        NULL, NULL,                        // No accept policy callback
        handle_request, NULL,             // Our access handler callback
        MHD_OPTION_END);                   // End of options

    if (!daemon) {
        fprintf(stderr, "Failed to start REST server\n");
        return 1;
    }

    printf("REST server running on port 8081\n");
    printf("Endpoints:\n");
    printf("  POST /addflt?tos=<hex>&ip=<ip>&priority=<int>&qfi=<int>&rate=<float>\n");
    printf("  POST /removeflt?tos=<hex>&ip=<ip>&priority=<int>\n");
    //printf("  POST /addsched?sfid=<int>\n");
    //printf("  POST /relsched?sfid=<int>\n");
    printf("  POST /addsched?ue=<0-7>&slot=<0-7>\n");
    printf("  POST /relsched?ue=<0-7>&slot=<0-7>\n");

    getchar();  // Wait for user input before shutting down

    MHD_stop_daemon(daemon);
    return 0;
}
