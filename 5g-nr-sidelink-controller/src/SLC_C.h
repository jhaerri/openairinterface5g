/*
 * Licensed to the OpenAirInterface (OAI) Software Alliance under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The OpenAirInterface Software Alliance licenses this file to You under
 * the OAI Public License, Version 1.0  (the "License"); you may not use this file
 * except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.openairinterface.org/?page_id=698
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *-------------------------------------------------------------------------------
 * For more information about the OpenAirInterface (OAI) Software Alliance:
 *      contact@openairinterface.org
 */

/*! \file pc5_ctl.h
 * \brief a basic architecture of control plane functions for a 5G NR SL PC5 Controller connecting to NR RRC and NR PDPC via two control sockets
 * \author Jérôme HÄRRI based on a previous architecture from Tien-Thinh NGUYEN
 * \date 18/02/2026
 * \version 0.1
 * \email:haerri@eurecom.fr
 * \company EURECOM
 */


#ifndef _SLC_C_H
#define _SLC_C_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include<pthread.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <microhttpd.h>

#define IPV4_ADDR    "%u.%u.%u.%u"
#define IPV4_ADDR_FORMAT(aDDRESS)                 \
		(uint8_t)((aDDRESS)  & 0x000000ff),         \
		(uint8_t)(((aDDRESS) & 0x0000ff00) >> 8 ),  \
		(uint8_t)(((aDDRESS) & 0x00ff0000) >> 16),  \
		(uint8_t)(((aDDRESS) & 0xff000000) >> 24)

#define DEBUG
#define E1SL_PORT 4001 // For sending command to SLC_U
#define E2SL_PORT 5555 // For sending command to E5 agent at OAI RAN RRC
#define BUFFER_SIZE 4096
#define MAX_QFI_STORED 1000  // Max number of qfi to store
#define PC5S_SLRB  10
#define NR_PDCP_SOCKET_PORT_NO 9999
#define SLRB_TO_BE_RELEASED 3


//Primitives
#define NR_SESSION_INIT_REQ                    1
#define NR_UE_STATUS_INFO                      2
#define NR_GROUP_COMMUNICATION_ESTABLISH_REQ   3
#define NR_GROUP_COMMUNICATION_ESTABLISH_RSP   4
#define NR_DIRECT_COMMUNICATION_ESTABLISH_REQ  5
#define NR_DIRECT_COMMUNICATION_ESTABLISH_RSP  6
#define NR_GROUP_COMMUNICATION_RELEASE_REQ     7
#define NR_GROUP_COMMUNICATION_RELEASE_RSP     8
#define NR_DIRECT_COMMUNICATION_RELEASE_REQ    9
#define NR_DIRECT_COMMUNICATION_RELEASE_RSP    10
#define NR_PC5S_ESTABLISH_REQ                  11
#define NR_PC5S_ESTABLISH_RSP                  12
#define NR_PC5_DISCOVERY_MESSAGE               13
#define NR_PC5S_RELEASE_REQ                    14
#define NR_PC5S_RELEASE_RSP                    15
#define NR_MACReconfigurationRequest           16  
#define NR_MACReconfigurationConfirm           17
#define NR_RRCReconfigurationRequest           18 
#define NR_RRCReconfigurationAccept            19
#define NR_RRCReconfigurationSetup             20
#define NR_RRCReconfigurationConfirm           21
#define NR_PC5_DISCOVERY_PAYLOAD_SIZE          29
#define NR_PC5_SIGNALLING_PAYLOAD_SIZE         100 //should be updated with a correct value

//Jin add for resourcePool
#define NR_ResourcePoolReconfigRequest  22
#define NR_ResourcePoolReconfigConfirm  23

typedef int32_t               sdu_size_t;
typedef uint16_t              rb_id_t;


//
//  Section related to ProSe Service Management  
//

typedef enum {
	UE_STATE_OFF_NETWORK,
	UE_STATE_ON_NETWORK
} NR_SL_UE_STATE_t;

typedef enum {
	GROUP_COMMUNICATION_RELEASE_OK = 0,
	GROUP_COMMUNICATION_RELEASE_FAILURE
} NR_Group_Communication_Status_t;

struct NR_GroupCommunicationEstablishReq {
	uint32_t sourceL2Id;
	uint32_t groupL2Id;
	uint32_t groupIpAddress;
	uint8_t pqi;
};

typedef enum {
	DIRECT_COMMUNICATION_RELEASE_OK = 0,
	DIRECT_COMMUNICATION_RELEASE_FAILURE
} NR_Direct_Communication_Status_t;


struct NR_DirectCommunicationEstablishReq {
	uint32_t sourceL2Id;
	uint32_t destinationL2Id;
	uint8_t pqi;
};

struct NR_PC5SEstablishReq {
	uint8_t  type; //0-rx, 1-tx
	uint32_t sourceL2Id;
	uint32_t destinationL2Id;
};


struct NR_PC5SEstablishRsp {
	uint32_t slrbid_lcid28;
	uint32_t slrbid_lcid29;
	uint32_t slrbid_lcid30;
};

typedef enum {
	PC5S_RELEASE_OK = 0,
	PC5S_RELEASE_FAILURE
} NR_PC5S_Release_Status_t;

typedef struct  {
	unsigned char bytes[NR_PC5_DISCOVERY_PAYLOAD_SIZE];
	uint32_t measuredPower;
}  __attribute__((__packed__)) NR_PC5DiscoveryMessage ;

//Jin add for resource pool
typedef struct {
    uint8_t start_rb;
    uint8_t rb_number;
    uint8_t num_subchannel;
    uint8_t valid;
} NR_SL_RpoolConfig_t;


//
//  Section related to E5 agent RRCReconfigurationRequest 
//

typedef struct {
    char type[50];   // RRCReconfigurationRequest || RRCReconfigurationAccept || RRCReconfigurationSetup || RRCReconfigurationConfirm
} Type_of_message;

typedef struct {
    int sl_DiscardTimer_r16;
    int sl_PDCP_SN_Size_r16;
} NR_SL_PDCP_Config_r16;

typedef struct {
    int slrb_Uu_ConfigIndex_r16;
    NR_SL_PDCP_Config_r16 sl_PDCP_Config_r16;
} NR_SL_RadioBearerConfig_r16;

typedef struct {
    int present;
    int sl_SN_FieldLengthUM_r16;
} NR_SL_RLC_Config_r16;

typedef struct {
    int sl_Priority_r16;
    int sl_PrioritisedBitRate_r16;
    int sl_BucketSizeDuration_r16;
    int sl_HARQ_FeedbackEnabled_r16;
    int sl_LogicalChannelGroup_r16;
} NR_SL_MAC_LogicalChannelConfig_r16;

typedef struct {
    int sl_RLC_BearerConfigIndex_r16;
    int sl_ServedRadioBearer_r16;
    NR_SL_RLC_Config_r16 sl_RLC_Config_r16;
    NR_SL_MAC_LogicalChannelConfig_r16 sl_MAC_LogicalChannelConfig_r16;
} NR_SL_RLC_BearerConfig_r16;

typedef enum {
	NR_RRC_RECONFIGURATION_OK = 0,
	NR_RRC_RECONFIGURATION_FAILURE
} NR_PC5_RRCReconfiguration_Status_t;

typedef struct {
    NR_SL_RadioBearerConfig_r16 sl_radioBearerConfig;
    NR_SL_RLC_BearerConfig_r16 sl_RLC_BearerConfig;
} NR_RRC_Configuration;

//
// Section for SLC_U QoS reconfiguration
//

// QoS mapping for SLC_U
typedef struct {
    uint8_t action;        // 0 = add, 1 = remove
    uint8_t tos;            // Type of Service (QoS) field
    uint32_t dest_ip;       // Destination IP (network byte order)
    int priority;           // Priority (bucket ID)
    uint8_t qfi;            // QoS Flow Identifier
    uint8_t pduid;          // PDUSession ID
    double leak_rate;       // Leak rate (packets per second): target the GBR of a 5QI
} QoSMapping;

//
// Section for the E5 Agent scheduler configuration
//

// UE scheduler configuration
typedef struct {
    uint8_t action;        // 0 = add, 1 = release
    uint8_t sfid;       // subframe ID allocated to the UE 
} RBMapping;

// message structure to be sent
typedef struct {
    RBMapping map;
} NR_Scheduler_Configuration;

void configure_pkt_filter(QoSMapping *);
void configure_qfi(uint8_t, int);
void configure_scheduler(RBMapping *);

struct nr_sidelink_ctrl_element {
  unsigned short type;
  union {
    struct NR_GroupCommunicationEstablishReq group_comm_establish_req;
    struct NR_DirectCommunicationEstablishReq direct_comm_establish_req;
    NR_Group_Communication_Status_t group_comm_release_rsp;
    NR_Direct_Communication_Status_t direct_comm_release_rsp;
    NR_PC5S_Release_Status_t pc5s_release_rsp;
    NR_SL_UE_STATE_t ue_state;
    int slrb_id;
    struct NR_PC5SEstablishReq pc5s_establish_req;
    struct NR_PC5SEstablishRsp pc5s_establish_rsp;
    NR_PC5DiscoveryMessage pc5_discovery_message;
    NR_Scheduler_Configuration pc5_scheduler_config;
    NR_RRC_Configuration pc5_rrc_config;
    NR_PC5_RRCReconfiguration_Status_t pc5_rrcreconfiguration_rsp;
    NR_SL_RpoolConfig_t rpool_config;
    
  } nr_sidelinkPrimitive;
};

#endif
