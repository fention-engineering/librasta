#pragma once

#include <stdbool.h>

#include <rasta/rastarole.h>

#include "experimental/key_exchange.h"
#include "rastahandle.h"
#include "redundancy/rasta_redundancy_channel.h"
#include "util/event_system.h"
#include "util/fifo.h"

#define DIAGNOSTIC_INTERVAL_SIZE 500

/**
 * representation of the connection state in the SR layer
 */
typedef enum {
    /**
     * The connection is closed
     */
    RASTA_CONNECTION_CLOSED,
    /**
     * OpenConnection was called, the connection is ready to be established
     */
    RASTA_CONNECTION_DOWN,
    /**
     * In case the role is client: a ConReq was sent, waiting for ConResp
     * In case the role is server: a ConResp was sent, waiting for HB
     */
    RASTA_CONNECTION_START,
    /**
     * Waiting for Key Exchange Request
     */
    RASTA_CONNECTION_KEX_REQ,
    /**
     * Waiting for Key Exchange Response
     */
    RASTA_CONNECTION_KEX_RESP,
    /**
     * Waiting for Key Exchange Authentication
     */
    RASTA_CONNECTION_KEX_AUTH,
    /**
     * The connection was established, ready to send data
     */
    RASTA_CONNECTION_UP,
    /**
     * Retransmission requested
     * RetrReq was sent, waiting for RetrResp
     */
    RASTA_CONNECTION_RETRREQ,
    /**
     * Retransmission running
     * After receiving the RetrResp, resend data will be accepted until HB or regular data arrives
     */
    RASTA_CONNECTION_RETRRUN
} rasta_sr_state;

/**
 * representation of the RaSTA error counters, as specified in 5.5.5
 */
struct rasta_error_counters {
    /**
     * received message with faulty checksum
     */
    unsigned int safety;

    /**
     * received message with unreasonable sender/receiver
     */
    unsigned int address;

    /**
     * received message with undefined type
     */
    unsigned int type;

    /**
     * received message with unreasonable sequence number
     */
    unsigned int sn;

    /**
     * received message with unreasonable confirmed sequence number
     */
    unsigned int cs;

    /**
     * received Data or RetrData message whose payload does not have the structure of 5.5.10 (Table 16)
     * (in addition to the counters of 5.5.5)
     */
    unsigned int payload;
};

/**
 * an application message waiting in the send queue
 */
struct rasta_queued_message {
    /**
     * the application message
     */
    struct RastaByteArray message;

    /**
     * the confirmed timestamp (TS_R) at the time the application message was handed over by the
     * SendData service (5.5.6.2)
     */
    uint32_t confirmed_timestamp;
};

/**
 * The data that is passed to most timed events.
 */
struct timed_event_data {
    void *handle;
    struct rasta_connection *connection;
};

typedef struct rasta_connection {

    // Flag to tell the caller that the connection was established in the last event loop run
    bool is_new;

    /**
     * the event operating the heartbeats on this connection
     */
    timed_event send_heartbeat_event;
    struct timed_event_data heartbeat_carry_data;

    /**
     * the event watching the connection timeout
     */
    timed_event timeout_event;
    struct timed_event_data timeout_carry_data;

    /**
     * the event that fires when a message has been stored in the defer queue of the redundancy layer for T_seq
     * (event deferTmo, 6.6.4.2)
     */
    timed_event defer_timeout_event;
    struct timed_event_data defer_timeout_carry_data;

    /**
     * the timer T_down that limits the time a server stays in state Down (5.5.12)
     */
    timed_event tdown_event;
    struct timed_event_data tdown_carry_data;

#ifdef ENABLE_OPAQUE
    /**
     * triggers new key exchange
     */
    timed_event rekeying_event;
    struct timed_event_data rekeying_carry_data;
#endif

    /**
     * blocks heartbeats until connection handshake is complete
     */
    int hb_locked;

    rasta_sr_state current_state;

    /**
     * queue of application messages (struct rasta_queued_message) that have not been sent yet
     */
    fifo_t *fifo_send;

    /**
     * queue for received messages that have not yet been rasta_recv()'d
     */
    fifo_t *fifo_receive;

    /**
     * the N_SENDMAX of the connection partner,  -1 if not connected
     */
    int connected_recv_buffer_size;

    /**
     * the CS_PDU of the last sent message, i.e. the last received message that has been confirmed (5.5.9 rule 3)
     */
    uint32_t cs_t_sent;

    /**
     * 5.5.9 rule 4: after a RetrReq has been received, up to N_sendmax messages may be sent again without
     * confirmation. While set, only the messages from flow_control_restart_sn on count as unconfirmed, until
     * the partner confirms one of them.
     */
    bool flow_control_restarted;

    /**
     * SN_T at the time the last RetrReq was received, see flow_control_restarted
     */
    uint32_t flow_control_restart_sn;

    /**
     * defines if who started the connection
     * Client: Connection request sent
     * Server: Connection request received
     */
    rasta_role role;

    /**
     * send sequence number (seq nr of the next PDU that will be sent)
     */
    uint32_t sn_t;
    /**
     * receive sequence number (expected seq nr of the next received PDU)
     */
    uint32_t sn_r;

    /**
     * Initial sequence number
     */
    uint32_t sn_i;

    /**
     * sequence number that has to be checked in the next sent PDU
     */
    uint32_t cs_t;
    /**
     * last received, checked sequence number
     */
    uint32_t cs_r;

    /**
     * timestamp of the last received relevant message
     */
    uint32_t ts_r;
    /**
     * checked timestamp of the last received relevant message
     */
    uint32_t cts_r;

    /**
     * relative time used to monitor incoming messages
     */
    unsigned int t_i;

    /**
     * the RaSTA connections sender identifier
     */
    uint32_t my_id;
    /**
     * the RaSTA connections receiver identifier
     */
    uint32_t remote_id;
    /**
     * the identifier of the RaSTA network this connection belongs to
     */
    uint32_t network_id;

    /**
     * counts received diagnostic relevant messages since last diagnosticNotification
     */
    unsigned int received_diagnostic_message_count;
    /**
     * length of diagnostic_intervals array
     */
    unsigned int diagnostic_intervals_length;
    /**
     * diagnostic intervals defined at 5.5.6.4 to diagnose healthiness of this connection
     * number of fields defined by DIAGNOSTIC_INTERVAL_SIZE
     */
    struct rasta_diagnostic_interval *diagnostic_intervals;

    /**
     * the pdu fifo for retransmission purposes
     */
    fifo_t *fifo_retransmission;

    /**
     * true if a Data or RetrData message could not be stored in the retransmission queue (5.5.11)
     */
    bool retransmission_data_lost;

    /**
     * the newest sequence number of a message that could not be stored in the retransmission queue
     */
    uint32_t retransmission_lost_sn;

    /**
     *   the error counters as specified in 5.5.5
     */
    struct rasta_error_counters errors;

    /**
     * Session data for and derived from key exchange
     */
    struct key_exchange_state kex_state;

    rasta_redundancy_channel *redundancy_channel;

    rasta_receive_handle receive_handle;

    rasta_sending_handle send_handle;

    /**
     * the heartbeat data
     */
    rasta_heartbeat_handle heartbeat_handle;

    rasta_config_info *config;

    struct logger_t *logger;
} rasta_connection;

/**
 * creates the container for all notification events
 * @param handle
 * @param connection
 * @return
 */
struct rasta_notification_result sr_create_notification_result(struct rasta_handle *handle, struct rasta_connection *connection);

/**
 * fires the onConnectionStateChange event set in the rasta handle
 * @param result
 */
void fire_on_connection_state_change(struct rasta_notification_result result);

/**
 * changes the state of the connection and notifies the application about the change (5.2.2, 5.6.3)
 * @param connection the connection
 * @param state the new state
 */
void sr_change_state(struct rasta_connection *connection, rasta_sr_state state);

/**
 * fires the onReceive event set in the rasta handle
 * @param result
 */
void fire_on_receive(struct rasta_notification_result result);

/**
 * fires the onDisconnectionRequest event set in the rasta handle
 * @param result
 * @param data
 */
void fire_on_discrequest_state_change(struct rasta_notification_result result, struct RastaDisconnectionData data);

/**
 * fires the onDiagnosticAvailable event set in the rasta handle
 * @param result
 */
void fire_on_diagnostic_notification(struct rasta_notification_result result);

/**
 * fires the onHandshakeComplete event set in the rasta handle
 * @param result
 */
void fire_on_handshake_complete(struct rasta_notification_result result);

/**
 * fires the onHeartbeatTimeout event set in the rasta handle
 * @param result
 */
void fire_on_heartbeat_timeout(struct rasta_notification_result result);

void init_send_key_exchange_event(timed_event *ev, struct timed_event_data *carry_data,
                                  struct rasta_connection *connection);

/**
 * initializes the RaSTA handle with a given configuration and logger
 * @param user_configuration the user configuration containing the handle to initialize
 * @param config the configuration to initialize the handle with
 * @param logger the logger to use
 */
void rasta_socket(rasta *user_configuration, rasta_config_info *config, struct logger_t *logger);
