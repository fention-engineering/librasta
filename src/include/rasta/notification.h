#pragma once

#ifdef __cplusplus
extern "C" { // only need to export C interface if
             // used by C++ source code
#endif

#include <stdint.h>

struct rasta_connection;

/**
 * states of a connection of the safety and retransmission layer (5.6.1)
 */
typedef enum {
    RASTA_STATE_CLOSED,
    RASTA_STATE_DOWN,
    RASTA_STATE_START,
    RASTA_STATE_UP,
    RASTA_STATE_RETRANSMISSION_REQUESTED,
    RASTA_STATE_RETRANSMISSION_RUNNING
} rasta_connection_state;

/**
 * values of the error counters (5.5.5)
 */
struct rasta_error_counter_values {
    unsigned int safety;
    unsigned int address;
    unsigned int type;
    unsigned int sn;
    unsigned int cs;
    /**
     * received Data or RetrData message whose payload does not have the structure of 5.5.10 (Table 16). This
     * counter is not defined in 5.5.5, the error counters are not compatibility relevant.
     */
    unsigned int payload;
};

/**
 * sub interval of the channel quality monitoring (5.5.6.4)
 */
struct rasta_diagnostic_interval {
    /**
     * start of the sub interval in ms (inclusive)
     */
    unsigned int interval_start;
    /**
     * end of the sub interval in ms (exclusive)
     */
    unsigned int interval_end;
    /**
     * number of messages whose T_rtd lies in this sub interval
     */
    unsigned int message_count;
    /**
     * number of messages whose T_alive lies in this sub interval
     */
    unsigned int t_alive_message_count;
};

/**
 * struct that is passed to all notifications and returned by the connection state request (5.2.1, 5.2.2)
 */
struct rasta_notification_result {
    /**
     * the connection the notification belongs to
     */
    struct rasta_connection *connection;

    /**
     * sender ID, receiver ID and RaSTA network ID identifying the connection
     */
    uint32_t sender_id;
    uint32_t receiver_id;
    uint32_t network_id;

    /**
     * the state of the connection (5.6.1)
     */
    rasta_connection_state state;

    /**
     * buffer utilization: number of messages not yet sent or not yet confirmed
     */
    unsigned int buffer_used;

    /**
     * buffer utilization: remaining capacity for such messages
     */
    unsigned int buffer_free;

    /**
     * size of the receive buffer of the partner (N_sendmax) in messages, -1 if unknown
     */
    int remote_receive_buffer_size;

    /**
     * current values of the error counters (5.5.5)
     */
    struct rasta_error_counter_values errors;

    /**
     * distribution of the measured T_rtd and T_alive values (5.5.6.4), valid during the notification only
     */
    unsigned int diagnostic_interval_count;
    const struct rasta_diagnostic_interval *diagnostic_intervals;
};

/**
 * Notification that an application message is ready for processing (receiveNotification, 5.2.2).
 * @param result the state of the connection that received the message, only valid during the call
 */
typedef void (*on_receive_ptr)(struct rasta_notification_result *result);

/**
 * Notification that the state of a connection has changed (connectionStateNotification, 5.2.2).
 * @param result the state of the connection after the change, only valid during the call
 */
typedef void (*on_connection_state_change_ptr)(struct rasta_notification_result *result);

/**
 * Notification that a diagnostic interval of the channel quality monitoring has elapsed
 * (diagnosticNotification, 5.2.2 and 5.5.6.4).
 * @param result the state of the connection including the distribution of the measured T_rtd and T_alive values,
 *               only valid during the call
 */
typedef void (*on_diagnostic_notification_ptr)(struct rasta_notification_result *result);

/**
 * Notification that a disconnection request (DiscReq) was received from the partner (5.4.6).
 * @param result the state of the connection that received the DiscReq, only valid during the call
 * @param reason the reason for the disconnection transmitted in the DiscReq
 * @param detail the detailed reason for the disconnection transmitted in the DiscReq
 */
typedef void (*on_disconnection_request_received_ptr)(struct rasta_notification_result *result, unsigned short reason, unsigned short detail);

/**
 * Notification that the handshake of a connection was completed successfully and the connection is in state UP.
 * @param result the state of the connection, only valid during the call
 */
typedef void (*on_handshake_complete_ptr)(struct rasta_notification_result *result);

/**
 * Notification that the heartbeat timer T_i of a connection has expired.
 * @param result the state of the connection, only valid during the call
 */
typedef void (*on_heartbeat_timeout_ptr)(struct rasta_notification_result *result);

typedef struct redundancy_mux redundancy_mux;
struct receive_event_data;
struct sockaddr_in;

/**
 * Notification that a new redundancy channel has sent data to this entity.
 * @param mux the redundancy multiplexer that received the data
 * @param id the ID of the new redundancy channel
 */
typedef void (*on_new_connection_ptr)(redundancy_mux *mux, unsigned long id);

/**
 * Diagnostic notification of the redundancy layer for one transport channel (6.2.2 and 6.6.3.2).
 * @param mux the redundancy multiplexer the redundancy channel belongs to
 * @param n_diagnose the number of messages the diagnosis is based on (N_diagnose)
 * @param n_missed the number of messages that were missed or arrived more than T_seq later than on the fastest
 *                 transport channel (N_missed)
 * @param t_drift the delay indicator (T_drift)
 * @param t_drift2 the quadratic delay indicator (T_drift2)
 * @param channel_id the ID of the redundancy channel the values belong to
 * @param transport_channel_index the index of the transport channel the values belong to
 */
typedef void (*on_diagnostics_available_red_ptr)(redundancy_mux *mux, int n_diagnose, int n_missed, unsigned long t_drift,
                                                 unsigned long t_drift2, unsigned long channel_id,
                                                 unsigned int transport_channel_index);

/**
 * function pointers for the notifications that are specified in 5.2.2
 */
struct rasta_notification_ptr {
    /**
     * called when an application message is ready for processing (receiveNotification)
     */
    on_receive_ptr on_receive;

    /**
     * called when the state of a connection has changed (connectionStateNotification)
     */
    on_connection_state_change_ptr on_connection_state_change;

    /**
     * called when a diagnostic interval of the channel quality monitoring has elapsed (diagnosticNotification)
     */
    on_diagnostic_notification_ptr on_diagnostic_notification;

    /**
     * called when a disconnection request (DiscReq) was received
     */
    on_disconnection_request_received_ptr on_disconnection_request_received;

    /**
     * called when diagnostic data of a transport channel of the redundancy layer is available (6.2.2)
     */
    on_diagnostics_available_red_ptr on_redundancy_diagnostic_notification;

    /**
     * called when the handshake of a connection was completed successfully and the connection is in state UP
     */
    on_handshake_complete_ptr on_handshake_complete;

    /**
     * called when the heartbeat timer T_i of a connection has expired
     */
    on_heartbeat_timeout_ptr on_heartbeat_timeout;
};

/**
 * the notification result together with the reason and detail of a received disconnection request (5.4.6)
 */
struct rasta_disconnect_notification_result {
    struct rasta_notification_result result;
    unsigned short reason;
    unsigned short detail;
};

/**
 * representation of the notifications that are available for the redundancy layer
 */
typedef struct
{
    /**
     * called when diagnostic data of a transport channel is available
     */
    on_diagnostics_available_red_ptr on_diagnostics_available;

    /**
     * called when a new redundancy channel has sent data to this entity
     */
    on_new_connection_ptr on_new_connection;
} rasta_redundancy_notifications;

#ifdef __cplusplus
}
#endif
