#pragma once

#ifdef __cplusplus
extern "C" { // only need to export C interface if
             // used by C++ source code
#endif

#include <stddef.h>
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
 * pointer to a function that will be called when application messages are ready for processing
 * first parameter is the connection that fired the event
 */
typedef void (*on_receive_ptr)(struct rasta_notification_result *result);

/**
 * pointer to a function that will be called when connection state has changed
 * first parameter is the connection that fired the event
 */
typedef void (*on_connection_state_change_ptr)(struct rasta_notification_result *result);

/**
 * pointer to a function that will be called when diagnostic notification will be send
 * first parameter is the connection that fired the event
 * second parameter is the length for the provided array
 * third parameter it the array with tracked diagnostic data
 */
typedef void (*on_diagnostic_notification_ptr)(struct rasta_notification_result *result);

/**
 * pointer to a function that will be called when a DiscReq are received
 * first parameter is the connection that fired the event.
 * second parameter is the reason for this DiscReq
 * third parameter is the detail for this DiscReq
 */
typedef void (*on_disconnection_request_received_ptr)(struct rasta_notification_result *result, unsigned short reason, unsigned short detail);

/**
 * pointer to a function that will be called when an entity successfully completed the handshake and is now in state UP.
 * first parameter is the connection that fired the event
 */
typedef void (*on_handshake_complete_ptr)(struct rasta_notification_result *);

/**
 * pointer to a function that will be called when the T_i timer of an entity expired.
 * first parameter is the connection that fired the event
 */
typedef void (*on_heartbeat_timeout_ptr)(struct rasta_notification_result *);

typedef struct redundancy_mux redundancy_mux;
struct receive_event_data;
struct sockaddr_in;

/**
 * pointer to a function that will be called in a separate thread when a new entity has sent data to this entity
 * first parameter is the redundancy multiplexer that fired the event
 * 2nd parameter is id of the new redundancy channel / entity
 */
typedef void (*on_new_connection_ptr)(redundancy_mux *, unsigned long);

/**
 * pointer to a function that will be called in a separate thread when diagnostic data is available
 * first parameter is the redundancy multiplexer that fired the event
 * 2nd parameter is N_Diagnose
 * 3rd parameter is N_missed
 * 4th parameter is T_drift
 * 5th parameter is T_drift2
 * 6th parameter is id of redundancy channel where the notification originates
 * 7th parameter is the index of the transport channel the values belong to
 */
typedef void (*on_diagnostics_available_red_ptr)(redundancy_mux *, int, int, unsigned long, unsigned long,
                                                 unsigned long, unsigned int);

/**
 * function pointers for the notifications that are specified in 5.2.2
 */
struct rasta_notification_ptr {
    /**
     * called when a application message is ready for processing
     */
    on_receive_ptr on_receive;

    /**
     * called when connection state has changed
     */
    on_connection_state_change_ptr on_connection_state_change;

    /**
     * called when diagnostic notification will be send
     */
    on_diagnostic_notification_ptr on_diagnostic_notification;

    /**
     * called when a DiscReq are received
     */
    on_disconnection_request_received_ptr on_disconnection_request_received;

    /**
     * called when a diagnostic notification of the redundancy layer occures
     */
    on_diagnostics_available_red_ptr on_redundancy_diagnostic_notification;

    /**
     * called when an entity successfully completed the handshake and is now in state UP
     */
    on_handshake_complete_ptr on_handshake_complete;

    /**
     * called when the T_i timer of an entity expired
     */
    on_heartbeat_timeout_ptr on_heartbeat_timeout;
};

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
     * the assigned function is called when diagnose information of a transport channel is available.
     * The function will be called in a separate thread
     */
    on_diagnostics_available_red_ptr on_diagnostics_available;

    /**
     * the assigned function is called when a new redundancy channel has sent data to this entity.
     * The function will be called in a separate thread
     */
    on_new_connection_ptr on_new_connection;
} rasta_redundancy_notifications;

#ifdef __cplusplus
}
#endif
