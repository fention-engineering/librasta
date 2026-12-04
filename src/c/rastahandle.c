#include "rastahandle.h"

#include <stdlib.h>
#include <string.h>

#include "rasta_connection.h"
#include "util/rmemory.h"

static rasta_connection_state public_state(rasta_sr_state state) {
    switch (state) {
    case RASTA_CONNECTION_CLOSED:
        return RASTA_STATE_CLOSED;
    case RASTA_CONNECTION_DOWN:
        return RASTA_STATE_DOWN;
    case RASTA_CONNECTION_UP:
        return RASTA_STATE_UP;
    case RASTA_CONNECTION_RETRREQ:
        return RASTA_STATE_RETRANSMISSION_REQUESTED;
    case RASTA_CONNECTION_RETRRUN:
        return RASTA_STATE_RETRANSMISSION_RUNNING;
    default:
        // START and the (non standard) key exchange states: the connection is being set up
        return RASTA_STATE_START;
    }
}

static unsigned int fifo_free(fifo_t *fifo) {
    return fifo == NULL ? 0 : fifo->max_size - fifo->size;
}

static unsigned int fifo_used(fifo_t *fifo) {
    return fifo == NULL ? 0 : fifo->size;
}

struct rasta_notification_result sr_create_notification_result(struct rasta_handle *handle, struct rasta_connection *connection) {
    UNUSED(handle);
    struct rasta_notification_result r;
    memset(&r, 0, sizeof(r));
    if (connection == NULL) {
        return r;
    }

    r.connection = connection;
    r.sender_id = connection->my_id;
    r.receiver_id = connection->remote_id;
    r.network_id = connection->network_id;

    // 5.2.1 ConnectionStateRequest / 5.2.2 connectionStateNotification: state, buffer utilization (messages not
    // yet sent and not yet confirmed, and the remaining capacity) and the receive buffer size of the partner
    r.state = public_state(connection->current_state);
    r.buffer_used = fifo_used(connection->fifo_send) + fifo_used(connection->fifo_retransmission);
    r.buffer_free = fifo_free(connection->fifo_send) + fifo_free(connection->fifo_retransmission);
    r.remote_receive_buffer_size = connection->connected_recv_buffer_size;

    // 5.2.2 diagnosticNotification: error counters (5.5.5) and distribution of T_rtd and T_alive (5.5.6.4)
    r.errors.safety = connection->errors.safety;
    r.errors.address = connection->errors.address;
    r.errors.type = connection->errors.type;
    r.errors.sn = connection->errors.sn;
    r.errors.cs = connection->errors.cs;
    r.errors.payload = connection->errors.payload;
    r.diagnostic_interval_count = connection->diagnostic_intervals_length;
    r.diagnostic_intervals = connection->diagnostic_intervals;
    return r;
}

static struct rasta_handle *handle_of(struct rasta_notification_result *result) {
    if (result->connection == NULL) {
        return NULL;
    }
    return result->connection->receive_handle.handle;
}

void fire_on_connection_state_change(struct rasta_notification_result result) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_connection_state_change != NULL) {
        h->notifications.on_connection_state_change(&result);
    }
}

void fire_on_receive(struct rasta_notification_result result) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_receive != NULL) {
        h->notifications.on_receive(&result);
    }
}

void fire_on_discrequest_state_change(struct rasta_notification_result result, struct RastaDisconnectionData data) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_disconnection_request_received != NULL) {
        h->notifications.on_disconnection_request_received(&result, data.reason, data.details);
    }
}

void fire_on_diagnostic_notification(struct rasta_notification_result result) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_diagnostic_notification != NULL) {
        h->notifications.on_diagnostic_notification(&result);
    }
}

void fire_on_handshake_complete(struct rasta_notification_result result) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_handshake_complete != NULL) {
        h->notifications.on_handshake_complete(&result);
    }
}

void fire_on_heartbeat_timeout(struct rasta_notification_result result) {
    struct rasta_handle *h = handle_of(&result);
    if (h != NULL && h->notifications.on_heartbeat_timeout != NULL) {
        h->notifications.on_heartbeat_timeout(&result);
    }
}

void rasta_handle_init(struct rasta_handle *h, rasta_config_info *config, struct logger_t *logger) {
    h->config = config;
    h->logger = logger;

    // set notification pointers to NULL
    h->notifications.on_receive = NULL;
    h->notifications.on_connection_state_change = NULL;
    h->notifications.on_diagnostic_notification = NULL;
    h->notifications.on_disconnection_request_received = NULL;
    h->notifications.on_redundancy_diagnostic_notification = NULL;
}
