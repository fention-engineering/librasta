#include "safety_retransmission.h"

#include <rasta/rasta.h>

#include "../rasta_connection.h"
#include "../rastahandle.h"
#include "../redundancy/rasta_redundancy_channel.h"
#include "../retransmission/handlers.h"
#include "../transport/events.h"
#include "../transport/transport.h"
#include "../util/rmemory.h"
#include "protocol.h"

void log_main_loop_state(struct rasta_handle *h, event_system *ev_sys, const char *message);

/**
 * Granularity of the local clock (Delta t in 5.5.6.2), cur_timestamp() has a resolution of 1 ms
 */
#define RASTA_CLOCK_GRANULARITY_MS 1

/**
 * Age of the reference point CTS_R in local time, i.e. T_local + Delta t - CTS_R (modulo 2^32, 5.5.6.1)
 */
static uint32_t sr_age_of_cts_r(struct rasta_connection *con) {
    return (uint32_t)(cur_timestamp() + RASTA_CLOCK_GRANULARITY_MS - con->cts_r);
}

void sr_restart_ti(struct rasta_connection *con) {
    // 5.5.6.2: T_i = T_max - T_rtd with T_rtd = T_local + Delta t - CTS_PDU.
    // CTS_R has been set to CTS_PDU before, so the timer expires T_max after the reference point CTS_R.
    uint32_t t_rtd = sr_age_of_cts_r(con);
    uint32_t t_max = con->config->sending.t_max;
    con->t_i = (t_rtd >= t_max) ? 0 : t_max - t_rtd;

    con->timeout_event.interval = (uint64_t)con->t_i * NS_PER_MS;
    enable_timed_event(&con->timeout_event);
}

bool sr_ti_expired(struct rasta_connection *con) {
    return con->timeout_event.enabled && sr_age_of_cts_r(con) >= con->config->sending.t_max;
}

int sr_handle_ti_expired(struct rasta_connection *con) {
    // 5.6.2, Table 18, event "Zeitspanne ankommende Nachrichten (T_i)": [1] send DiscReq(4) -> Closed
    fire_on_heartbeat_timeout(sr_create_notification_result(NULL, con));
    sr_close_connection(con, RASTA_DISC_REASON_TIMEOUT, 0);
    logger_log(con->logger, LOG_LEVEL_INFO, "RaSTA T_i", "T_i expired - disconnected");
    return 1;
}

void reset_diagnostic(struct rasta_connection *connection) {
    connection->received_diagnostic_message_count = 0;
    for (unsigned int i = 0; i < connection->diagnostic_intervals_length; i++) {
        connection->diagnostic_intervals[i].message_count = 0;
        connection->diagnostic_intervals[i].t_alive_message_count = 0;
    }
}

static struct rasta_diagnostic_interval *find_diagnostic_interval(struct rasta_connection *connection, uint32_t value) {
    for (unsigned int i = 0; i < connection->diagnostic_intervals_length; i++) {
        if (connection->diagnostic_intervals[i].interval_start <= value && value < connection->diagnostic_intervals[i].interval_end) {
            return &connection->diagnostic_intervals[i];
        }
    }
    return NULL;
}

void sr_diagnostic_update(struct rasta_connection *connection, struct RastaPacket *receivedPacket, rasta_config_sending *cfg) {
    // 5.5.6.4: every received message relevant for the timing supervision increases the counter of the sub interval
    // its T_rtd lies in, and a second counter for the sub interval of T_alive = T_local - CTS_R (CTS_R being the
    // reference point before this message, i.e. how close T_i came to expiring)
    uint32_t t_local = cur_timestamp();
    uint32_t t_rtd = (uint32_t)(t_local + RASTA_CLOCK_GRANULARITY_MS - receivedPacket->confirmed_timestamp);
    uint32_t t_alive = (uint32_t)(t_local - connection->cts_r);

    struct rasta_diagnostic_interval *interval = find_diagnostic_interval(connection, t_rtd);
    if (interval != NULL) {
        ++interval->message_count;
    }
    interval = find_diagnostic_interval(connection, t_alive);
    if (interval != NULL) {
        ++interval->t_alive_message_count;
    }

    ++connection->received_diagnostic_message_count;
    if (connection->received_diagnostic_message_count >= cfg->diag_window) {
        // the measurement window N_diagWindow is complete: notify and reset the counters
        fire_on_diagnostic_notification(sr_create_notification_result(NULL, connection));
        reset_diagnostic(connection);
    }
}

void sr_add_app_messages_to_buffer(struct rasta_connection *con, struct RastaPacket *packet) {
    struct RastaMessageData received_data;
    received_data = extractMessageData(packet);

    logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA add to buffer", "received %d application messages", received_data.count);

    for (unsigned int i = 0; i < received_data.count; ++i) {

        // push into queue
        struct RastaByteArray *to_fifo = rmalloc(sizeof(struct RastaByteArray));
        allocateRastaByteArray(to_fifo, received_data.data_array[i].length);
        rmemcpy(to_fifo->bytes, received_data.data_array[i].bytes, received_data.data_array[i].length);

        if (!fifo_push(con->fifo_receive, to_fifo)) {
            logger_log(con->logger, LOG_LEVEL_INFO, "RaSTA add to buffer", "could not insert message into receive queue because it is full");
        }

        // fire onReceive event
        fire_on_receive(sr_create_notification_result(NULL, con));
    }

    freeRastaMessageData(&received_data);
}

bool sr_flow_control_allows_sending(struct rasta_connection *con) {
    if (con->connected_recv_buffer_size < 0) {
        // N_sendmax of the receiver is not known yet
        return true;
    }
    // 5.5.9 rule 1: the number of sent and unconfirmed messages must not exceed N_sendmax of the receiver.
    // All messages up to and including CS_R are confirmed, SN_T is the next sequence number to send.
    uint32_t first_unconfirmed = con->cs_r + 1;
    if (con->flow_control_restarted) {
        // 5.5.9 rule 4: after a RetrReq, only the messages sent from then on count (modulo 2^32)
        if ((int32_t)(con->flow_control_restart_sn - first_unconfirmed) > 0) {
            first_unconfirmed = con->flow_control_restart_sn;
        } else {
            // the partner has confirmed messages sent after the RetrReq, CS_R is the reference again
            con->flow_control_restarted = false;
        }
    }
    uint32_t unconfirmed = (uint32_t)(con->sn_t - first_unconfirmed);
    return unconfirmed < (uint32_t)con->connected_recv_buffer_size;
}

void sr_acknowledge_if_mwa_reached(struct rasta_connection *con) {
    if (con->current_state != RASTA_CONNECTION_UP && con->current_state != RASTA_CONNECTION_RETRREQ &&
        con->current_state != RASTA_CONNECTION_RETRRUN) {
        return;
    }
    // 5.5.9 rule 3: an additional confirmation is sent as soon as the number of received, unconfirmed and
    // formally correct messages reaches MWA. The sequence numbers of received formally correct messages are
    // consecutive, so the number of unconfirmed messages is CS_T - (CS_PDU of the last sent message).
    uint32_t unconfirmed_received = (uint32_t)(con->cs_t - con->cs_t_sent);
    if (unconfirmed_received >= con->config->sending.mwa) {
        logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA flow control", "MWA reached, sending confirmation");
        // pending data is sent as confirmation instead of an additional heartbeat (rule 1 still applies)
        sr_send_heartbeat_or_pending_data(con);
    }
}

bool sr_receive_buffer_has_space(struct rasta_connection *con, struct RastaPacket *packet) {
    // count the application messages in the packet (5.5.10)
    unsigned int count = 0;
    unsigned int offset = 0;
    while (offset + 2 <= packet->data.length) {
        offset += 2 + leShortToHost(&packet->data.bytes[offset]);
        count++;
    }
    return con->fifo_receive->max_size - fifo_get_size(con->fifo_receive) >= count;
}

void sr_flush_send_queue(struct rasta_connection *con) {
    // send Data messages until the send queue is empty or no further message may be sent (flow control)
    while (sr_send_queue_item_count(con) > 0) {
        uint32_t sn_t = con->sn_t;
        data_send_event(&con->send_handle, -1);
        if (con->sn_t == sn_t) {
            break;
        }
    }
}

void sr_send_heartbeat_or_pending_data(struct rasta_connection *con) {
    if (sr_send_queue_item_count(con) > 0) {
        // 5.5.9 rule 2: if data is waiting to be sent, the heartbeat is sent only after this data. Data messages
        // count as heartbeats (5.7.2). A heartbeat must not be generated between the SendData call and sending the
        // data, as its newer CTS would break the sequence of the confirmed timestamps (5.5.6.2, 5.5.10).
        data_send_event(&con->send_handle, -1);
        return;
    }
    sendHeartbeat(con, 1);
}

void sr_store_for_retransmission(struct rasta_connection *con, struct RastaByteArray *packet, uint32_t sequence_number) {
    struct RastaByteArray *to_fifo = rmalloc(sizeof(struct RastaByteArray));
    allocateRastaByteArray(to_fifo, packet->length);
    rmemcpy(to_fifo->bytes, packet->bytes, packet->length);
    if (!fifo_push(con->fifo_retransmission, to_fifo)) {
        // 5.5.11: the message is not available for a retransmission anymore. Remember this, so that a
        // retransmission request covering this message leads to a DiscReq(7) (5.6.2).
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA retransmission", "retransmission queue is full, message with sn = %lu cannot be retransmitted",
                   (long unsigned int)sequence_number);
        con->retransmission_data_lost = true;
        con->retransmission_lost_sn = sequence_number;
        freeRastaByteArray(to_fifo);
        rfree(to_fifo);
    }
}

bool sr_unconfirmed_data_available(struct rasta_connection *con, uint32_t confirmed_sequence_number) {
    // all messages up to and including confirmed_sequence_number are confirmed (5.5.11)
    return !con->retransmission_data_lost || (int32_t)(confirmed_sequence_number - con->retransmission_lost_sn) >= 0;
}

void sr_remove_confirmed_messages(struct rasta_connection *con) {
    // remove confirmed messages from retransmission fifo
    logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA remove confirmed", "confirming messages with SN_PDU <= %lu", (long unsigned int)con->cs_r);

    // 5.5.11: a sent message with SN_PDU = x is confirmed, if CS_R = y and y - x >= 0 (modulo 2^32).
    // The retransmission queue only contains Data and RetrData messages, so CS_R does not necessarily
    // refer to an element of the queue (e.g. if it confirms a heartbeat). Therefore, only the leading
    // elements that are actually confirmed may be removed, all others have to be kept until confirmation.
    struct RastaByteArray *elem;
    while ((elem = fifo_peek(con->fifo_retransmission)) != NULL) {
        uint32_t sequence_number = leLongToHost(&elem->bytes[12]);

        if ((int32_t)(con->cs_r - sequence_number) < 0) {
            // this and all following messages are not confirmed yet
            break;
        }

        logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA remove confirmed", "removing packet with sn = %lu",
                   (long unsigned int)sequence_number);

        fifo_pop(con->fifo_retransmission);
        freeRastaByteArray(elem);
        rfree(elem);
    }

    if (con->retransmission_data_lost && (int32_t)(con->cs_r - con->retransmission_lost_sn) >= 0) {
        // the lost messages have been confirmed in the meantime
        con->retransmission_data_lost = false;
    }

    // sending is now possible again (space in the retransmission queue is available), so we should trigger it
    if (fifo_full(con->fifo_send)) {
        data_send_event(&con->send_handle, -1);
    }
}

/* ----- processing of received packet types ----- */

int sr_cts_in_seq(struct rasta_connection *con, rasta_config_sending *cfg, struct RastaPacket *packet) {

    if (packet->type == RASTA_TYPE_HB || packet->type == RASTA_TYPE_DATA || packet->type == RASTA_TYPE_RETRDATA) {
        // cts_in_seq := 0 <= CTS_PDU - CTS_R < T_max
        // Timestamps overflow (5.5.6.1), so the difference is evaluated modulo 2^32. A CTS_PDU that lies
        // before CTS_R results in a huge unsigned difference and thus fails the check.
        return (uint32_t)(packet->confirmed_timestamp - con->cts_r) < cfg->t_max;
    } else {
        // for any other type return always true
        return 1;
    }
}

int sr_sn_in_seq(struct rasta_connection *con, struct RastaPacket *packet) {
    if (packet->type == RASTA_TYPE_CONNREQ || packet->type == RASTA_TYPE_CONNRESP ||
        packet->type == RASTA_TYPE_RETRRESP || packet->type == RASTA_TYPE_DISCREQ) {
        // return always true
        return 1;
    } else {
        // check sn_in_seq := sn_r == sn_pdu
        return (con->sn_r == packet->sequence_number);
    }
}

int sr_sn_range_valid(struct rasta_connection *con, rasta_config_sending *cfg, struct RastaPacket *packet) {
    // for types ConReq, ConResp and RetrResp return true
    if (packet->type == RASTA_TYPE_CONNREQ || packet->type == RASTA_TYPE_CONNRESP || packet->type == RASTA_TYPE_RETRRESP) {
        return 1;
    }

    // else
    // seq. nr. in range when 0 <= SN_PDU - SN_R <= N_SENDMAX * 10
    // Sequence numbers overflow (5.5.1), so the difference is evaluated modulo 2^32
    return (uint32_t)(packet->sequence_number - con->sn_r) <= (uint32_t)cfg->send_max * 10;
}

int sr_cs_valid(struct rasta_connection *con, struct RastaPacket *packet) {
    if (packet->type == RASTA_TYPE_CONNREQ) {
        // initial CS_PDU has to be 0
        return (packet->confirmed_sequence_number == 0);
    } else if (packet->type == RASTA_TYPE_CONNRESP) {
        // has to be identical to last used (sent) seq. nr.
        return (packet->confirmed_sequence_number == (con->sn_t - 1));
    } else {
        // 0 <= CS_PDU - CS_R < SN_T - CS_R
        // Sequence numbers overflow (5.5.1), so all differences are evaluated modulo 2^32
        return (uint32_t)(packet->confirmed_sequence_number - con->cs_r) < (uint32_t)(con->sn_t - con->cs_r);
    }
}

int sr_message_type_defined(struct RastaPacket *packet) {
    // 5.3.3, Table 2
    switch (packet->type) {
    case RASTA_TYPE_CONNREQ:
    case RASTA_TYPE_CONNRESP:
    case RASTA_TYPE_RETRREQ:
    case RASTA_TYPE_RETRRESP:
    case RASTA_TYPE_DISCREQ:
    case RASTA_TYPE_HB:
    case RASTA_TYPE_DATA:
    case RASTA_TYPE_RETRDATA:
        return 1;
#ifdef ENABLE_OPAQUE
    case RASTA_TYPE_KEX_REQUEST:
    case RASTA_TYPE_KEX_RESPONSE:
    case RASTA_TYPE_KEX_AUTHENTICATION:
        return 1;
#endif
    default:
        return 0;
    }
}

int sr_message_authentic(struct rasta_connection *con, struct RastaPacket *packet) {
    return (packet->sender_id == con->remote_id && packet->receiver_id == con->my_id);
}

void sr_change_state(struct rasta_connection *connection, rasta_sr_state state) {
    if (connection->current_state == state) {
        return;
    }
    connection->current_state = state;
    // 5.2.2: as soon as the state of the connection changes, the application is notified
    fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
}

/**
 * resets the connection data and stops the timers, without changing the state
 */
static void sr_reset_connection_data(struct rasta_connection *connection) {
    connection->connected_recv_buffer_size = -1;
    connection->hb_locked = 1;
    connection->retransmission_data_lost = false;
    connection->flow_control_restarted = false;

    disable_timed_event(&connection->send_heartbeat_event);
    disable_timed_event(&connection->timeout_event);
    disable_timed_event(&connection->tdown_event);
    // Data must only be sent in Up, RetrReq and RetrRun (5.6.2, Table 18, service "Sende Daten")
    disable_timed_event(&connection->send_handle.send_event);
}

static void sr_clear_byte_array_fifo(fifo_t *fifo) {
    struct RastaByteArray *elem;
    while (fifo != NULL && (elem = fifo_pop(fifo)) != NULL) {
        freeRastaByteArray(elem);
        rfree(elem);
    }
}

static void sr_clear_send_fifo(fifo_t *fifo) {
    struct rasta_queued_message *elem;
    while (fifo != NULL && (elem = fifo_pop(fifo)) != NULL) {
        freeRastaByteArray(&elem->message);
        rfree(elem);
    }
}

/**
 * Discards everything that belongs to a previous connection: the queues and the protocol variables, which have to be
 * initialized with 0 (5.6.2). Otherwise application messages of the previous connection would be sent (with a
 * confirmed timestamp of the previous connection) or retransmitted on the new connection, unconfirmable messages
 * would block the retransmission queue, and old received messages would be delivered as messages of the new connection.
 */
static void sr_reset_protocol_state(struct rasta_connection *connection) {
    sr_clear_send_fifo(connection->fifo_send);
    sr_clear_byte_array_fifo(connection->fifo_retransmission);
    sr_clear_byte_array_fifo(connection->fifo_receive);

    connection->sn_t = 0;
    connection->sn_r = 0;
    connection->cs_t = 0;
    connection->cs_r = 0;
    connection->ts_r = 0;
    connection->cts_r = 0;
    connection->cs_t_sent = 0;
    connection->retransmission_lost_sn = 0;
    connection->flow_control_restart_sn = 0;
}

void sr_reset_connection(struct rasta_connection *connection) {
    sr_change_state(connection, RASTA_CONNECTION_CLOSED);
    sr_reset_connection_data(connection);
}

void sr_open_server_connection(struct rasta_connection *connection) {
    // 5.6.2, Table 18, service "Verbindung aufbauen" in state Closed (server): -> Down
    sr_init_connection(connection, RASTA_ROLE_SERVER);

    // 5.6.3: the redundancy channel is opened when leaving state Closed
    redundancy_channel_init(connection->redundancy_channel);

    sr_change_state(connection, RASTA_CONNECTION_DOWN);

    // 5.5.12: on entering state Down, T_down is started with 10 * T_max
    connection->tdown_event.interval = 10ull * connection->config->sending.t_max * NS_PER_MS;
    enable_timed_event(&connection->tdown_event);
}

void sr_report_diagnostics_on_close(struct rasta_connection *connection) {
    // 5.5.6.4: if the connection is closed before the measurement window is complete, the current counters are
    // reported as well
    if (connection->received_diagnostic_message_count > 0) {
        fire_on_diagnostic_notification(sr_create_notification_result(NULL, connection));
        reset_diagnostic(connection);
    }
}

void sr_close_connection(struct rasta_connection *connection, rasta_disconnect_reason reason, unsigned short details) {
    sr_report_diagnostics_on_close(connection);

    if (connection->current_state == RASTA_CONNECTION_DOWN || connection->current_state == RASTA_CONNECTION_CLOSED) {
        sr_reset_connection(connection);

        redundancy_channel_close(connection, connection->redundancy_channel);

    } else {
        // need to send DiscReq
        sr_reset_connection(connection);
        sendDisconnectionRequest(connection, reason, details);

        sr_change_state(connection, RASTA_CONNECTION_CLOSED);

        redundancy_channel_close(connection, connection->redundancy_channel);
    }
}

void sr_diagnostic_interval_init(struct rasta_connection *connection, rasta_config_sending *cfg) {
    connection->received_diagnostic_message_count = 0;
    rfree(connection->diagnostic_intervals);

    unsigned int diagnostic_interval_length = cfg->t_max / DIAGNOSTIC_INTERVAL_SIZE;
    if (cfg->t_max % DIAGNOSTIC_INTERVAL_SIZE > 0) {
        ++diagnostic_interval_length;
    }
    connection->diagnostic_intervals = rmalloc(diagnostic_interval_length * sizeof(struct rasta_diagnostic_interval));
    connection->diagnostic_intervals_length = diagnostic_interval_length;
    for (unsigned int i = 0; i < diagnostic_interval_length; i++) {
        struct rasta_diagnostic_interval sub_interval;

        sub_interval.interval_start = DIAGNOSTIC_INTERVAL_SIZE * i;
        // last interval_end could be greater than T_MAX but we don't care. Every connection will be closed when you exceed T_MAX
        sub_interval.interval_end = sub_interval.interval_start + DIAGNOSTIC_INTERVAL_SIZE;
        sub_interval.message_count = 0;
        sub_interval.t_alive_message_count = 0;

        connection->diagnostic_intervals[i] = sub_interval;
    }
}

void sr_init_connection(struct rasta_connection *connection, rasta_role role) {
    // The state is not changed here: the caller enters the next state directly, so that the application is only
    // notified about actual state changes (5.2.2). E.g. a ConnReq received in Down leads to Start, not to
    // Closed, Down and Start.
    sr_reset_connection_data(connection);
    sr_reset_protocol_state(connection);
    connection->role = role;

    // 5.5.5: all error counters are reset when a connection is set up. They are kept when the connection is
    // closed, so that they are still available for diagnosis.
    memset(&connection->errors, 0, sizeof(connection->errors));

    // initialize the sub intervals of the channel quality monitoring (5.5.6.4)
    sr_diagnostic_interval_init(connection, &connection->config->sending);

    // reset last rekeying time
#ifdef ENABLE_OPAQUE
    connection->kex_state.last_key_exchanged_millis = 0;
#endif
}

void sr_retransmit_data(rasta_connection *connection) {

    // prepare Array Buffer
    struct RastaByteArray packets[connection->config->retransmission.max_retransmission_queue_size];

    int buffer_n = 0; // how many valid elements are in the buffer
    buffer_n = fifo_get_size(connection->fifo_retransmission);
    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "found %d unconfirmed packets", buffer_n);

    // get all packets and store them in the buffer
    for (int j = 0; j < buffer_n; ++j) {
        struct RastaByteArray *element;
        element = fifo_pop(connection->fifo_retransmission);

        allocateRastaByteArray(&packets[j], element->length);
        rmemcpy(packets[j].bytes, element->bytes, element->length);

        freeRastaByteArray(element);
        rfree(element);
    }

    // re-open fifo in write mode
    // now retransmit each packet in the buffer with new sequence numbers
    for (int i = 0; i < buffer_n; i++) {
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "retransmit packet %d", i);

        // retrieve retransmission data to
        struct RastaPacket old_p;
        bytesToRastaPacket(packets[i], &connection->redundancy_channel->hashing_context, &old_p);
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "convert packet %d to packet structure", i);

        struct RastaMessageData app_messages = extractMessageData(&old_p);
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "extract data from packet %d ", i);

        // create new packet for retransmission
        // 5.5.6.2: for retransmitted data, the CTS field keeps the originally entered value. All other fields
        // are filled with the current values (5.5.11).
        struct RastaPacket data = createRetransmittedDataMessage(connection->remote_id, connection->my_id, connection->sn_t,
                                                                 connection->cs_t, cur_timestamp(), old_p.confirmed_timestamp,
                                                                 app_messages, &connection->redundancy_channel->hashing_context);
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "created retransmission packet %d ", i);

        struct RastaByteArray new_p = rastaModuleToBytes(&data, &connection->redundancy_channel->hashing_context);

        // add packet to retrFifo again
        sr_store_for_retransmission(connection, &new_p, data.sequence_number);

        // send packet
        sr_send_packet(connection, &data);
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA retransmission", "retransmitted packet with old sn=%lu",
                   (long unsigned int)old_p.sequence_number);

        // increase sn_t
        connection->sn_t = connection->sn_t + 1;

        // set last message ts
        reschedule_event(&connection->send_heartbeat_event);

        // free allocated memory of current packet
        freeRastaByteArray(&packets[i]);
        freeRastaByteArray(&new_p);
        freeRastaByteArray(&old_p.data);
        freeRastaByteArray(&old_p.checksum);
        freeRastaByteArray(&data.data);
        freeRastaByteArray(&data.checksum);

        freeRastaMessageData(&app_messages);
    }

    // 5.5.11: close the retransmission immediately with a regular Data message or a heartbeat
    sr_send_heartbeat_or_pending_data(connection);
}

unsigned int sr_retransmission_queue_item_count(struct rasta_connection *connection) {
    return fifo_get_size(connection->fifo_retransmission);
}

unsigned int sr_send_queue_item_count(struct rasta_connection *connection) {
    return fifo_get_size(connection->fifo_send);
}

unsigned int sr_recv_queue_item_count(struct rasta_connection *connection) {
    return fifo_get_size(connection->fifo_receive);
}

void sr_listen(struct rasta_handle *h) {
    redundancy_mux_listen_channels(&h->mux);
}

int sr_send(struct rasta_handle *h, struct rasta_connection *con, struct RastaMessageData app_messages) {
    if (con == NULL)
        return -1;

    // 5.6.2, Table 18, service "Sende Daten": [4] send Data in Up, RetrReq and RetrRun (the state is kept)
    if (con->current_state == RASTA_CONNECTION_UP || con->current_state == RASTA_CONNECTION_RETRREQ ||
        con->current_state == RASTA_CONNECTION_RETRRUN) {
        if (app_messages.count > h->config->sending.max_packet) {
            // too many application messages
            logger_log(h->logger, LOG_LEVEL_ERROR, "RaSTA send", "too many application messages to send in one packet. Maximum is %d",
                       h->config->sending.max_packet);
            // do nothing and leave method with error code
            return -1;
        }

        for (unsigned int i = 0; i < app_messages.count; ++i) {
            struct RastaByteArray msg;
            msg = app_messages.data_array[i];

            // push into queue. 5.5.6.2: the CTS of a Data message is set when the data is taken over from the
            // upper layer, so that the waiting time in the send queue is part of the supervised time.
            struct rasta_queued_message *to_fifo = rmalloc(sizeof(struct rasta_queued_message));
            allocateRastaByteArray(&to_fifo->message, msg.length);
            rmemcpy(to_fifo->message.bytes, msg.bytes, msg.length);
            to_fifo->confirmed_timestamp = con->ts_r;

            if (fifo_full(con->fifo_send)) {
                // Flush, send queued messages now
                data_send_event(&con->send_handle, -1);
            }

            if (!fifo_push(con->fifo_send, to_fifo)) {
                logger_log(h->logger, LOG_LEVEL_INFO, "RaSTA send", "could not insert message into send queue");
                freeRastaByteArray(&to_fifo->message);
                rfree(to_fifo);
                return -1;
            } else {
                // Enable timed sending
                enable_timed_event(&con->send_handle.send_event);
                logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send", "data in send queue");
            }
        }

    } else if (con->current_state == RASTA_CONNECTION_CLOSED) {
        // [2] -> Closed
        return -1;
    } else {
        logger_log(h->logger, LOG_LEVEL_ERROR, "RaSTA send", "service not allowed");

        // Down: [1] -> Closed, Start: [1] send DiscReq(5) -> Closed (sr_close_connection does not send a
        // DiscReq in state Down)
        sr_close_connection(con, RASTA_DISC_REASON_SERVICENOTALLOWED, 0);

        // leave with error code
        return -1;
    }
    return 0;
}

struct rasta_connection *sr_connect(struct rasta_handle *h) {
    rasta_connection *connection = NULL;

    if (h->rasta_connection->remote_id == h->config->general.rasta_id_remote) {
        connection = h->rasta_connection;
    }

    if (connection == NULL) {
        return NULL;
    }

    if (connection->current_state != RASTA_CONNECTION_CLOSED) {
        // 5.6.2, Table 18, service "Verbindung aufbauen": Down -> [1] -> Closed,
        // Start / Up / RetrReq / RetrRun -> [1] send DiscReq(5) -> Closed
        logger_log(h->logger, LOG_LEVEL_ERROR, "RaSTA CONNECT", "service not allowed in the current state");
        sr_close_connection(connection, RASTA_DISC_REASON_SERVICENOTALLOWED, 0);
        return NULL;
    }

    if (redundancy_channel_connect(&h->mux, connection->redundancy_channel) != 0) {
        return NULL;
    }

    sr_init_connection(connection, RASTA_ROLE_CLIENT);

    // initialize seq nums and timestamps
    connection->sn_t = h->config->initial_sequence_number;

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA CONNECT", "Using %lu as initial sequence number",
               (long unsigned int)connection->sn_t);

    connection->cs_t = 0;
    connection->cts_r = cur_timestamp();
    connection->t_i = h->config->sending.t_max;

    unsigned char *version = (unsigned char *)RASTA_VERSION;

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA CONNECT", "Local version is %s", version);

    // send ConReq
    struct RastaPacket conreq = createConnectionRequest(connection->remote_id, connection->my_id,
                                                        connection->sn_t, cur_timestamp(),
                                                        h->config->sending.send_max,
                                                        version, &connection->redundancy_channel->hashing_context);
    connection->sn_i = connection->sn_t;

    // Send connection request immediately (don't go through packet batching)
    sr_send_packet(connection, &conreq);

    // increase sequence number
    connection->sn_t++;

    // update state
    sr_change_state(connection, RASTA_CONNECTION_START);

    freeRastaByteArray(&conreq.data);
    freeRastaByteArray(&conreq.checksum);

    // 5.5.6.2 / Table 14: on sending the ConnReq, T_i is started with T_max (CTS_R = T_local). If it expires in
    // state Start, the connection is closed with DiscReq(4) (Table 18).
    connection->hb_locked = 0;
    sr_restart_ti(connection);

    // Wait for connection response
    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA CONNECT", "awaiting connection response from %d", connection->remote_id);
    log_main_loop_state(h, h->ev_sys, "event-system started");
    event_system_start(h->ev_sys);

    // What happened? Timeout, or user abort, or success?
    if (connection->current_state != RASTA_CONNECTION_UP) {
        if (connection->current_state != RASTA_CONNECTION_CLOSED) {
            // the event loop was left without completing the handshake (e.g. cancelled by the application)
            sr_close_connection(connection, RASTA_DISC_REASON_USERREQUEST, 0);
        }
        return NULL;
    }

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA CONNECT", "handshake completed with %d", connection->remote_id);

    return connection;
}

void sr_disconnect(struct rasta_connection *con, unsigned short detailed_reason) {
    logger_log(con->logger, LOG_LEVEL_INFO, "RaSTA connection", "disconnected %X", con->remote_id);

    // 5.2.1 CloseConnection: the detailed reason given by the user is entered in the DiscReq (5.4.6)
    sr_close_connection(con, RASTA_DISC_REASON_USERREQUEST, detailed_reason);

    disable_timed_event(&con->timeout_event);
    disable_timed_event(&con->send_heartbeat_event);
#ifdef ENABLE_OPAQUE
    if (con->config->kex.rekeying_interval_ms) {
        disable_timed_event(&con->rekeying_event);
    }
#endif
}

void sr_cleanup(struct rasta_handle *h) {
    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA Cleanup", "Cleanup called");

    // set notification pointers to NULL
    h->notifications.on_receive = NULL;
    h->notifications.on_connection_state_change = NULL;
    h->notifications.on_diagnostic_notification = NULL;
    h->notifications.on_disconnection_request_received = NULL;
    h->notifications.on_redundancy_diagnostic_notification = NULL;

    // close mux
    redundancy_mux_close(&h->mux);

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA Cleanup", "Cleanup done");
}

#ifdef ENABLE_OPAQUE
bool sr_rekeying_skipped(struct rasta_connection *connection, struct RastaConfigKex *kexConfig) {
    uint64_t current_time;
    if (connection->current_state == RASTA_CONNECTION_KEX_REQ) {
        // already waiting for key exchange
        return false;
    }

    if (connection->role != RASTA_ROLE_SERVER) {
        // client cannot expect to receive key requests from server
        return false;
    }

    if (!kexConfig->rekeying_interval_ms || !connection->kex_state.last_key_exchanged_millis) {
        // no rekeying or no initial time yet
        return false;
    }

    current_time = get_current_time_ms();

    return current_time - connection->kex_state.last_key_exchanged_millis > REKEYING_ALLOWED_DELAY_MS + kexConfig->rekeying_interval_ms;
}
#else
bool sr_rekeying_skipped(struct rasta_connection *connection, struct RastaConfigKex *kexConfig) {
    // no rekeying possible without key exchange
    (void)connection;
    (void)kexConfig;
    return false;
}
#endif

static int sr_process_received_packet(rasta_connection *con, struct RastaPacket *receivedPacket);

int sr_receive(rasta_connection *con, struct RastaPacket *receivedPacket) {
    if (con == NULL) {
        // received packet from unknown source
        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    rasta_sr_state previous_state = con->current_state;
    int result = sr_process_received_packet(con, receivedPacket);

    if (previous_state != RASTA_CONNECTION_CLOSED && con->current_state == RASTA_CONNECTION_CLOSED) {
        // The message closed the connection: the event loop is left, so that the operation waiting for the
        // connection can react, e.g. rasta_accept() opens the connection again after a failed handshake.
        return 1;
    }
    return result;
}

static int sr_process_received_packet(rasta_connection *con, struct RastaPacket *receivedPacket) {
    logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA RECEIVE", "Received packet %d from %d to %d %u", receivedPacket->type, receivedPacket->sender_id, receivedPacket->receiver_id, receivedPacket->length);

    // 5.5.2: every received message (including ConnReq and ConnResp) is checked in the given order. A message that
    // fails a check is discarded and the corresponding error counter is increased.
    logger_log(con->logger, LOG_LEVEL_DEBUG, "RaSTA RECEIVE", "Checking packet ...");

    // check message checksum
    if (!receivedPacket->checksum_correct) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received packet checksum incorrect");
        // increase safety error counter
        con->errors.safety++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // check for plausible ids
    if (!sr_message_authentic(con, receivedPacket)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received packet invalid sender/receiver");
        // increase address error counter
        con->errors.address++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // 5.5.2 step 3: check message type
    if (!sr_message_type_defined(receivedPacket)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received packet with undefined type %d", receivedPacket->type);
        // increase type error counter
        con->errors.type++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // check sequency number range
    if (!sr_sn_range_valid(con, &con->config->sending, receivedPacket)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received packet sn range invalid");

        // invalid -> increase error counter and discard packet
        con->errors.sn++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // check confirmed sequence number
    if (!sr_cs_valid(con, receivedPacket)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received packet cs invalid");

        // invalid -> increase error counter and discard packet
        con->errors.cs++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // The payload of Data and RetrData messages has to have the structure defined in 5.5.10. This check is done after
    // the checks of 5.5.2 steps 1 - 4, so that their error counters are increased exactly as specified. A message
    // with an invalid payload cannot be passed on to the application and is discarded.
    if ((receivedPacket->type == RASTA_TYPE_DATA || receivedPacket->type == RASTA_TYPE_RETRDATA) && !messageDataValid(receivedPacket)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received data packet with invalid payload structure");
        con->errors.payload++;

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    // The timer T_i may have expired while the event loop was busy. In that case the timely transmission
    // is not guaranteed anymore (5.5.6.2) and the expiry has to be handled before the message is processed.
    if ((con->current_state == RASTA_CONNECTION_START || con->current_state == RASTA_CONNECTION_UP ||
         con->current_state == RASTA_CONNECTION_RETRREQ || con->current_state == RASTA_CONNECTION_RETRRUN) &&
        sr_ti_expired(con)) {
        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return sr_handle_ti_expired(con);
    }

    if (receivedPacket->type == RASTA_TYPE_CONNREQ) {
        // new client request
        handle_conreq(con, receivedPacket);

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    if (receivedPacket->type == RASTA_TYPE_CONNRESP) {
        handle_conresp(con, receivedPacket);

        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        // Break from processing (i.e. sr_connect) if the handshake has been completed or failed
        return con->current_state != RASTA_CONNECTION_START;
    }

    if (sr_rekeying_skipped(con, &con->config->kex)) {
        logger_log(con->logger, LOG_LEVEL_ERROR, "RaSTA KEX", "Did not receive key exchange request for rekeying in time at %" PRIu64 " - disconnecting!", get_current_time_ms());
        sr_close_connection(con, RASTA_DISC_REASON_TIMEOUT, 0);
        freeRastaByteArray(&receivedPacket->data);
        freeRastaByteArray(&receivedPacket->checksum);
        return 0;
    }

    const int result = handle_received_packet(con, receivedPacket);
    freeRastaByteArray(&receivedPacket->data);
    freeRastaByteArray(&receivedPacket->checksum);

    // 5.5.2 step 11: check the rules of the flow control
    sr_acknowledge_if_mwa_reached(con);

    return result;
}

void sr_closed_connection(rasta_connection *connection, unsigned long id) {
    UNUSED(id);
    sr_report_diagnostics_on_close(connection);
    // logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA Close", "Closing connection to %lu", id);

    sr_change_state(connection, RASTA_CONNECTION_CLOSED);
    sr_reset_connection(connection);

    // remove redundancy channel
    redundancy_channel_close(connection, connection->redundancy_channel);

    // fire connection state changed event
    // TODO: Provide handle to receiver
}
