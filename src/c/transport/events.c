#include "events.h"

#include <inttypes.h>
#include <stdlib.h>

#include <rasta/rasta.h>

#include "../experimental/handlers.h"
#include "../logging.h"
#include "../rasta_connection.h"
#include "../rastahandle.h"
#include "../redundancy/rastaredundancy.h"
#include "../retransmission/messages.h"
#include "../retransmission/protocol.h"
#include "../retransmission/safety_retransmission.h"
#include "../util/rmemory.h"
#include "diagnostics.h"
#include "transport.h"

int channel_accept_event(void *carry_data, int _fd) {
    UNUSED(_fd);

    struct accept_event_data *data = carry_data;

    logger_log(data->h->mux.logger, LOG_LEVEL_DEBUG, "RaSTA RedMux accept", "Socket ready to accept");

    struct sockaddr_in addr;
    int fd = transport_accept(data->socket, &addr);
    if (fd < 0) {
        // accepting failed (e.g. connection reset by the peer or failed TLS handshake), keep listening
        logger_log(data->h->mux.logger, LOG_LEVEL_INFO, "RaSTA RedMux accept", "Accepting a connection failed");
#ifdef ENABLE_TLS
        if (data->socket->ssl != NULL) {
            wolfSSL_free(data->socket->ssl);
            data->socket->ssl = NULL;
        }
#endif
        return 0;
    }

    char str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr.sin_addr, str, INET_ADDRSTRLEN);

    // Find the suitable transport channel in the mux
    rasta_transport_channel *channel = find_channel_by_ip_address(data->h, addr);

    if (channel != NULL) {
        channel->file_descriptor = fd;
        channel->receive_event.fd = fd;
        channel->tls_config = data->socket->tls_config;
        channel->connected = true;
        channel->associated_socket = data->socket;
#ifdef ENABLE_TLS
        channel->tls_state = RASTA_TLS_CONNECTION_READY;
        // The WolfSSL context belongs to the listening socket and is shared by
        // all accepted channels, only the session is owned by the channel
        channel->ctx = NULL;
        channel->ssl = data->socket->ssl;
        data->socket->ssl = NULL;
#endif

        if (channel->receive_event.callback != NULL) {
            enable_fd_event(&channel->receive_event);
        }
    } else {
        logger_log(data->h->mux.logger, LOG_LEVEL_INFO, "RaSTA RedMux accept", "Rejecting connection from unknown peer %s:%u", str, ntohs(addr.sin_port));
#ifdef ENABLE_TLS
        // Nobody takes over the session created during accept, so release it here
        wolfSSL_shutdown(data->socket->ssl);
        wolfSSL_free(data->socket->ssl);
        data->socket->ssl = NULL;
#endif
        close(fd);
    }

    return 0;
}

int channel_receive_event(void *carry_data, int fd) {
    UNUSED(fd);

    struct receive_event_data *data = carry_data;
    rasta_connection *connection = data->connection;

    unsigned char buffer[MAX_DEFER_QUEUE_MSG_SIZE] = {0};
    struct sockaddr_in sender = {0};

    bool is_dtls_conn_ready_result = is_dtls_conn_ready(data->socket);

    ssize_t len = receive_callback(data, buffer, &sender);

    char str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &sender.sin_addr, str, INET_ADDRSTRLEN);

    rasta_transport_channel *transport_channel = data->channel;

    if (transport_channel == NULL && len <= 0) {
        // UDP and DTLS: a failed receive (e.g. an ICMP error for a sent datagram), an empty datagram or a record that
        // could not be decrypted does not break the socket. It must stay usable for all transport channels (6.1).
        return 0;
    }

    if (transport_channel == NULL) {
        // We will only enter this branch for UDP and DTLS

        // Find the suitable transport channel in the mux
        transport_channel = find_channel_by_ip_address(data->h, sender);

        if (transport_channel == NULL) {
            // Ignore and continue
            logger_log(data->h->logger, LOG_LEVEL_DEBUG, "RaSTA RedMux receive", "Discarding packet from unknown peer %s:%u", str, ntohs(sender.sin_port));
            return 0;
        }

        connection = data->h->rasta_connection;
        transport_channel->file_descriptor = data->socket->file_descriptor;

        // We can regard UDP channels as 'always connected' (no re-dial possible)
        transport_channel->connected = true;
    }

    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA RedMux receive", "Channel %d calling receive", transport_channel->id);

    // when performing DTLS accept, len = 0 doesn't signal a broken connection
    if (len <= 0 && !is_dtls_conn_ready_result) {
        // Connection is broken
        transport_channel->connected = false;

        // Disable receive events so this handler doesn't get called endlessly
        if (data->socket != NULL) {
            disable_fd_event(&data->socket->receive_event);
        }

        if (data->channel != NULL) {
            disable_fd_event(&data->channel->receive_event);
        }

        if (connection != NULL) {
            return handle_closed_transport(connection, connection->redundancy_channel);
        }

        // Ignore and continue
        return 0;
    }

    // the redundancy layer delivers the received messages to the safety and retransmission layer
    if (receive_packet(connection, connection->redundancy_channel->mux, transport_channel, buffer, len)) {
        return 1;
    }

    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA RedMux receive thread", "Channel %d receive done",
               transport_channel->id);
    return 0;
}

int event_connection_expired(void *carry_data, int fd) {
    UNUSED(fd);

    struct timed_event_data *data = carry_data;
    struct rasta_heartbeat_handle *h = (struct rasta_heartbeat_handle *)data->handle;
    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA HEARTBEAT", "T_i timer expired");

    struct rasta_connection *connection = data->connection;
    // so check if connection is valid

    if (connection == NULL) {
        logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA HEARTBEAT", "connection is unknown");
        return 0;
    }

    if (connection->hb_locked) {
        logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA HEARTBEAT", "connection is hb_locked");
        return 0;
    }

    // connection is valid, check current state
    if (connection->current_state == RASTA_CONNECTION_START || connection->current_state == RASTA_CONNECTION_UP ||
        connection->current_state == RASTA_CONNECTION_RETRREQ || connection->current_state == RASTA_CONNECTION_RETRRUN) {
        // T_i expired -> close connection
        return sr_handle_ti_expired(connection);
    }

    disable_timed_event(&connection->send_heartbeat_event);
    disable_timed_event(&connection->timeout_event);
    return 1;
}

int event_defer_timeout(void *carry_data, int fd) {
    UNUSED(fd);

    struct timed_event_data *data = carry_data;
    struct rasta_connection *connection = data->connection;
    rasta_redundancy_channel *channel = connection->redundancy_channel;

    // 6.6.4.2, Table 24: deferTmo -> f_deferTmo() if the oldest message in the defer queue has been stored for T_seq
    int result = 0;
    if (channel->defer_q.count > 0 &&
        (uint32_t)(cur_timestamp() - channel->defer_q.elements[0].received_timestamp) >= channel->configuration_parameters.t_seq) {
        result = red_f_deferTmo(connection, channel);
    }

    red_schedule_defer_timeout(connection, channel);
    return result;
}

int event_tdown_expired(void *carry_data, int fd) {
    UNUSED(fd);

    struct timed_event_data *data = carry_data;
    struct rasta_connection *connection = data->connection;
    disable_timed_event(&connection->tdown_event);

    if (connection->current_state != RASTA_CONNECTION_DOWN) {
        return 0;
    }

    // 5.6.2, Table 18, event "Zeitspanne im Zustand Down (T_down)": [2] -> Closed
    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA T_down", "T_down expired, closing");
    sr_change_state(connection, RASTA_CONNECTION_CLOSED);
    redundancy_channel_close(connection, connection->redundancy_channel);
    return 1;
}

int heartbeat_send_event(void *carry_data, int fd) {
    UNUSED(fd);

    struct timed_event_data *data = carry_data;
    struct rasta_heartbeat_handle *h = (struct rasta_heartbeat_handle *)data->handle;

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA HEARTBEAT", "send Heartbeat");

    struct rasta_connection *connection = data->connection;

    if (connection == NULL || connection->hb_locked) {
        return 0;
    }

    // connection is valid, check current state. In state Start only the server sends heartbeats (Table 18, event T_h)
    if (connection->current_state == RASTA_CONNECTION_UP || connection->current_state == RASTA_CONNECTION_RETRREQ || connection->current_state == RASTA_CONNECTION_RETRRUN ||
        (connection->current_state == RASTA_CONNECTION_START && connection->role == RASTA_ROLE_SERVER)) {
        // 5.5.9 rule 2: pending data is sent first and replaces the heartbeat
        sr_send_heartbeat_or_pending_data(connection);

        logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA HEARTBEAT", "Heartbeat sent to %d", connection->remote_id);
    }

    return 0;
}

int data_send_event(void *carry_data, int fd) {
    UNUSED(fd);

    rasta_sending_handle *h = carry_data;

    logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler", "send data");

    rasta_connection *con = h->connection;

    // 5.6.2, Table 18, service "Sende Daten": Data is only sent in Up, RetrReq and RetrRun
    if (con->current_state != RASTA_CONNECTION_UP && con->current_state != RASTA_CONNECTION_RETRREQ &&
        con->current_state != RASTA_CONNECTION_RETRRUN) {
        disable_timed_event(&h->send_event);
        return 0;
    }

    unsigned int retransmission_backlog_size = sr_retransmission_queue_item_count(con);
    // Because of this condition, this method does not reliably free up space in the send queue.
    // However, we need to pass on backpressure to the caller...
    if (retransmission_backlog_size < con->config->retransmission.max_retransmission_queue_size) {
        unsigned int retransmission_available_size = con->config->retransmission.max_retransmission_queue_size - retransmission_backlog_size;
        unsigned int send_backlog_size = sr_send_queue_item_count(con);

        // to prevent discarding packets, we can send at most as many packets as can be added to the retransmission queue
        if (retransmission_available_size < send_backlog_size) {
            send_backlog_size = retransmission_available_size;
        }

        if (!sr_flow_control_allows_sending(con)) {
            // 5.5.9 rule 1: N_sendmax of the receiver is reached, wait for a confirmation
            logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler", "N_sendmax of the receiver reached, waiting for confirmation");
            send_backlog_size = 0;
        }

        if (send_backlog_size > 0) {
            logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler", "Messages waiting to be sent: %d",
                       sr_send_queue_item_count(con));

            struct RastaMessageData app_messages;
            struct RastaByteArray msg;

            if (send_backlog_size >= h->config->max_packet) {
                send_backlog_size = h->config->max_packet;
            }
            allocateRastaMessageData(&app_messages, send_backlog_size);

            logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler",
                       "Sending %d application messages from queue",
                       send_backlog_size);

            // 5.5.6.2: with packetizing, the confirmed timestamp refers to the oldest application message
            uint32_t confirmed_timestamp = 0;

            for (unsigned int i = 0; i < send_backlog_size; i++) {

                struct rasta_queued_message *elem;
                elem = fifo_pop(con->fifo_send);
                logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler",
                           "Adding application message to data packet");

                if (i == 0) {
                    confirmed_timestamp = elem->confirmed_timestamp;
                }

                allocateRastaByteArray(&msg, elem->message.length);
                msg.bytes = rmemcpy(msg.bytes, elem->message.bytes, elem->message.length);
                freeRastaByteArray(&elem->message);
                rfree(elem);
                app_messages.data_array[i] = msg;
            }

            struct RastaPacket data = createDataMessage(con->remote_id, con->my_id, con->sn_t,
                                                        con->cs_t, cur_timestamp(), confirmed_timestamp,
                                                        app_messages, h->hashing_context);

            struct RastaByteArray packet = rastaModuleToBytes(&data, h->hashing_context);

            sr_store_for_retransmission(con, &packet, data.sequence_number);

            sr_send_packet(con, &data);

            logger_log(h->logger, LOG_LEVEL_DEBUG, "RaSTA send handler", "Sent data packet from queue");

            con->sn_t = data.sequence_number + 1;

            // set last message ts
            reschedule_event(&con->send_heartbeat_event);

            freeRastaMessageData(&app_messages);
            freeRastaByteArray(&packet);
            freeRastaByteArray(&data.data);
            freeRastaByteArray(&data.checksum);
        }
    }

    if (sr_send_queue_item_count(con) == 0) {
        // Disable this event until new data arrives
        disable_timed_event(&h->send_event);
    }

    return 0;
}

int send_timed_key_exchange(void *arg, int fd) {
    UNUSED(fd);

#ifdef ENABLE_OPAQUE
    struct timed_event_data *event_data = (struct timed_event_data *)arg;
    // rasta_receive_handle *handle = (rasta_receive_handle *)event_data->handle;
    send_KexRequest(event_data->connection);
    // call periodically
    reschedule_event(&event_data->connection->rekeying_event);
#else
    // should never be called
    (void)arg;
#endif
    return 0;
}
