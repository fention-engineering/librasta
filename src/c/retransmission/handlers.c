#include "handlers.h"

#include "../experimental/handlers.h"
#include "../rasta_connection.h"
#include "../redundancy/rasta_redundancy_channel.h"
#include "protocol.h"
#include "safety_retransmission.h"

int handle_received_packet(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    switch (receivedPacket->type) {
    case RASTA_TYPE_RETRDATA:
        return handle_retrdata(connection, receivedPacket);
    case RASTA_TYPE_DATA:
        return handle_data(connection, receivedPacket);
    case RASTA_TYPE_RETRREQ:
        return handle_retrreq(connection, receivedPacket);
    case RASTA_TYPE_RETRRESP:
        return handle_retrresp(connection, receivedPacket);
    case RASTA_TYPE_DISCREQ:
        return handle_discreq(connection, receivedPacket);
    case RASTA_TYPE_HB:
        return handle_hb(connection, receivedPacket);
#ifdef ENABLE_OPAQUE
    case RASTA_TYPE_KEX_REQUEST:
        return handle_kex_request(connection, receivedPacket);
    case RASTA_TYPE_KEX_RESPONSE:
        return handle_kex_response(connection, receivedPacket);
    case RASTA_TYPE_KEX_AUTHENTICATION:
        return handle_kex_auth(connection, receivedPacket);
#endif
    default:
        // unknown message types have already been discarded in sr_receive() (5.5.2 step 3)
        logger_log(connection->logger, LOG_LEVEL_ERROR, "RaSTA RECEIVE", "Received unexpected packet type %d", receivedPacket->type);
        break;
    }
    return 0;
}

void update_connection_attrs(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    connection->sn_r = receivedPacket->sequence_number + 1;
    connection->cs_t = receivedPacket->sequence_number;
    connection->ts_r = receivedPacket->timestamp;
}

/**
 * closes the connection because of a received message (5.6.2, category [1]): CS_T = SN_PDU, so that the
 * DiscReq confirms the message that triggered the disconnection
 */
static void close_on_message(struct rasta_connection *connection, struct RastaPacket *receivedPacket, rasta_disconnect_reason reason) {
    connection->cs_t = receivedPacket->sequence_number;
    sr_close_connection(connection, reason, 0);
}

static bool is_timing_relevant(struct RastaPacket *packet) {
    // 3.1.9: messages of type Data, RetrData and HB are relevant for the timing supervision
    return packet->type == RASTA_TYPE_HB || packet->type == RASTA_TYPE_DATA || packet->type == RASTA_TYPE_RETRDATA;
}

void update_confirmed_attrs(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    // 5.6.2, category [3]: CS_R = CS_PDU, and CTS_R = CTS_PDU only for messages that are relevant for the timing supervision
    connection->cs_r = receivedPacket->confirmed_sequence_number;
    if (is_timing_relevant(receivedPacket)) {
        // 5.5.2 step 12: diagnostic data of the channel quality monitoring (uses the previous CTS_R for T_alive)
        sr_diagnostic_update(connection, receivedPacket, &connection->config->sending);

        connection->cts_r = receivedPacket->confirmed_timestamp;
        // 5.5.6.2 / 5.5.7: T_i is recalculated and restarted on receipt of a message relevant for the timing supervision
        sr_restart_ti(connection);
    }
}

int handle_discreq(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: DisconnectionRequest", "received DiscReq");

    if (connection->current_state == RASTA_CONNECTION_CLOSED || connection->current_state == RASTA_CONNECTION_DOWN) {
        // 5.6.2: [2] ignore
        return 0;
    }

    // 5.6.2 requires updating values according to [1] (CS_T = SN_PDU)
    connection->cs_t = receivedPacket->sequence_number;
    // DiscReq messages are not confirmed and necessarily last. DiscReq message carry relevant CS values.
    connection->cs_r = receivedPacket->confirmed_sequence_number;
    sr_remove_confirmed_messages(connection);

    sr_report_diagnostics_on_close(connection);
    connection->current_state = RASTA_CONNECTION_CLOSED;
    sr_reset_connection(connection);

    // remove redundancy channel
    redundancy_channel_close(connection, connection->redundancy_channel);

    // fire connection state changed event
    fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
    // fire disconnection request received event
    struct RastaDisconnectionData data = extractRastaDisconnectionData(receivedPacket);
    fire_on_discrequest_state_change(sr_create_notification_result(NULL, connection), data);

    return 1;
}

int handle_data(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Data", "received Data");

    int result = 0;

    if (sr_sn_in_seq(connection, receivedPacket)) {
        if (connection->current_state == RASTA_CONNECTION_START || connection->current_state == RASTA_CONNECTION_KEX_REQ || connection->current_state == RASTA_CONNECTION_KEX_RESP || connection->current_state == RASTA_CONNECTION_KEX_AUTH) {
            // received data in START or when key exchange still in progress-> disconnect and close
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        } else if (connection->current_state == RASTA_CONNECTION_UP) {
            // sn_in_seq == true -> check cts_in_seq

            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Data", "SN in SEQ");

            if (sr_cts_in_seq(connection, &connection->config->sending, receivedPacket)) {
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Data", "CTS in SEQ");

                // valid data packet received
                // read application messages and push into queue
                if (!sr_receive_buffer_has_space(connection, receivedPacket)) {
                    // The receive buffer is full (5.5.9): the message is not taken over and not confirmed.
                    // As SN_R is not increased, the next message triggers a retransmission (5.5.11).
                    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "receive buffer full, message not taken over");
                    return 0;
                }
                sr_add_app_messages_to_buffer(connection, receivedPacket);
                result = 1;

                // set values according to 5.6.2 [3]
                update_connection_attrs(connection, receivedPacket);
                update_confirmed_attrs(connection, receivedPacket);

                // cs_r updated, remove confirmed messages
                sr_remove_confirmed_messages(connection);

            } else {
                logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Data", "CTS not in SEQ");

                // send DiscReq and close connection
                close_on_message(connection, receivedPacket, RASTA_DISC_REASON_PROTOCOLERROR);
            }
        } else if (connection->current_state == RASTA_CONNECTION_RETRRUN) {
            if (sr_cts_in_seq(connection, &connection->config->sending, receivedPacket)) {
                // 5.6.2: [3] -> Up. A regular data message completes the retransmission (5.5.11).
                if (!sr_receive_buffer_has_space(connection, receivedPacket)) {
                    // The receive buffer is full (5.5.9): the message is not taken over and not confirmed.
                    // As SN_R is not increased, the next message triggers a retransmission (5.5.11).
                    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "receive buffer full, message not taken over");
                    return 0;
                }
                sr_add_app_messages_to_buffer(connection, receivedPacket);
                result = 1;

                // set values according to 5.6.2 [3]
                update_connection_attrs(connection, receivedPacket);
                update_confirmed_attrs(connection, receivedPacket);

                // cs_r updated, remove confirmed messages
                sr_remove_confirmed_messages(connection);

                connection->current_state = RASTA_CONNECTION_UP;
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Data", "State changed from RetrRun to Up");
                fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
            } else {
                logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Data", "retransmission failed, disconnect and close");
                // retransmission failed, disconnect and close
                close_on_message(connection, receivedPacket, RASTA_DISC_REASON_PROTOCOLERROR);
            }
        }
    } else {

        if (connection->current_state == RASTA_CONNECTION_START) {
            // received data in START -> disconnect and close
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        } else if (connection->current_state == RASTA_CONNECTION_RETRRUN || connection->current_state == RASTA_CONNECTION_UP) {
            logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Data", "send retransmission request");
            // send RetrReq
            sendRetransmissionRequest(connection);

            // change state to RetrReq
            connection->current_state = RASTA_CONNECTION_RETRREQ;

            fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
        } else if (connection->current_state == RASTA_CONNECTION_RETRREQ) {
            logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Data", "package is ignored - waiting for RETRResponse");
        }
    }

    return result;
}

int handle_retrreq(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "received RetrReq");

    switch (connection->current_state) {
    case RASTA_CONNECTION_UP:
    case RASTA_CONNECTION_RETRREQ:
    case RASTA_CONNECTION_RETRRUN:
        break;
    case RASTA_CONNECTION_START:
        // 5.6.2: RetrReq is not expected in state Start -> DiscReq(2)
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        return 0;
    default:
        // 5.6.2: [2] ignore in Closed and Down
        return 0;
    }

    bool sn_in_seq = sr_sn_in_seq(connection, receivedPacket);

    if (sn_in_seq && connection->current_state == RASTA_CONNECTION_RETRRUN) {
        // 5.6.2: RetrReq with SNinSeq == true in RetrRun -> DiscReq(2)
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "RetrReq: got RetrReq packet in RetrRun mode. closing connection.");
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        return 0;
    }

    if (!sr_unconfirmed_data_available(connection, receivedPacket->confirmed_sequence_number)) {
        // 5.6.2: not all unconfirmed data is available -> DiscReq(7)
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "RetrReq: requested data is not available anymore. closing connection.");
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_RETRFAILED);
        return 0;
    }

    if (sn_in_seq) {
        // 5.6.2: [3] send RetrResp, RetrData(s), HB or Data, state is kept (Up -> Up, RetrReq -> RetrReq)
        update_connection_attrs(connection, receivedPacket);
        update_confirmed_attrs(connection, receivedPacket);
    } else {
        // 5.6.2: [4] CS_R = CS_PDU, send RetrResp, RetrData(s), HB or Data, RetrReq -> RetrReq
        connection->cs_r = receivedPacket->confirmed_sequence_number;
    }

    // cs_r updated, remove confirmed messages
    sr_remove_confirmed_messages(connection);

    // send retransmission response, the retransmitted data and a final heartbeat
    sendRetransmissionResponse(connection);
    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "send RetrRes");
    sr_retransmit_data(connection);

    if (!sn_in_seq) {
        // the received RetrReq itself revealed missing messages
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "RetrReq not in sequence, send RetrReq");
        sendRetransmissionRequest(connection);
        connection->current_state = RASTA_CONNECTION_RETRREQ;
        fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
    }

    return 0;
}

int handle_retrresp(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    if (connection->current_state == RASTA_CONNECTION_CLOSED || connection->current_state == RASTA_CONNECTION_DOWN) {
        // 5.6.2: [2] ignore
        return 0;
    }

    if (connection->current_state == RASTA_CONNECTION_RETRREQ) {
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "starting receive retransmitted data");
        // check cts_in_seq
        logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "RetrResp: CTS in Seq");

        // change to retransmission state
        connection->current_state = RASTA_CONNECTION_RETRRUN;

        // set values according to 5.6.2 [3]
        update_connection_attrs(connection, receivedPacket);
        update_confirmed_attrs(connection, receivedPacket);
    } else {
        logger_log(connection->logger, LOG_LEVEL_ERROR, "RaSTA receive", "received packet type retr_resp, but not in state retr_req");
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
    }

    return 0;
}

int handle_retrdata(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    int result = 0;

    if (connection->current_state == RASTA_CONNECTION_START) {
        // 5.6.2: RetrData is not expected in state Start (regardless of SNinSeq) -> DiscReq(2)
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        return 0;
    }

    if (sr_sn_in_seq(connection, receivedPacket)) {

        if (connection->current_state == RASTA_CONNECTION_UP) {
            // close connection
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        } else if (connection->current_state == RASTA_CONNECTION_RETRRUN) {
            if (!sr_cts_in_seq(connection, &connection->config->sending, receivedPacket)) {
                // cts not in seq -> close connection
                close_on_message(connection, receivedPacket, RASTA_DISC_REASON_PROTOCOLERROR);
            } else {
                // cts is in seq -> add data to receive buffer
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "Process RetrData", "CTS in seq, adding messages to buffer");
                if (!sr_receive_buffer_has_space(connection, receivedPacket)) {
                    // The receive buffer is full (5.5.9): the message is not taken over and not confirmed.
                    // As SN_R is not increased, the next message triggers a retransmission (5.5.11).
                    logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA receive", "receive buffer full, message not taken over");
                    return 0;
                }
                sr_add_app_messages_to_buffer(connection, receivedPacket);
                result = 1;

                // set values according to 5.6.2 [3]
                update_connection_attrs(connection, receivedPacket);
                update_confirmed_attrs(connection, receivedPacket);
            }
        }
    } else {
        // sn not in seq
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "Process RetrData", "SN not in Seq");
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "Process RetrData", "SN_PDU=%lu, SN_R=%lu",
                   (long unsigned int)receivedPacket->sequence_number, (long unsigned int)connection->sn_r);
        if (connection->current_state == RASTA_CONNECTION_UP) {
            // close connection
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        } else if (connection->current_state == RASTA_CONNECTION_RETRRUN) {
            // send RetrReq
            logger_log(connection->logger, LOG_LEVEL_DEBUG, "Process RetrData", "changing to state RetrReq");
            sendRetransmissionRequest(connection);
            connection->current_state = RASTA_CONNECTION_RETRREQ;
            fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
        }
    }

    return result;
}

int handle_hb(rasta_connection *connection, struct RastaPacket *receivedPacket) {
    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "Received heartbeat from %d", receivedPacket->sender_id);

    if (connection->current_state == RASTA_CONNECTION_START) {
        // heartbeat is for connection setup
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "Establish connection");

        // 5.6.2: a client does not expect a heartbeat in state START -> DiscReq(2)
        if (connection->role == RASTA_ROLE_CLIENT) {
            logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Heartbeat", "Client received HB in state START");
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
            return 0;
        }

        // 5.6.2: server and SN not in Seq -> DiscReq(3)
        if (!sr_sn_in_seq(connection, receivedPacket)) {
            logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: Heartbeat", "Connection HB SN not in Seq");
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_SEQNERROR);
            return 0;
        }

        if (sr_cts_in_seq(connection, &connection->config->sending, receivedPacket)) {
            // set values according to 5.6.2 [3]
            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "Heartbeat is valid connection successful");
            update_connection_attrs(connection, receivedPacket);
            update_confirmed_attrs(connection, receivedPacket);

            if (connection->config->kex.mode == KEY_EXCHANGE_MODE_NONE) {
                // sequence number correct, ready to receive data
                connection->current_state = RASTA_CONNECTION_UP;
            } else {
                // need to negotiate session key first
                connection->current_state = RASTA_CONNECTION_KEX_REQ;
            }

            connection->hb_locked = 0;

            // fire connection state changed event
            fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
            // fire handshake complete event
            fire_on_handshake_complete(sr_create_notification_result(NULL, connection));

            // start sending heartbeats
            enable_timed_event(&connection->send_heartbeat_event);

            connection->is_new = true;

            return 1;
        } else {
            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "Heartbeat is invalid");

            // sequence number check failed -> disconnect
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_PROTOCOLERROR);
            return 0;
        }
    }

    if (sr_sn_in_seq(connection, receivedPacket)) {
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "SN in SEQ");
        // heartbeats also permissible during key exchange phase, since computation could exceed heartbeat interval
        if (connection->current_state == RASTA_CONNECTION_UP || connection->current_state == RASTA_CONNECTION_RETRRUN ||
            connection->current_state == RASTA_CONNECTION_KEX_REQ || connection->current_state == RASTA_CONNECTION_KEX_RESP ||
            connection->current_state == RASTA_CONNECTION_KEX_AUTH) {
            // check cts_in_seq
            if (sr_cts_in_seq(connection, &connection->config->sending, receivedPacket)) {
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "CTS in SEQ");

                // set values according to 5.6.2 [3]
                update_connection_attrs(connection, receivedPacket);
                update_confirmed_attrs(connection, receivedPacket);

                // cs_r updated, remove confirmed messages
                sr_remove_confirmed_messages(connection);

                if (connection->current_state == RASTA_CONNECTION_RETRRUN) {
                    connection->current_state = RASTA_CONNECTION_UP;
                    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "State changed from RetrRun to Up");
                    fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
                }
            } else {
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "CTS not in SEQ - send DisconnectionRequest");
                // 5.6.2: CTSinSeq == false -> DiscReq(8)
                close_on_message(connection, receivedPacket, RASTA_DISC_REASON_PROTOCOLERROR);
            }
        }
    } else {
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "SN not in SEQ");

        if (connection->current_state == RASTA_CONNECTION_UP || connection->current_state == RASTA_CONNECTION_RETRRUN) {
            // 5.6.2: [4] discard message, send RetrReq -> RetrReq
            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: Heartbeat", "Send retransmission request");
            sendRetransmissionRequest(connection);
            connection->current_state = RASTA_CONNECTION_RETRREQ;

            // fire connection state changed event
            fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
        }
    }
    return 0;
}

// HACK
// TODO: Also fill this from kex handlers
void handle_conreq(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {
    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Received ConnectionRequest from %d", receivedPacket->sender_id);

    if (connection->current_state == RASTA_CONNECTION_CLOSED) {
        // 5.6.2: [2] -> Closed, the server only accepts connection requests in state Down
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Connection is closed, ignoring ConnectionRequest");
    } else if (connection->current_state == RASTA_CONNECTION_DOWN) {
        // (also stops T_down)
        sr_init_connection(connection, RASTA_ROLE_SERVER);

        // initialize seq num
        connection->sn_t = connection->sn_i = connection->config->initial_sequence_number;

        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Using %lu as initial sequence number",
                   (long unsigned int)connection->sn_t);

        connection->current_state = RASTA_CONNECTION_DOWN;

        // received packet is a ConReq -> check version
        struct RastaConnectionData connectionData = extractRastaConnectionData(receivedPacket);

        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Client has version %.4s", connectionData.version);

        // 5.5.8: if both versions are equal, the communication is allowed. If they differ, the partner with the
        // higher version decides: a server with a lower version answers with a ConnResp and the client decides
        // (c), a server with a higher version decides itself (b). compare_version() returns a value < 0 if the
        // local version is lower.
        if (compare_version(&RASTA_VERSION, &connectionData.version) <= 0 ||
            version_accepted(connection->config, &connectionData.version)) {

            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Version accepted");

            // same version, or lower version -> client has to decide -> send ConResp

            // set values according to 5.6.2 [3], with CS_R = SN_T - 1 and CTS_R = T_local (Table 18, Down / ConnReq)
            update_connection_attrs(connection, receivedPacket);
            connection->cs_r = connection->sn_t - 1;
            connection->cts_r = cur_timestamp();

            // save N_SENDMAX of partner
            connection->connected_recv_buffer_size = connectionData.send_max;

            connection->t_i = connection->config->sending.t_max;

            unsigned char *version = (unsigned char *)RASTA_VERSION;

            // send ConResp
            struct RastaPacket conresp = createConnectionResponse(connection->remote_id, connection->my_id,
                                                                  connection->sn_t, connection->cs_t,
                                                                  cur_timestamp(), connection->ts_r,
                                                                  connection->config->sending.send_max,
                                                                  version, &connection->redundancy_channel->hashing_context);

            connection->sn_t = connection->sn_t + 1;

            connection->current_state = RASTA_CONNECTION_START;

            fire_on_connection_state_change(sr_create_notification_result(NULL, connection));

            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Send Connection Response - waiting for Heartbeat");

            // Send connection response immediately (don't go through packet batching)
            sr_send_packet(connection, &conresp);

            // Table 14: T_i is started with T_max on receipt of the ConnReq (CTS_R = T_local), and the server
            // sends heartbeats in state Start (Table 18, event T_h)
            connection->hb_locked = 0;
            sr_restart_ti(connection);
            enable_timed_event(&connection->send_heartbeat_event);

            freeRastaByteArray(&conresp.data);
            freeRastaByteArray(&conresp.checksum);
        } else {
            logger_log(connection->logger, LOG_LEVEL_INFO, "RaSTA HANDLE: ConnectionRequest", "Version unacceptable - sending DisconnectionRequest");
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_INCOMPATIBLEVERSION);
        }
    } else {
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionRequest", "Connection is in invalid state (%d) send DisconnectionRequest", connection->current_state);
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
    }
}

void handle_conresp(struct rasta_connection *connection, struct RastaPacket *receivedPacket) {

    logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Received ConnectionResponse from %d", receivedPacket->sender_id);

    if (connection->current_state == RASTA_CONNECTION_START) {
        if (connection->role == RASTA_ROLE_CLIENT) {
            // handle normal conresp
            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Current state is in order");

            // correct type of packet received -> version check
            struct RastaConnectionData connectionData = extractRastaConnectionData(receivedPacket);

            // logger_log(&connection->logger, LOG_LEVEL_INFO, "RaSTA open connection", "server is running RaSTA version %s", connectionData.version);

            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Client has version %s", connectionData.version);

            // 5.5.8: the client accepts a ConnResp with the same or a higher protocol version (the server with the
            // higher version has decided to accept the connection, b). For a lower version the client decides (c).
            if (compare_version(&RASTA_VERSION, &connectionData.version) <= 0 ||
                version_accepted(connection->config, &connectionData.version)) {

                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Version accepted");

                // same version or accepted versions -> send hb to complete handshake

                // set values according to 5.6.2 [3]
                update_connection_attrs(connection, receivedPacket);
                update_confirmed_attrs(connection, receivedPacket);

                // update state, ready to send data
                connection->current_state = RASTA_CONNECTION_UP;

                // send hb
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Sending heartbeat..");
                sendHeartbeat(connection, 1);

#ifdef ENABLE_OPAQUE
                if (connection->config->kex.mode == KEY_EXCHANGE_MODE_OPAQUE) {
                    send_KexRequest(connection);
                }
#endif

                // fire connection state changed event
                fire_on_connection_state_change(sr_create_notification_result(NULL, connection));
                // fire handshake complete event
                fire_on_handshake_complete(sr_create_notification_result(NULL, connection));

                // start sending heartbeats
                enable_timed_event(&connection->send_heartbeat_event);

                connection->hb_locked = 0;

                // save the N_SENDMAX of remote
                connection->connected_recv_buffer_size = connectionData.send_max;

                // arm T_i: the ConnResp is not relevant for the timing supervision, so the reference point
                // is still CTS_R = T_local at the time the ConnReq was sent (5.5.6.2)
                sr_restart_ti(connection);

            } else {
                // version not accepted -> disconnect
                logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Version not acceptable - send DisonnectionRequest");
                close_on_message(connection, receivedPacket, RASTA_DISC_REASON_INCOMPATIBLEVERSION);
            }
        } else {
            // Server don't receive conresp
            close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);

            logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Server received ConnectionResponse - send Disconnection Request");
        }
    } else if (connection->current_state == RASTA_CONNECTION_RETRREQ || connection->current_state == RASTA_CONNECTION_RETRRUN || connection->current_state == RASTA_CONNECTION_UP) {
        close_on_message(connection, receivedPacket, RASTA_DISC_REASON_UNEXPECTEDTYPE);
        logger_log(connection->logger, LOG_LEVEL_DEBUG, "RaSTA HANDLE: ConnectionResponse", "Received ConnectionResponse in wrong state - semd DisconnectionRequest");
    }
}
