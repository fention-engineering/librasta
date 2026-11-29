#include "messages.h"

#include "../rasta_connection.h"
#include "../rastahandle.h"
#include "protocol.h"

void sr_send_packet(struct rasta_connection *connection, struct RastaPacket *packet) {
    redundancy_mux_send(connection->redundancy_channel, packet, connection->role);

    // every sent message confirms the received messages up to its CS_PDU (used for MWA, 5.5.9 rule 3)
    connection->cs_t_sent = packet->confirmed_sequence_number;

    // 5.5.1 step 12, Table 14: T_h is restarted whenever a message is sent
    reschedule_event(&connection->send_heartbeat_event);
}

/**
 * send a DiscReq to the specified host
 * @param connection the connection which should be used
 * @param reason the reason for the disconnect
 * @param details detailed information about the disconnect
 * @param host the host where the DiscReq will be sent to
 * @param port the port where the DiscReq will be sent to
 */
void sendDisconnectionRequest(struct rasta_connection *connection, rasta_disconnect_reason reason, unsigned short details) {
    struct RastaDisconnectionData disconnectionData;
    disconnectionData.reason = (unsigned short)reason;
    disconnectionData.details = details;

    struct RastaPacket discReq = createDisconnectionRequest(connection->remote_id, connection->my_id,
                                                            connection->sn_t, connection->cs_t,
                                                            cur_timestamp(), connection->ts_r, disconnectionData, &connection->redundancy_channel->mux->sr_hashing_context);

    sr_send_packet(connection, &discReq);

    freeRastaByteArray(&discReq.data);
    freeRastaByteArray(&discReq.checksum);
}

/**
 * send a HB to the specified host
 * @param connection the connection which should be used
 * @param host the host where the HB will be sent to
 * @param port the port where the HB will be sent to
 */
void sendHeartbeat(struct rasta_connection *connection, char reschedule_manually) {
    struct RastaPacket hb = createHeartbeat(connection->remote_id, connection->my_id, connection->sn_t,
                                            connection->cs_t, cur_timestamp(), connection->ts_r, &connection->redundancy_channel->mux->sr_hashing_context);

    sr_send_packet(connection, &hb);
    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);

    connection->sn_t = connection->sn_t + 1;
    if (reschedule_manually) {
        reschedule_event(&connection->send_heartbeat_event);
    }
}

void sendRetransmissionRequest(struct rasta_connection *connection) {
    struct RastaPacket retrreq = createRetransmissionRequest(connection->remote_id, connection->my_id,
                                                             connection->sn_t, connection->cs_t, cur_timestamp(),
                                                             connection->ts_r, &connection->redundancy_channel->mux->sr_hashing_context);

    sr_send_packet(connection, &retrreq);
    freeRastaByteArray(&retrreq.data);
    freeRastaByteArray(&retrreq.checksum);

    connection->sn_t = connection->sn_t + 1;
}

void sendRetransmissionResponse(struct rasta_connection *connection) {
    struct RastaPacket retrresp = createRetransmissionResponse(connection->remote_id, connection->my_id,
                                                               connection->sn_t, connection->cs_t, cur_timestamp(),
                                                               connection->ts_r, &connection->redundancy_channel->mux->sr_hashing_context);

    sr_send_packet(connection, &retrresp);
    freeRastaByteArray(&retrresp.data);
    freeRastaByteArray(&retrresp.checksum);
    connection->sn_t = connection->sn_t + 1;
}
