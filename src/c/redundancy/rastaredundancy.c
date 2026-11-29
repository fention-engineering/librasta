#include "rastaredundancy.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../rasta_connection.h"
#include "../rastahandle.h"
#include "../retransmission/safety_retransmission.h"
#include "../transport/transport.h"
#include "../util/rastadeferqueue.h"
#include "../util/rmemory.h"
#include "rasta_redundancy_channel.h"

/**
 * delivers the carried SR layer PDU to the next higher layer and releases it
 */
static int red_deliver_to_upper_layer(rasta_connection *con, rasta_redundancy_channel *channel, struct RastaPacket *inner) {
    (void)channel;
    // The SR layer PDU is passed on exactly as received. Its safety code has been verified against the received
    // bytes when the PDU was parsed (checksum_correct); it must not be recomputed here (5.5.2 step 1).
    // sr_receive() takes ownership of the data and checksum of the PDU.
    return sr_receive(con, inner);
}

/**
 * delivers a message in the defer queue to next layer i.e. adds it to the receive buffer
 * see 6.6.4.4.6 for more details
 * @param connection the connection data which is used
 */
int red_f_deliverDeferQueue(rasta_connection *con, rasta_redundancy_channel *channel) {
    int result = 0;
    logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red deliver deferq", "f_deliverDeferQueue called");

    // check if message with seq_pdu == seq_rx in defer queue
    while (deferqueue_contains(&channel->defer_q, channel->seq_rx)) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red deliver deferq", "deferq contains seq_pdu=%lu",
                   (long unsigned int)channel->seq_rx);

        // remove message from queue (effectively a pop operation with the get call)
        struct RastaRedundancyPacket queuePacket = deferqueue_get(&channel->defer_q, channel->seq_rx);
        deferqueue_remove(&channel->defer_q, channel->seq_rx);

        // SeqRX is increased before delivering, the upper layer may reset the redundancy channel (5.6.3)
        channel->seq_rx++;

        result |= red_deliver_to_upper_layer(con, channel, &queuePacket.data);
    }
    logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red deliver deferq", "deferq doesn't contain seq_pdu=%lu",
               (long unsigned int)channel->seq_rx);

    red_schedule_defer_timeout(con, channel);
    return result;
}

int red_f_receiveData(rasta_connection *con, rasta_redundancy_channel *channel, struct RastaRedundancyPacket packet, int channel_id) {
    logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "Channel %d: ptr=%p", channel_id, (void *)channel);

    if (!packet.checksum_correct) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "Channel 0: Packet checksum incorrect on channel %d", channel_id);

        // checksum incorrect, exit function
        freeRastaByteArray(&packet.data.data);
        freeRastaByteArray(&packet.data.checksum);
        return 0;
    }

    // else checksum correct

    { // Diagnostics
        // increase amount of received packets of this channel
        channel->transport_channels[channel_id].diagnostics_data.received_packets += 1;
    }

    // only accept pdu with seq. nr = 0 as first message
    if (channel->seq_rx == 0 && channel->seq_tx == 0 && packet.sequence_number != 0) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: first seq_pdu != 0", channel_id);

        freeRastaByteArray(&packet.data.data);
        freeRastaByteArray(&packet.data.checksum);
        return 0;
    }

    // check seq_pdu. Sequence numbers overflow (6.3.4, 6.6.4.4.3), so the distance to SeqRX is evaluated modulo 2^32:
    // a negative distance means SeqPDU < SeqRX.
    uint32_t distance = (uint32_t)(packet.sequence_number - channel->seq_rx);
    uint32_t max_distance = channel->configuration_parameters.n_deferqueue_size * 10;

    if ((int32_t)distance < 0) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: seq_pdu < seq_rx", channel_id);
        // message has been received by other transport channel

        { // Diagnostics
            // -> calculate delay by looking for the received ts in diagnostics queue

            unsigned long ts = deferqueue_get_ts(&channel->diagnostics_packet_buffer, packet.sequence_number);
            if (ts != 0) {
                // seq_pdu was in queue, received time is ts
                unsigned long delay = cur_timestamp() - ts;

                // if delay > T_SEQ, message is late
                if (delay > channel->configuration_parameters.t_seq) {
                    // channel is late, increase missed counter
                    channel->transport_channels[channel_id].diagnostics_data.n_missed++;
                } else {
                    // update t_drift and t_drift2
                    channel->transport_channels[channel_id].diagnostics_data.t_drift += delay;
                    channel->transport_channels[channel_id].diagnostics_data.t_drift2 += (delay * delay);
                }
            }
        }

        // discard message
    } else if (distance == 0) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: correct seq. nr. delivering to next layer",
                   channel_id);
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: seq_pdu=%lu, seq_rx=%lu",
                   channel_id, (long unsigned int)packet.sequence_number, (long unsigned int)channel->seq_rx);

        { // Diagnostics
            // received packet as first transport channel -> add with ts to diagnostics buffer
            if (!deferqueue_add(&channel->diagnostics_packet_buffer, packet, cur_timestamp())) {
                logger_log(channel->logger, LOG_LEVEL_INFO, "RaSTA Red receive", "diagnostics packet buffer is full");
            }
        }

        // 6.6.4.4.3, Figure 17: deliver the message to the next higher layer, SeqRX++, call f_deliverDeferQueue().
        // The message is delivered regardless of the fill level of the defer queue.
        channel->seq_rx++;
        int result = red_deliver_to_upper_layer(con, channel, &packet.data);
        result |= red_f_deliverDeferQueue(con, channel);
        return result;
    } else if (distance <= max_distance) {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: seq_rx < seq_pdu && seq_pdu <= (seq_rx + 10 * MAX_DEFERQUEUE_SIZE)", channel_id);

        // check if message is in defer queue
        if (deferqueue_contains(&channel->defer_q, packet.sequence_number)) {
            logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: packet already in deferq",
                       channel_id);

            // discard message
            // possibly statistic analysis
        } else {
            // check if queue is full
            if (deferqueue_isfull(&channel->defer_q)) {
                logger_log(channel->logger, LOG_LEVEL_INFO, "RaSTA Red receive", "channel %d: deferq full", channel_id);

                // full -> discard message
            } else {
                logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: adding message to deferq",
                           channel_id);

                // add message to defer queue
                if (!deferqueue_add(&channel->defer_q, packet, cur_timestamp())) {
                    logger_log(channel->logger, LOG_LEVEL_INFO, "RaSTA Red receive", "discarded packet because defer queue was full");
                } else {
                    // the message is delivered at the latest after T_seq (6.6.1)
                    red_schedule_defer_timeout(con, channel);
                    return 0;
                }
            }
        }
    } else {
        logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red receive", "channel %d: seq_pdu > seq_rx + 10 * MAX_DEFERQUEUE_SIZE", channel_id);

        // discard message
    }

    freeRastaByteArray(&packet.data.data);
    freeRastaByteArray(&packet.data.checksum);
    return 0;
}

void red_schedule_defer_timeout(rasta_connection *con, rasta_redundancy_channel *channel) {
    if (channel->defer_q.count == 0) {
        disable_timed_event(&con->defer_timeout_event);
        return;
    }

    // the defer queue is sorted by the time of receipt, the first element is the oldest one (6.6.1, T_seq)
    uint32_t age = (uint32_t)(cur_timestamp() - channel->defer_q.elements[0].received_timestamp);
    uint32_t t_seq = channel->configuration_parameters.t_seq;
    uint32_t remaining = age >= t_seq ? 0 : t_seq - age;

    con->defer_timeout_event.interval = (uint64_t)remaining * NS_PER_MS;
    enable_timed_event(&con->defer_timeout_event);
}

int red_f_deferTmo(rasta_connection *h, rasta_redundancy_channel *channel) {
    // find smallest seq_pdu in defer queue. All entries lie ahead of SeqRX, so the smallest sequence number
    // is the one with the smallest distance to SeqRX (modulo 2^32, 6.6.4.4.5).
    if (channel->defer_q.count == 0) {
        return 0;
    }
    uint32_t smallest_distance = UINT32_MAX;
    for (unsigned int i = 0; i < channel->defer_q.count; i++) {
        uint32_t distance = (uint32_t)(channel->defer_q.elements[i].packet.sequence_number - channel->seq_rx);
        if (distance < smallest_distance) {
            smallest_distance = distance;
        }
    }

    // set seq_rx to it
    channel->seq_rx = channel->seq_rx + smallest_distance;

    logger_log(channel->logger, LOG_LEVEL_DEBUG, "RaSTA Red f_deferTmo", "calling f_deliverDeferQueue");
    return red_f_deliverDeferQueue(h, channel);
}
