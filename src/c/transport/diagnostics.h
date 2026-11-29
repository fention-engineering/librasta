#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct rasta_redundancy_channel rasta_redundancy_channel;

/**
 * representation of the transport channel diagnostic data (6.6.3.2)
 */
typedef struct {
    /**
     * amount of missed or late messages (late means more than T_SEQ later than on fastest channel)
     */
    int n_missed;

    /**
     * delay indicator, as described in 6.6.3.2 (2)
     */
    unsigned long t_drift;

    /**
     * quadratic delay indicator, as described in 6.6.3.2 (2)
     */
    unsigned long t_drift2;
} rasta_redundancy_diagnostics_data;

/**
 * a message of the redundancy layer whose arrival on the transport channels is being observed (6.6.3.2)
 */
struct rasta_redundancy_diagnostics_entry {
    /**
     * the sequence number of the message
     */
    uint32_t sequence_number;

    /**
     * the time of the first arrival (on the fastest transport channel) in ms
     */
    uint32_t first_received;

    /**
     * bit i is set if the message arrived on transport channel i within T_seq after the first arrival
     */
    uint32_t received_on;
};

/**
 * allocates the diagnostics data of a redundancy channel
 * @param channel the redundancy channel
 * @param capacity the maximum number of messages that are observed at the same time
 */
void red_diagnostics_init(rasta_redundancy_channel *channel, unsigned int capacity);

/**
 * resets the measurement window of a redundancy channel
 * @param channel the redundancy channel
 */
void red_diagnostics_reset(rasta_redundancy_channel *channel);

/**
 * releases the diagnostics data of a redundancy channel
 * @param channel the redundancy channel
 */
void red_diagnostics_free(rasta_redundancy_channel *channel);

/**
 * records the arrival of a message with a correct check code on a transport channel (6.6.3.2)
 * @param channel the redundancy channel
 * @param transport_channel_index the index of the transport channel the message was received on
 * @param sequence_number the sequence number of the message
 * @param first_arrival true if the message has not been received on any transport channel before
 */
void red_diagnostics_message_received(rasta_redundancy_channel *channel, unsigned int transport_channel_index,
                                      uint32_t sequence_number, bool first_arrival);
