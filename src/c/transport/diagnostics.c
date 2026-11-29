#include "diagnostics.h"

#include "../redundancy/rasta_red_multiplexer.h"
#include "../util/rmemory.h"
#include "transport.h"

/**
 * fires the diagnostic notification of the redundancy layer for one transport channel (6.2.2)
 */
static void red_call_on_diagnostic(rasta_redundancy_channel *channel, unsigned int transport_channel_index) {
    redundancy_mux *mux = channel->mux;
    if (mux == NULL || mux->notifications.on_diagnostics_available == NULL) {
        // notification not set, do nothing
        return;
    }

    rasta_redundancy_diagnostics_data *data = &channel->transport_channels[transport_channel_index].diagnostics_data;
    (*mux->notifications.on_diagnostics_available)(mux, (int)channel->configuration_parameters.n_diagnose, data->n_missed,
                                                   data->t_drift, data->t_drift2, channel->associated_id, transport_channel_index);
}

void red_diagnostics_init(rasta_redundancy_channel *channel, unsigned int capacity) {
    channel->diagnostics_entries = rmalloc(capacity * sizeof(struct rasta_redundancy_diagnostics_entry));
    channel->diagnostics_capacity = capacity;
    channel->diagnostics_entry_count = 0;
    channel->diagnostics_message_count = 0;
}

void red_diagnostics_reset(rasta_redundancy_channel *channel) {
    channel->diagnostics_entry_count = 0;
    channel->diagnostics_message_count = 0;
    for (unsigned int i = 0; i < channel->transport_channel_count; i++) {
        channel->transport_channels[i].diagnostics_data.n_missed = 0;
        channel->transport_channels[i].diagnostics_data.t_drift = 0;
        channel->transport_channels[i].diagnostics_data.t_drift2 = 0;
    }
}

void red_diagnostics_free(rasta_redundancy_channel *channel) {
    rfree(channel->diagnostics_entries);
    channel->diagnostics_entries = NULL;
    channel->diagnostics_capacity = 0;
    channel->diagnostics_entry_count = 0;
}

/**
 * completes the observation of the oldest message: every transport channel that did not deliver it within
 * T_seq counts it as missed (6.6.3.2 (2)). At the end of the measurement window the values of every transport
 * channel are reported and reset (6.6.3.2 (3) and (4)).
 */
static void red_diagnostics_finish_oldest(rasta_redundancy_channel *channel) {
    struct rasta_redundancy_diagnostics_entry *entry = &channel->diagnostics_entries[0];
    for (unsigned int i = 0; i < channel->transport_channel_count; i++) {
        if (!(entry->received_on & (1u << i))) {
            channel->transport_channels[i].diagnostics_data.n_missed++;
        }
    }

    // remove the entry, the entries are ordered by their first arrival
    channel->diagnostics_entry_count--;
    for (unsigned int i = 0; i < channel->diagnostics_entry_count; i++) {
        channel->diagnostics_entries[i] = channel->diagnostics_entries[i + 1];
    }

    channel->diagnostics_message_count++;
    if (channel->diagnostics_message_count >= (unsigned int)channel->configuration_parameters.n_diagnose) {
        for (unsigned int i = 0; i < channel->transport_channel_count; i++) {
            red_call_on_diagnostic(channel, i);
        }
        // keep the messages that are still observed, they belong to the next window
        unsigned int observed = channel->diagnostics_entry_count;
        red_diagnostics_reset(channel);
        channel->diagnostics_entry_count = observed;
    }
}

void red_diagnostics_message_received(rasta_redundancy_channel *channel, unsigned int transport_channel_index,
                                      uint32_t sequence_number, bool first_arrival) {
    if (channel->diagnostics_entries == NULL || transport_channel_index >= 32) {
        return;
    }

    uint32_t now = cur_timestamp();
    uint32_t t_seq = channel->configuration_parameters.t_seq;

    // messages whose first arrival is more than T_seq ago cannot arrive in time anymore on the other channels
    while (channel->diagnostics_entry_count > 0 &&
           (uint32_t)(now - channel->diagnostics_entries[0].first_received) > t_seq) {
        red_diagnostics_finish_oldest(channel);
    }

    if (first_arrival) {
        if (channel->diagnostics_entry_count == channel->diagnostics_capacity) {
            red_diagnostics_finish_oldest(channel);
        }
        // 6.6.3.2 (2a): the value 0 is added to T_drift of the channel the message arrived on first
        struct rasta_redundancy_diagnostics_entry *entry = &channel->diagnostics_entries[channel->diagnostics_entry_count++];
        entry->sequence_number = sequence_number;
        entry->first_received = now;
        entry->received_on = 1u << transport_channel_index;
        return;
    }

    for (unsigned int i = 0; i < channel->diagnostics_entry_count; i++) {
        struct rasta_redundancy_diagnostics_entry *entry = &channel->diagnostics_entries[i];
        if (entry->sequence_number != sequence_number) {
            continue;
        }
        if (entry->received_on & (1u << transport_channel_index)) {
            // duplicate on the same transport channel
            return;
        }
        // 6.6.3.2 (2b): the delay compared to the fastest transport channel in ms
        unsigned long delay = (uint32_t)(now - entry->first_received);
        entry->received_on |= 1u << transport_channel_index;
        channel->transport_channels[transport_channel_index].diagnostics_data.t_drift += delay;
        channel->transport_channels[transport_channel_index].diagnostics_data.t_drift2 += delay * delay;
        return;
    }
    // the message is not observed anymore, it has already been counted as missed (late) on this channel
}
