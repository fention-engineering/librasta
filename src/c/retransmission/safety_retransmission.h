#pragma once

#include <rasta/config.h>

#include "../logging.h"
#include "../rastahandle.h"
#include "../util/event_system.h"
#include "messages.h"

/**
 * Copy received messages from a RaSTA packet into the receive buffer.
 */
void sr_add_app_messages_to_buffer(struct rasta_connection *con, struct RastaPacket *packet);

/**
 * removes all confirmed messages from the retransmission fifo
 * @param con the connection that is used
 */
void sr_remove_confirmed_messages(struct rasta_connection *con);

/**
 * Reset connection attributes of @p connection.
 */
void sr_reset_connection(struct rasta_connection *connection);

/**
 * Initialize a @p connection with @p role (client or server)
 */
/**
 * opens the connection on the server side (service "Verbindung aufbauen" in state Closed, 5.6.2): the
 * connection changes to state Down and waits for a connection request for at most T_down (5.5.12)
 * @param connection the connection
 */
void sr_open_server_connection(struct rasta_connection *connection);

void sr_init_connection(struct rasta_connection *connection, rasta_role role);

/**
 * Send a disconnection request on @p connection with reason @p reason
 */
void sr_close_connection(struct rasta_connection *connection, rasta_disconnect_reason reason, unsigned short details);

/**
 * Handle a transport channel closed because of connection failures
 */
void sr_closed_connection(rasta_connection *connection, unsigned long id);

/**
 * Retransmit all messages in the retransmission queue
 */
void sr_retransmit_data(struct rasta_connection *connection);

/**
 * Listen on all sockets specified by the given RaSTA handle.
 * This should not be called from outside the library - use rasta_listen() instead!
 * @param h the RaSTA handle containing the socket information
 */
void sr_listen(struct rasta_handle *h);

/**
 * send data to another instance
 * @param h the handle of the local RaSTA instance
 * @param con the connection to send the data on
 * @param app_messages the messages to send
 */
int sr_send(struct rasta_handle *h, struct rasta_connection *con, struct RastaMessageData app_messages);

/**
 * Handle a received packet on the safety/retransmission level and check validity
 * @param con the connection on which the packet was received
 * @param receivedPacket the packet that was received
 * @return a value != 0 if the event loop should be left, in particular if the packet closed the connection
 */
int sr_receive(rasta_connection *con, struct RastaPacket *receivedPacket);

/**
 * connects to another rasta instance
 * This should not be called from outside the library - use rasta_connect() instead!
 * @param h the handle of the local RaSTA instance
 * @param id the ID of the remote RaSTA instance to connect to
 */
struct rasta_connection *sr_connect(struct rasta_handle *h);

/**
 * Disconnect a connection on request by the user.
 * This should not be called from outside the library - use rasta_disconnect() instead!
 * @param con the connection that should be disconnected
 */
void sr_disconnect(struct rasta_connection *con, unsigned short detailed_reason);

/**
 * sends the application messages waiting in the send queue as far as the flow control allows (5.5.10: the
 * application indicated that it does not want to send further data for now)
 * @param con the connection
 */
void sr_flush_send_queue(struct rasta_connection *con);

/**
 * Cleanup a connection after a disconnect and free assigned ressources.
 * Always use this when a programm terminates, otherwise it may not start again.
 * This should not be called from outside the library - use rasta_cleanup() instead!
 * @param h the handle of the RaSTA instance
 */
void sr_cleanup(struct rasta_handle *h);

// validity check functions

/**
 * calculates cts_in_seq for the given @p packet
 * @param con the connection that is used
 * @param packet the packet
 * @return cts_in_seq (bool)
 */
int sr_cts_in_seq(struct rasta_connection *con, rasta_config_sending *cfg, struct RastaPacket *packet);

/**
 * calculates sn_in_seq for the given @p packet
 * @param con the connection that is used
 * @param packet the packet
 * @return sn_in_seq (bool)
 */
int sr_sn_in_seq(struct rasta_connection *con, struct RastaPacket *packet);

/**
 * Checks the sequence number range as in 5.5.3.2
 * @param con connection that is used
 * @param packet the packet
 * @return 1 if the sequency number of the @p packet is in range
 */
int sr_sn_range_valid(struct rasta_connection *con, rasta_config_sending *cfg, struct RastaPacket *packet);

/**
 * checks the confirmed sequence number integrity as in 5.5.4
 * @param con connection that is used
 * @param packet the packet
 * @return 1 if the integrity of the confirmed sequency number is confirmed, 0 otherwise
 */
int sr_cs_valid(struct rasta_connection *con, struct RastaPacket *packet);

/**
 * checks the packet authenticity as in 5.5.2 2)
 * @param con connection that is used
 * @param packet the packet
 * @return 1 if sender and receiver of the @p packet are authentic, 0 otherwise
 */
int sr_message_authentic(struct rasta_connection *con, struct RastaPacket *packet);

/**
 * checks if the type of the received packet is defined (5.3.3)
 * @param packet the received packet
 * @return 1 if the type is defined, 0 otherwise
 */
int sr_message_type_defined(struct RastaPacket *packet);

// Diagnostics
void sr_diagnostic_interval_init(struct rasta_connection *connection, rasta_config_sending *cfg);

/**
 * reports the counters of an incomplete measurement window of the channel quality monitoring when the
 * connection is closed (5.5.6.4)
 */
void sr_report_diagnostics_on_close(struct rasta_connection *connection);
void sr_diagnostic_update(struct rasta_connection *connection, struct RastaPacket *receivedPacket, rasta_config_sending *cfg);
/**
 * recalculates the timer T_i = T_max - T_rtd from the reference point CTS_R and (re)starts it (5.5.6.2)
 * @param con the connection
 */
void sr_restart_ti(struct rasta_connection *con);

/**
 * checks whether another message may be sent according to N_sendmax of the receiver (5.5.9 rule 1)
 * @param con the connection
 * @return true if sending is allowed
 */
bool sr_flow_control_allows_sending(struct rasta_connection *con);

/**
 * sends a confirmation if the number of received and unconfirmed messages reached MWA (5.5.9 rule 3)
 * @param con the connection
 */
void sr_acknowledge_if_mwa_reached(struct rasta_connection *con);

/**
 * checks whether all application messages of a Data or RetrData message fit into the receive buffer
 * @param con the connection
 * @param packet the received message
 * @return true if there is enough space
 */
bool sr_receive_buffer_has_space(struct rasta_connection *con, struct RastaPacket *packet);

/**
 * sends pending application data, or a heartbeat if no application data is waiting (5.5.9 rule 2)
 * @param con the connection
 */
void sr_send_heartbeat_or_pending_data(struct rasta_connection *con);

/**
 * stores a serialized Data or RetrData message in the retransmission queue (5.5.11)
 * @param con the connection
 * @param packet the serialized message
 * @param sequence_number the sequence number of the message
 */
void sr_store_for_retransmission(struct rasta_connection *con, struct RastaByteArray *packet, uint32_t sequence_number);

/**
 * checks whether all messages that are not confirmed by confirmed_sequence_number are still available
 * for a retransmission (5.6.2, event "Empfang RetrReq")
 * @param con the connection
 * @param confirmed_sequence_number the confirmed sequence number of the retransmission request
 * @return true if all unconfirmed data is available
 */
bool sr_unconfirmed_data_available(struct rasta_connection *con, uint32_t confirmed_sequence_number);

/**
 * checks whether the timer T_i is armed and has expired, i.e. T_max has elapsed since the reference point CTS_R
 * @param con the connection
 * @return true if T_i has expired
 */
bool sr_ti_expired(struct rasta_connection *con);

/**
 * handles the expiry of T_i according to 5.6.2: send DiscReq(4) and close the connection
 * @param con the connection
 * @return 1 (the event loop should be left)
 */
int sr_handle_ti_expired(struct rasta_connection *con);

// queue lengths
unsigned int sr_retransmission_queue_item_count(struct rasta_connection *connection);
unsigned int sr_send_queue_item_count(struct rasta_connection *connection);
unsigned int sr_recv_queue_item_count(struct rasta_connection *connection);
