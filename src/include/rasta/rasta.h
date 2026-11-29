#pragma once

#ifdef __cplusplus
extern "C" { // only need to export C interface if
             // used by C++ source code
#endif

#include <stdbool.h>
#include <stddef.h>

#include "config.h"
#include "events.h"
#include "notification.h"
#include "rastarole.h"

typedef struct rasta rasta;
typedef struct rasta_connection rasta_connection;
typedef struct rasta_cancellation rasta_cancellation;

/**
 * initializes the RaSTA handle and all configured connections
 * @param rasta the user configuration containing the handle to initialize
 * @param config the configuration to initialize the handle with
 * @param logger the logger to use
 */
rasta *rasta_lib_init_configuration(rasta_config_info *config, log_level log_level, logger_type logger_type);

/**
 * binds a RaSTA instance to the configured IP addresses and ports for the transport channels
 * @param rasta the user configuration to be used
 */
bool rasta_bind(rasta *r);

/**
 * Listen on all sockets specified by the given RaSTA handle.
 * @param rasta the user configuration containing the socket information
 */
void rasta_listen(rasta *r);

/**
 * Wait for incoming connections.
 * @param rasta the user configuration containing the socket information
 */
rasta_connection *rasta_accept(rasta *r);

/**
 * Prepares cancellation of a blocking operation.
 */
rasta_cancellation *rasta_prepare_cancellation(rasta *r);

/**
 * Wait for incoming connections with the ability to cancel from another thread.
 * @param rasta the user configuration containing the socket information
 */
rasta_connection *rasta_accept_with_cancel(rasta *r, rasta_cancellation *cancel);

/**
 * Performs cancellation of a blocking operation.
 */
void rasta_cancel_operation(rasta *r, rasta_cancellation *cancel);

/**
 * Connect to another rasta instance
 * @param rasta the user configuration of the local RaSTA instance
 * @param id the ID of the remote RaSTA instance to connect to
 */
rasta_connection *rasta_connect(rasta *r);

/**
 * Receive data on a given RaSTA connection
 * @param rasta the user configuration of the local RaSTA instance
 * @param connection the connection from which to receive the data
 * @param buf the buffer into which to save the received data
 * @param len the size of buf in bytes
 */
int rasta_recv(rasta *r, rasta_connection *connection, void *buf, size_t len);

/**
 * Send data on a given RaSTA connection
 * @param rasta the user configuration of the local RaSTA instance
 * @param connection the connection on which to send the data
 * @param buf the buffer from which to read the data to be sent
 * @param len the size of buf in bytes
 */
int rasta_send(rasta *r, rasta_connection *connection, void *buf, size_t len);

/**
 * Send data on a given RaSTA connection (SendData with PacketizingIndicator, 5.2.1 and 5.5.10)
 * @param r the user configuration of the local RaSTA instance
 * @param connection the connection on which to send the data
 * @param buf the buffer from which to read the data to be sent
 * @param len the size of buf in bytes
 * @param more_data true if the application will send further data to the same receiver right away, so the
 *                  message may be packetized with the following ones. false sends the queued messages immediately.
 */
int rasta_send_packetized(rasta *r, rasta_connection *connection, void *buf, size_t len, bool more_data);

/**
 * disconnect a connection on request by the user
 * @param connection the connection that should be disconnected
 */
void rasta_disconnect(rasta_connection *connection);

/**
 * disconnect a connection on request by the user (CloseConnection, 5.2.1)
 * @param connection the connection that should be disconnected
 * @param detailed_reason the detailed reason that is transmitted in the DiscReq (5.4.6)
 */
void rasta_disconnect_with_reason(rasta_connection *connection, unsigned short detailed_reason);

/**
 * query the state of a connection (ConnectionStateRequest, 5.2.1): the state, the own buffer utilization and the
 * size of the receive buffer of the partner
 * @param connection the connection
 * @return the state information; the diagnostic intervals in the result are only valid until the next call into the library
 */
struct rasta_notification_result rasta_get_connection_state(rasta_connection *connection);

/**
 * Registers the notifications of the application interface (5.2.2 and 6.2.2): receiveNotification,
 * connectionStateNotification, diagnosticNotification (including the diagnostic notifications of the redundancy
 * layer) and the notification about a received disconnection request. Entries that are NULL are not called.
 * @param r the RaSTA lib configuration
 * @param notifications the notifications to register, they are copied
 */
void rasta_set_notifications(rasta *r, const struct rasta_notification_ptr *notifications);

/**
 * Cleanup a connection after a disconnect and free assigned ressources.
 * Always use this when a programm terminates, otherwise it may not start again.
 * @param rasta the RaSTA lib configuration
 */
void rasta_cleanup(rasta *r);

#ifdef __cplusplus
}
#endif
