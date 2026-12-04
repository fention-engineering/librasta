#include "../headers/conformance_test.h"
#include <CUnit/Basic.h>

#include "../../../src/c/rasta_connection.h"
#include "../../../src/c/redundancy/rastaredundancy.h"
#include "../../../src/c/retransmission/handlers.h"
#include "../../../src/c/retransmission/safety_retransmission.h"
#include "../../../src/c/transport/events.h"
#include "../../../src/c/transport/transport.h"
#include "../../../src/c/util/rmemory.h"
#include <rasta/rasta.h>

#define LOCAL_ID 0xA
#define REMOTE_ID 0x1

/*
 * Test fixture: a single connection whose redundancy channel sends into a fifo,
 * so that the PDUs emitted by the safety and retransmission layer can be
 * inspected.
 */
static struct {
    struct logger_t logger;
    rasta_config_info info;
    redundancy_mux mux;
    rasta_redundancy_channel *allocated_channel;
    rasta_redundancy_channel channel;
    rasta_transport_channel transport;
    rasta_connection con;
    rasta_hashing_context_t hashing_context;
    struct rasta_handle handle;
    fifo_t *sent;
} f;

static void conformance_send_callback(struct RastaByteArray data_to_send, rasta_transport_channel *channel) {
    (void)channel;
    struct RastaByteArray *to_fifo = rmalloc(sizeof(struct RastaByteArray));
    allocateRastaByteArray(to_fifo, data_to_send.length);
    rmemcpy(to_fifo->bytes, data_to_send.bytes, data_to_send.length);
    fifo_push(f.sent, to_fifo);
}

static void fixture_setup(rasta_role role, rasta_sr_state state) {
    memset(&f, 0, sizeof(f));
    f.sent = fifo_init(256);
    logger_init(&f.logger, LOG_LEVEL_NONE, LOGGER_TYPE_CONSOLE);

    f.info.sending.t_max = 1800;
    f.info.sending.t_h = 300;
    f.info.sending.send_max = 20;
    f.info.sending.mwa = 10;
    f.info.sending.max_packet = 1;
    f.info.sending.diag_window = 100;
    f.info.receive.max_recvqueue_size = 100;
    f.info.redundancy.t_seq = 100;
    f.info.redundancy.n_diagnose = 10;
    f.info.redundancy.crc_type = crc_init_opt_a();
    f.info.redundancy.n_deferqueue_size = 2;
    f.info.retransmission.max_retransmission_queue_size = 100;

    redundancy_mux_alloc(NULL, &f.mux, &f.logger, &f.info);
    f.allocated_channel = f.mux.redundancy_channel;
    f.mux.sr_hashing_context.hash_length = RASTA_CHECKSUM_NONE;
    freeRastaByteArray(&f.mux.sr_hashing_context.key);
    rasta_md4_set_key(&f.mux.sr_hashing_context, 0, 0, 0, 0);

    f.channel.mux = &f.mux;
    f.channel.associated_id = REMOTE_ID;
    f.channel.hashing_context.algorithm = RASTA_ALGO_MD4;
    f.channel.hashing_context.hash_length = RASTA_CHECKSUM_NONE;
    rasta_md4_set_key(&f.channel.hashing_context, 0, 0, 0, 0);

    f.transport.send_callback = conformance_send_callback;
    f.transport.connected = true;
    f.channel.transport_channels = &f.transport;
    f.channel.transport_channel_count = 1;
    f.mux.redundancy_channel = &f.channel;

    f.hashing_context.algorithm = RASTA_ALGO_MD4;
    f.hashing_context.hash_length = RASTA_CHECKSUM_NONE;
    rasta_md4_set_key(&f.hashing_context, 0, 0, 0, 0);

    f.con.current_state = state;
    f.con.role = role;
    f.con.my_id = LOCAL_ID;
    f.con.remote_id = REMOTE_ID;
    f.con.fifo_retransmission =
        fifo_init(f.info.retransmission.max_retransmission_queue_size);
    f.con.fifo_send = fifo_init(10);
    f.con.fifo_receive = fifo_init(f.info.receive.max_recvqueue_size);
    f.con.redundancy_channel = &f.channel;
    f.con.config = &f.info;
    f.con.logger = &f.logger;
    f.con.hb_locked = 0;
    f.con.connected_recv_buffer_size = f.info.sending.send_max;

    f.handle.config = &f.info;
    f.handle.logger = &f.logger;
    f.handle.rasta_connection = &f.con;

    f.con.send_handle.config = &f.info.sending;
    f.con.send_handle.logger = &f.logger;
    f.con.send_handle.mux = &f.mux;
    f.con.send_handle.hashing_context = &f.hashing_context;
    f.con.send_handle.connection = &f.con;
}

// Hands an application message over to the safety and retransmission layer (SendData service)
static int send_app_message(unsigned char payload) {
    struct RastaMessageData app_messages;
    allocateRastaMessageData(&app_messages, 1);
    allocateRastaByteArray(&app_messages.data_array[0], 1);
    app_messages.data_array[0].bytes[0] = payload;
    int result = sr_send(&f.handle, &f.con, app_messages);
    freeRastaMessageData(&app_messages);
    return result;
}

// Feeds a packet into the safety and retransmission layer as if it had passed the redundancy layer
static int feed(struct RastaPacket packet) {
    packet.checksum_correct = 1;
    return sr_receive(&f.con, &packet);
}

// Decodes the next PDU that was sent by the safety and retransmission layer. Returns 0 if nothing was sent.
static int pop_sent(struct RastaPacket *packet) {
    struct RastaByteArray *sent = fifo_pop(f.sent);
    if (sent == NULL) {
        return 0;
    }
    // skip the 8 byte redundancy layer header, no redundancy checksum is used
    struct RastaByteArray inner = {.bytes = sent->bytes + 8, .length = sent->length - 8};
    bytesToRastaPacket(inner, &f.hashing_context, packet);
    freeRastaByteArray(sent);
    rfree(sent);
    return 1;
}

static void free_packet(struct RastaPacket *packet) {
    freeRastaByteArray(&packet->data);
    freeRastaByteArray(&packet->checksum);
}

// Asserts that the next sent PDU is a DiscReq with the given reason
static void assert_sent_discreq(unsigned short reason) {
    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DISCREQ, sent.type);
    struct RastaDisconnectionData data = extractRastaDisconnectionData(&sent);
    CU_ASSERT_EQUAL(reason, data.reason);
    free_packet(&sent);
}

static void free_byte_array_fifo(fifo_t **fifo) {
    struct RastaByteArray *elem;
    while ((elem = fifo_pop(*fifo)) != NULL) {
        freeRastaByteArray(elem);
        rfree(elem);
    }
    fifo_destroy(fifo);
}

static void fixture_teardown() {
    rfree(f.con.diagnostic_intervals);
    free_byte_array_fifo(&f.sent);
    free_byte_array_fifo(&f.con.fifo_retransmission);
    struct rasta_queued_message *queued;
    while ((queued = fifo_pop(f.con.fifo_send)) != NULL) {
        freeRastaByteArray(&queued->message);
        rfree(queued);
    }
    fifo_destroy(&f.con.fifo_send);
    free_byte_array_fifo(&f.con.fifo_receive);
    freeRastaByteArray(&f.channel.hashing_context.key);
    freeRastaByteArray(&f.hashing_context.key);
    f.mux.redundancy_channel = f.allocated_channel;
    redundancy_mux_close(&f.mux);
}

void test_conformance_sn_range_overflow() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    // 5.5.3.2: 0 <= SN_PDU - SN_R <= N_sendmax * 10, evaluated across the
    // overflow of the sequence number
    f.con.sn_r = 0xFFFFFFFE;
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 0x00000003, 0, 0, 0, &f.hashing_context);
    CU_ASSERT_TRUE(sr_sn_range_valid(&f.con, &f.info.sending, &hb));

    hb.sequence_number = 0xFFFFFFFD;
    CU_ASSERT_FALSE(sr_sn_range_valid(&f.con, &f.info.sending, &hb));

    hb.sequence_number = 0xFFFFFFFE + f.info.sending.send_max * 10 + 1;
    CU_ASSERT_FALSE(sr_sn_range_valid(&f.con, &f.info.sending, &hb));

    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);
    fixture_teardown();
}

void test_conformance_cs_overflow() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    // 5.5.4: 0 <= CS_PDU - CS_R < SN_T - CS_R, evaluated across the overflow of
    // the sequence number
    f.con.cs_r = 0xFFFFFFFE;
    f.con.sn_t = 0x00000005;
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 0, 0x00000002, 0, 0, &f.hashing_context);
    CU_ASSERT_TRUE(sr_cs_valid(&f.con, &hb));

    hb.confirmed_sequence_number = 0xFFFFFFFE;
    CU_ASSERT_TRUE(sr_cs_valid(&f.con, &hb));

    hb.confirmed_sequence_number = 0x00000005;
    CU_ASSERT_FALSE(sr_cs_valid(&f.con, &hb));

    hb.confirmed_sequence_number = 0xFFFFFFFD;
    CU_ASSERT_FALSE(sr_cs_valid(&f.con, &hb));

    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);
    fixture_teardown();
}

void test_conformance_cts_overflow() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    // 5.5.6.3: 0 <= CTS_PDU - CTS_R < T_max, evaluated across the overflow of
    // the timestamp (5.5.6.1)
    f.con.cts_r = 0xFFFFFF00;
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 0, 0, 0, 0x00000010, &f.hashing_context);
    CU_ASSERT_TRUE(sr_cts_in_seq(&f.con, &f.info.sending, &hb));

    hb.confirmed_timestamp = 0xFFFFFEFF;
    CU_ASSERT_FALSE(sr_cts_in_seq(&f.con, &f.info.sending, &hb));

    hb.confirmed_timestamp = 0xFFFFFF00 + f.info.sending.t_max;
    CU_ASSERT_FALSE(sr_cts_in_seq(&f.con, &f.info.sending, &hb));

    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);
    fixture_teardown();
}

static void push_data_with_cts_to_retransmission_queue(uint32_t sequence_number, uint32_t confirmed_timestamp) {
    struct RastaMessageData app_messages;
    allocateRastaMessageData(&app_messages, 1);
    allocateRastaByteArray(&app_messages.data_array[0], 1);
    app_messages.data_array[0].bytes[0] = 0x42;

    struct RastaPacket data = createDataMessage(REMOTE_ID, LOCAL_ID, sequence_number, 0, 0, confirmed_timestamp, app_messages, &f.hashing_context);
    struct RastaByteArray bytes = rastaModuleToBytes(&data, &f.hashing_context);
    struct RastaByteArray *to_fifo = rmalloc(sizeof(struct RastaByteArray));
    *to_fifo = bytes;
    fifo_push(f.con.fifo_retransmission, to_fifo);

    freeRastaByteArray(&data.data);
    freeRastaByteArray(&data.checksum);
    freeRastaMessageData(&app_messages);
}

static void push_data_to_retransmission_queue(uint32_t sequence_number) {
    push_data_with_cts_to_retransmission_queue(sequence_number, 0);
}

void test_conformance_remove_confirmed_keeps_unconfirmed() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    // 5.5.11: Data(10), HB(11), Data(12) were sent; the remote confirms the heartbeat
    push_data_to_retransmission_queue(10);
    push_data_to_retransmission_queue(12);
    f.con.cs_r = 11;

    sr_remove_confirmed_messages(&f.con);

    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_retransmission));
    struct RastaByteArray *remaining = fifo_peek(f.con.fifo_retransmission);
    CU_ASSERT_EQUAL(12, leLongToHost(&remaining->bytes[12]));

    fixture_teardown();
}

void test_conformance_remove_confirmed_overflow() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    push_data_to_retransmission_queue(0xFFFFFFFE);
    push_data_to_retransmission_queue(0xFFFFFFFF);
    push_data_to_retransmission_queue(0);
    push_data_to_retransmission_queue(1);
    f.con.cs_r = 0;

    sr_remove_confirmed_messages(&f.con);

    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_retransmission));
    struct RastaByteArray *remaining = fifo_peek(f.con.fifo_retransmission);
    CU_ASSERT_EQUAL(1, leLongToHost(&remaining->bytes[12]));

    fixture_teardown();
}

void test_conformance_hb_in_start_server_sn_not_in_seq() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_START);
    f.con.sn_r = 100;
    f.con.sn_t = 50;
    f.con.cs_r = 48;

    // Table 18, Start / Server: HB with SNinSeq == false -> DiscReq(3) -> Closed
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 101, 49, 0, 0, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_SEQNERROR);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    fixture_teardown();
}

void test_conformance_hb_in_start_client() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);
    f.con.sn_r = 100;
    f.con.sn_t = 50;
    f.con.cs_r = 48;

    // Table 18, Start / Client: HB -> DiscReq(2) -> Closed
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 100, 49, 0, 0, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    fixture_teardown();
}

void test_conformance_conreq_initializes_csr_and_ctsr() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_DOWN);
    f.info.initial_sequence_number = 1000;

    // Table 18, Down / ConnReq: [3] CS_R = SN_T - 1, CTS_R = T_local, send ConnResp -> Start
    uint32_t before = cur_timestamp();
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 4711, 20, (unsigned char *)"0303", &f.hashing_context));
    uint32_t after = cur_timestamp();

    CU_ASSERT_EQUAL(RASTA_CONNECTION_START, f.con.current_state);
    CU_ASSERT_EQUAL(999, f.con.cs_r);
    CU_ASSERT(f.con.cts_r - before <= after - before);
    CU_ASSERT_EQUAL(501, f.con.sn_r);
    CU_ASSERT_EQUAL(500, f.con.cs_t);
    CU_ASSERT_EQUAL(4711, f.con.ts_r);

    fixture_teardown();
}

void test_conformance_server_rejects_version() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_DOWN);
    f.info.initial_sequence_number = 1000;
    f.con.tdown_event.enabled = true;

    // only the own version is configured as accepted
    char accepted[1][5] = {"0303"};
    f.info.accepted_versions = accepted;
    f.info.accepted_version_count = 1;

    // 5.5.8 b): the server has the higher version and rejects the connection.
    // Table 18, Down / ConnReq, version check failed: [1] send DiscReq(6) -> Closed
    // the event loop is left, rasta_accept() then waits for a new connection request
    CU_ASSERT_EQUAL(1, feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 4711, 20, (unsigned char *)"0302", &f.hashing_context)));
    f.info.accepted_versions = NULL;

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DISCREQ, sent.type);
    CU_ASSERT_EQUAL(1000, sent.sequence_number);
    // category [1]: CS_T = SN_PDU, the DiscReq confirms the ConnReq
    CU_ASSERT_EQUAL(500, sent.confirmed_sequence_number);
    struct RastaDisconnectionData data = extractRastaDisconnectionData(&sent);
    CU_ASSERT_EQUAL(RASTA_DISC_REASON_INCOMPATIBLEVERSION, data.reason);
    free_packet(&sent);
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    CU_ASSERT_FALSE(f.con.tdown_event.enabled);

    fixture_teardown();
}

void test_conformance_recv_during_retransmission() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    // the receive queue is not empty, so rasta_recv() does not run the event loop of this instance
    rasta r;
    memset(&r, 0, sizeof(r));
    unsigned char buf[4];

    // the connection is still established in RetrReq and RetrRun (5.6.1): ReceiveData delivers the
    // application messages that have already been received
    rasta_sr_state states[] = {RASTA_CONNECTION_UP, RASTA_CONNECTION_RETRREQ, RASTA_CONNECTION_RETRRUN};
    for (unsigned int i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        struct RastaByteArray *msg = rmalloc(sizeof(struct RastaByteArray));
        allocateRastaByteArray(msg, 1);
        msg->bytes[0] = (unsigned char)(0x10 + i);
        fifo_push(f.con.fifo_receive, msg);

        f.con.current_state = states[i];
        CU_ASSERT_EQUAL(1, rasta_recv(&r, &f.con, buf, sizeof(buf)));
        CU_ASSERT_EQUAL(0x10 + i, buf[0]);
    }

    // a closed connection does not deliver anything
    f.con.current_state = RASTA_CONNECTION_CLOSED;
    CU_ASSERT_EQUAL(-1, rasta_recv(&r, &f.con, buf, sizeof(buf)));

    fixture_teardown();
}

void test_conformance_hb_in_start_sets_ctsr() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_START);
    f.con.sn_r = 501;
    f.con.sn_t = 1001;
    f.con.cs_r = 999;
    f.con.cts_r = 100;

    // 5.6.2, category [3]: HB is relevant for the timing supervision -> CTS_R = CTS_PDU
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 501, 1000, 4712, 150, &f.hashing_context));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_EQUAL(150, f.con.cts_r);
    CU_ASSERT_EQUAL(1000, f.con.cs_r);

    fixture_teardown();
}

void test_conformance_retrresp_does_not_set_ctsr() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_RETRREQ);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = 100;

    // 5.6.2, category [3]: RetrResp is not relevant for the timing supervision -> CTS_R unchanged
    feed(createRetransmissionResponse(LOCAL_ID, REMOTE_ID, 12, 16, 0, 200, &f.hashing_context));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_RETRRUN, f.con.current_state);
    CU_ASSERT_EQUAL(100, f.con.cts_r);
    CU_ASSERT_EQUAL(16, f.con.cs_r);
    CU_ASSERT_EQUAL(13, f.con.sn_r);

    fixture_teardown();
}

void test_conformance_connresp_confirms_timestamp() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_DOWN);
    f.info.initial_sequence_number = 1000;

    // 5.5.1 step 2 / 5.5.6.2: the CTS field contains TS_R, i.e. the timestamp of the ConnReq
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 4711, 20, (unsigned char *)"0303", &f.hashing_context));

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_CONNRESP, sent.type);
    CU_ASSERT_EQUAL(1000, sent.sequence_number);
    CU_ASSERT_EQUAL(500, sent.confirmed_sequence_number);
    CU_ASSERT_EQUAL(4711, sent.confirmed_timestamp);
    free_packet(&sent);

    fixture_teardown();
}

void test_conformance_ti_is_calculated_from_cts() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    uint32_t now = cur_timestamp();
    f.con.cts_r = now - 1500;

    // 5.5.6.2: T_i = T_max - T_rtd with T_rtd = T_local + Delta t - CTS_PDU
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, now - 1000, &f.hashing_context));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT(f.con.t_i <= 1800 - 1000 - 1);
    CU_ASSERT(f.con.t_i >= 1800 - 1000 - 20);
    CU_ASSERT_TRUE(f.con.timeout_event.enabled);
    CU_ASSERT_EQUAL((uint64_t)f.con.t_i * NS_PER_MS, f.con.timeout_event.interval);

    fixture_teardown();
}

void test_conformance_expired_ti_closes_before_processing() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    uint32_t now = cur_timestamp();
    f.con.cts_r = now - 1900;
    f.con.timeout_event.enabled = 1;

    // T_max has elapsed since the reference point CTS_R: the message must not be processed anymore,
    // instead the connection is closed with DiscReq(4) (Table 18, event T_i)
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, now - 100, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_TIMEOUT);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    CU_ASSERT_EQUAL(10, f.con.sn_r);

    fixture_teardown();
}

static void assert_hb_out_of_sequence_requests_retransmission(rasta_sr_state state) {
    fixture_setup(RASTA_ROLE_CLIENT, state);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cs_t = 9;

    // Table 18: HB with SNinSeq == false in Up / RetrRun -> [4] discard message, send RetrReq -> RetrReq
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 12, 16, 0, f.con.cts_r, &f.hashing_context));

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_RETRREQ, sent.type);
    CU_ASSERT_EQUAL(20, sent.sequence_number);
    CU_ASSERT_EQUAL(9, sent.confirmed_sequence_number);
    free_packet(&sent);
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_RETRREQ, f.con.current_state);
    CU_ASSERT_EQUAL(10, f.con.sn_r);

    fixture_teardown();
}

void test_conformance_hb_out_of_sequence_in_up() {
    assert_hb_out_of_sequence_requests_retransmission(RASTA_CONNECTION_UP);
}

void test_conformance_hb_out_of_sequence_in_retrrun() {
    assert_hb_out_of_sequence_requests_retransmission(RASTA_CONNECTION_RETRRUN);
}

static struct RastaPacket create_data(uint32_t sn, uint32_t cs, uint32_t ts, uint32_t cts, unsigned char payload) {
    struct RastaMessageData app_messages;
    allocateRastaMessageData(&app_messages, 1);
    allocateRastaByteArray(&app_messages.data_array[0], 1);
    app_messages.data_array[0].bytes[0] = payload;
    struct RastaPacket data = createDataMessage(LOCAL_ID, REMOTE_ID, sn, cs, ts, cts, app_messages, &f.hashing_context);
    freeRastaMessageData(&app_messages);
    return data;
}

void test_conformance_data_in_retrrun_is_delivered() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_RETRRUN);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();

    // Table 18: Data with SNinSeq == true and CTSinSeq == true in RetrRun -> [3] -> Up
    feed(create_data(10, 16, 1234, f.con.cts_r, 0x42));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_EQUAL(11, f.con.sn_r);
    CU_ASSERT_EQUAL(16, f.con.cs_r);
    CU_ASSERT_EQUAL(1234, f.con.ts_r);
    CU_ASSERT_EQUAL_FATAL(1, fifo_get_size(f.con.fifo_receive));
    struct RastaByteArray *received = fifo_peek(f.con.fifo_receive);
    CU_ASSERT_EQUAL(0x42, received->bytes[0]);

    fixture_teardown();
}

void test_conformance_retrdata_in_start() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_START);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 18;

    // Table 18: RetrData in Start -> DiscReq(2) -> Closed
    struct RastaPacket retrdata = create_data(10, 19, 0, 0, 0x42);
    retrdata.type = RASTA_TYPE_RETRDATA;
    feed(retrdata);

    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_receive));

    fixture_teardown();
}

void test_conformance_hb_cts_not_in_seq() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();

    // Table 18: HB with SNinSeq == true and CTSinSeq == false in Up -> DiscReq(8) -> Closed
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, f.con.cts_r - 1, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_PROTOCOLERROR);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_retrdata_keeps_original_cts() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_t = 20;
    f.con.cs_t = 33;
    f.con.ts_r = 9999;
    push_data_with_cts_to_retransmission_queue(17, 777);

    sr_retransmit_data(&f.con);

    // 5.5.6.2: the CTS field of retransmitted data keeps the originally entered value
    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_RETRDATA, sent.type);
    CU_ASSERT_EQUAL(20, sent.sequence_number);
    CU_ASSERT_EQUAL(33, sent.confirmed_sequence_number);
    CU_ASSERT_EQUAL(777, sent.confirmed_timestamp);
    free_packet(&sent);

    // the retransmission is completed by a heartbeat
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    CU_ASSERT_EQUAL(9999, sent.confirmed_timestamp);
    free_packet(&sent);

    fixture_teardown();
}

static void setup_retrreq_scenario(rasta_sr_state state) {
    fixture_setup(RASTA_ROLE_CLIENT, state);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    // Data(17) and Data(19) are unconfirmed
    push_data_to_retransmission_queue(17);
    push_data_to_retransmission_queue(19);
}

static void assert_sent_type(rasta_conn_type type) {
    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(type, sent.type);
    free_packet(&sent);
}

void test_conformance_retrreq_in_seq_in_up() {
    setup_retrreq_scenario(RASTA_CONNECTION_UP);

    // Table 18: RetrReq, SNinSeq == true, Up -> [3] send RetrResp, RetrData(s), HB -> Up
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 10, 16, 0, 0, &f.hashing_context));

    assert_sent_type(RASTA_TYPE_RETRRESP);
    assert_sent_type(RASTA_TYPE_RETRDATA);
    assert_sent_type(RASTA_TYPE_RETRDATA);
    assert_sent_type(RASTA_TYPE_HB);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_EQUAL(11, f.con.sn_r);
    CU_ASSERT_EQUAL(16, f.con.cs_r);

    fixture_teardown();
}

void test_conformance_retrreq_not_in_seq_in_up() {
    setup_retrreq_scenario(RASTA_CONNECTION_UP);

    // Table 18: RetrReq, SNinSeq == false, Up -> [4] CS_R = CS_PDU, send RetrResp, RetrData(s), HB, RetrReq -> RetrReq
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 12, 18, 0, 0, &f.hashing_context));

    assert_sent_type(RASTA_TYPE_RETRRESP);
    assert_sent_type(RASTA_TYPE_RETRDATA);
    assert_sent_type(RASTA_TYPE_HB);
    assert_sent_type(RASTA_TYPE_RETRREQ);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_RETRREQ, f.con.current_state);
    CU_ASSERT_EQUAL(10, f.con.sn_r);
    CU_ASSERT_EQUAL(18, f.con.cs_r);

    fixture_teardown();
}

void test_conformance_retrreq_in_seq_in_retrrun() {
    setup_retrreq_scenario(RASTA_CONNECTION_RETRRUN);

    // Table 18: RetrReq, SNinSeq == true, RetrRun -> DiscReq(2) -> Closed
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 10, 16, 0, 0, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_retrreq_data_not_available() {
    setup_retrreq_scenario(RASTA_CONNECTION_UP);
    // Data(18) could not be stored for retransmission
    f.con.retransmission_data_lost = true;
    f.con.retransmission_lost_sn = 18;

    // Table 18: RetrReq, not all unconfirmed data available -> DiscReq(7) -> Closed
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 10, 16, 0, 0, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_RETRFAILED);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_retrreq_in_start() {
    setup_retrreq_scenario(RASTA_CONNECTION_START);

    // Table 18: RetrReq in Start -> DiscReq(2) -> Closed
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 10, 16, 0, 0, &f.hashing_context));

    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_data_cts_is_taken_at_senddata() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.info.sending.max_packet = 2;
    f.con.sn_t = 20;
    f.con.cs_r = 19;

    // 5.5.6.2: the CTS is set when the data is taken over from the upper layer.
    // With packetizing, the CTS refers to the oldest application message.
    f.con.ts_r = 100;
    CU_ASSERT_EQUAL(0, send_app_message(0x01));
    f.con.ts_r = 200;
    CU_ASSERT_EQUAL(0, send_app_message(0x02));

    data_send_event(&f.con.send_handle, -1);

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    CU_ASSERT_EQUAL(100, sent.confirmed_timestamp);
    struct RastaMessageData messages = extractMessageData(&sent);
    CU_ASSERT_EQUAL(2, messages.count);
    freeRastaMessageData(&messages);
    free_packet(&sent);

    fixture_teardown();
}

void test_conformance_no_heartbeat_while_data_pending() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_t = 20;
    f.con.cs_r = 19;
    f.con.ts_r = 100;
    CU_ASSERT_EQUAL(0, send_app_message(0x01));
    f.con.ts_r = 200;

    // T_h expires while data is waiting: the data is sent instead of a heartbeat (5.5.9 rule 2)
    f.con.heartbeat_handle.logger = &f.logger;
    struct timed_event_data carry = {.handle = &f.con.heartbeat_handle, .connection = &f.con};
    heartbeat_send_event(&carry, -1);

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    CU_ASSERT_EQUAL(100, sent.confirmed_timestamp);
    free_packet(&sent);
    CU_ASSERT_FALSE(pop_sent(&sent));

    // without pending data, a heartbeat is sent
    heartbeat_send_event(&carry, -1);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    CU_ASSERT_EQUAL(200, sent.confirmed_timestamp);
    free_packet(&sent);

    fixture_teardown();
}

void test_conformance_retransmission_completed_with_pending_data() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_t = 20;
    f.con.cs_r = 18;
    push_data_with_cts_to_retransmission_queue(19, 50);
    f.con.ts_r = 100;
    CU_ASSERT_EQUAL(0, send_app_message(0x01));

    sr_retransmit_data(&f.con);

    // 5.5.11: the retransmission is completed by a regular Data message (instead of a heartbeat with a newer CTS)
    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_RETRDATA, sent.type);
    free_packet(&sent);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    CU_ASSERT_EQUAL(100, sent.confirmed_timestamp);
    free_packet(&sent);
    CU_ASSERT_FALSE(pop_sent(&sent));

    fixture_teardown();
}

void test_conformance_flow_control_nsendmax() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.connected_recv_buffer_size = 2;
    f.con.sn_t = 20;
    f.con.cs_r = 17;
    CU_ASSERT_EQUAL(0, send_app_message(0x01));

    // 5.5.9 rule 1: SN 18 and 19 are unconfirmed, N_sendmax = 2 of the receiver is reached
    data_send_event(&f.con.send_handle, -1);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    // rule 4: a confirmation (e.g. by a RetrReq) allows sending again
    f.con.cs_r = 18;
    data_send_event(&f.con.send_handle, -1);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    free_packet(&sent);

    fixture_teardown();
}

void test_conformance_flow_control_mwa() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.info.sending.mwa = 3;
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 19;
    f.con.cs_t = 9;
    f.con.cs_t_sent = 9;
    f.con.cts_r = cur_timestamp();

    // 5.5.9 rule 3: after MWA received and unconfirmed messages an additional confirmation is sent
    struct RastaPacket sent;
    feed(create_data(10, 19, 0, f.con.cts_r, 1));
    feed(create_data(11, 19, 0, f.con.cts_r, 2));
    CU_ASSERT_FALSE(pop_sent(&sent));
    feed(create_data(12, 19, 0, f.con.cts_r, 3));

    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    CU_ASSERT_EQUAL(12, sent.confirmed_sequence_number);
    free_packet(&sent);
    CU_ASSERT_FALSE(pop_sent(&sent));

    fixture_teardown();
}

void test_conformance_receive_buffer_full() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    fifo_destroy(&f.con.fifo_receive);
    f.con.fifo_receive = fifo_init(1);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 19;
    f.con.cts_r = cur_timestamp();

    feed(create_data(10, 19, 0, f.con.cts_r, 1));
    CU_ASSERT_EQUAL(11, f.con.sn_r);

    // the receive buffer is full: the message must not be dropped silently, it is not taken over
    feed(create_data(11, 19, 0, f.con.cts_r, 2));
    CU_ASSERT_EQUAL(11, f.con.sn_r);
    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_receive));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);

    fixture_teardown();
}

void test_conformance_th_restarted_on_every_message() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.send_heartbeat_event.last_call = 0;

    // Table 14: T_h is restarted when a message is sent
    sendRetransmissionRequest(&f.con);

    CU_ASSERT_NOT_EQUAL(0, f.con.send_heartbeat_event.last_call);

    fixture_teardown();
}

void test_conformance_server_arms_ti_and_th_on_conreq() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_DOWN);
    f.info.initial_sequence_number = 1000;

    // Table 14: T_i is started with T_max on receipt of the ConnReq
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 4711, 20, (unsigned char *)"0303", &f.hashing_context));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_START, f.con.current_state);
    CU_ASSERT_TRUE(f.con.timeout_event.enabled);
    CU_ASSERT(f.con.t_i >= f.info.sending.t_max - 20 && f.con.t_i < f.info.sending.t_max);
    CU_ASSERT_TRUE(f.con.send_heartbeat_event.enabled);

    fixture_teardown();
}

void test_conformance_heartbeat_in_start() {
    struct RastaPacket sent;

    // Table 18, event T_h in Start: the server sends a heartbeat ...
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_START);
    f.con.heartbeat_handle.logger = &f.logger;
    struct timed_event_data carry = {.handle = &f.con.heartbeat_handle, .connection = &f.con};
    heartbeat_send_event(&carry, -1);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    free_packet(&sent);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_START, f.con.current_state);
    fixture_teardown();

    // ... the client does not
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);
    f.con.heartbeat_handle.logger = &f.logger;
    carry.handle = &f.con.heartbeat_handle;
    carry.connection = &f.con;
    heartbeat_send_event(&carry, -1);
    CU_ASSERT_FALSE(pop_sent(&sent));
    fixture_teardown();
}

void test_conformance_ti_expires_in_start() {
    // Table 18, event T_i in Start: [1] send DiscReq(4) -> Closed
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);
    f.con.heartbeat_handle.logger = &f.logger;
    struct timed_event_data carry = {.handle = &f.con.heartbeat_handle, .connection = &f.con};
    CU_ASSERT_EQUAL(1, event_connection_expired(&carry, -1));
    assert_sent_discreq(RASTA_DISC_REASON_TIMEOUT);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    fixture_teardown();

    // the same applies to a server, the event loop is left and rasta_accept() waits for a new connection request
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_START);
    f.con.heartbeat_handle.logger = &f.logger;
    carry.handle = &f.con.heartbeat_handle;
    carry.connection = &f.con;
    CU_ASSERT_EQUAL(1, event_connection_expired(&carry, -1));
    assert_sent_discreq(RASTA_DISC_REASON_TIMEOUT);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    fixture_teardown();
}

void test_conformance_send_data_in_retransmission_states() {
    // Table 18, service "Sende Daten": [4] send Data in RetrReq and RetrRun, the state is kept
    rasta_sr_state states[] = {RASTA_CONNECTION_RETRREQ, RASTA_CONNECTION_RETRRUN};
    for (unsigned i = 0; i < 2; i++) {
        fixture_setup(RASTA_ROLE_CLIENT, states[i]);
        f.con.sn_t = 20;
        f.con.cs_r = 19;
        CU_ASSERT_EQUAL(0, send_app_message(0x01));
        data_send_event(&f.con.send_handle, -1);

        struct RastaPacket sent;
        CU_ASSERT_FATAL(pop_sent(&sent));
        CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
        free_packet(&sent);
        CU_ASSERT_EQUAL(states[i], f.con.current_state);
        fixture_teardown();
    }
}

void test_conformance_send_data_in_start() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);

    // Table 18, service "Sende Daten" in Start: [1] send DiscReq(5) -> Closed
    CU_ASSERT_EQUAL(-1, send_app_message(0x01));
    assert_sent_discreq(RASTA_DISC_REASON_SERVICENOTALLOWED);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_connect_when_not_closed() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.handle.config->general.rasta_id_remote = REMOTE_ID;

    // Table 18, service "Verbindung aufbauen" in Up: [1] send DiscReq(5) -> Closed
    CU_ASSERT_PTR_NULL(sr_connect(&f.handle));
    assert_sent_discreq(RASTA_DISC_REASON_SERVICENOTALLOWED);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_corrupt_conreq_is_discarded() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_UP);
    struct RastaPacket sent;

    // 5.5.2 step 1: a ConnReq with an incorrect safety code is discarded, it does not close the connection
    struct RastaPacket conreq = createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 0, 20, (unsigned char *)"0303", &f.hashing_context);
    conreq.checksum_correct = 0;
    sr_receive(&f.con, &conreq);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_EQUAL(1, f.con.errors.safety);
    CU_ASSERT_FALSE(pop_sent(&sent));

    // 5.5.2 step 2: a ConnReq with an unexpected sender is discarded
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID + 1, 500, 0, 20, (unsigned char *)"0303", &f.hashing_context));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_EQUAL(1, f.con.errors.address);
    CU_ASSERT_FALSE(pop_sent(&sent));

    // a valid ConnReq in Up leads to DiscReq(2) (Table 18)
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 0, 20, (unsigned char *)"0303", &f.hashing_context));
    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);

    fixture_teardown();
}

void test_conformance_invalid_connresp_is_discarded() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);
    f.con.sn_t = 101;
    f.con.cts_r = cur_timestamp();
    f.con.timeout_event.enabled = 1;
    struct RastaPacket sent;

    // 5.5.2 step 4 / Table 13: CS_PDU of a ConnResp has to be SN_T - 1, otherwise the message is discarded
    feed(createConnectionResponse(LOCAL_ID, REMOTE_ID, 1000, 99, 0, 0, 20, (unsigned char *)"0303", &f.hashing_context));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_START, f.con.current_state);
    CU_ASSERT_EQUAL(1, f.con.errors.cs);
    CU_ASSERT_FALSE(pop_sent(&sent));

    fixture_teardown();
}

void test_conformance_error_counters() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();

    // 5.5.2 step 3 is checked before step 4: an undefined type with an implausible SN increases EC_type only
    struct RastaPacket unknown = createHeartbeat(LOCAL_ID, REMOTE_ID, 5000, 16, 0, f.con.cts_r, &f.hashing_context);
    unknown.type = (rasta_conn_type)6299;
    feed(unknown);
    CU_ASSERT_EQUAL(1, f.con.errors.type);
    CU_ASSERT_EQUAL(0, f.con.errors.sn);

    // 5.5.5: a message out of sequence (but within the range) is no error, it triggers a retransmission
    feed(create_data(12, 16, 0, f.con.cts_r, 1));
    CU_ASSERT_EQUAL(0, f.con.errors.sn);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_RETRREQ, f.con.current_state);

    fixture_teardown();
}

void test_conformance_error_counters_kept_on_close() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.errors.safety = 3;

    // 5.5.5: the error counters are reset on connection setup, not on closing
    sr_close_connection(&f.con, RASTA_DISC_REASON_USERREQUEST, 0);
    CU_ASSERT_EQUAL(3, f.con.errors.safety);

    sr_init_connection(&f.con, RASTA_ROLE_CLIENT);
    CU_ASSERT_EQUAL(0, f.con.errors.safety);

    fixture_teardown();
}

void test_conformance_discreq_confirms_triggering_message() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cs_t = 9;
    f.con.cts_r = cur_timestamp();

    // 5.6.2, category [1]: CS_T = SN_PDU for incoming messages, so the DiscReq confirms the triggering message
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, f.con.cts_r - 1, &f.hashing_context));

    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DISCREQ, sent.type);
    CU_ASSERT_EQUAL(10, sent.confirmed_sequence_number);
    free_packet(&sent);

    fixture_teardown();
}

static void client_receives_connresp_with_version(const char *version) {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_START);
    f.con.sn_t = 101;
    f.con.cts_r = cur_timestamp();
    f.con.timeout_event.enabled = 1;
    // only the own version is configured as accepted
    char accepted[1][5] = {"0303"};
    f.info.accepted_versions = accepted;
    f.info.accepted_version_count = 1;
    feed(createConnectionResponse(LOCAL_ID, REMOTE_ID, 1000, 100, 0, 0, 20, (const unsigned char *)version, &f.hashing_context));
    f.info.accepted_versions = NULL;
}

void test_conformance_client_version_check() {
    struct RastaPacket sent;

    // 5.5.8 b): a server with a higher version decided to accept the connection -> the client sends a HB
    client_receives_connresp_with_version("0304");
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    free_packet(&sent);
    fixture_teardown();

    // 5.5.8 c): a server with a lower version, the client decides (not accepted here) -> DiscReq(6)
    client_receives_connresp_with_version("0302");
    assert_sent_discreq(RASTA_DISC_REASON_INCOMPATIBLEVERSION);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    fixture_teardown();
}

static void red_fixture_setup() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.channel.logger = &f.logger;
    f.channel.configuration_parameters = f.info.redundancy;
    f.channel.defer_q = deferqueue_init(f.info.redundancy.n_deferqueue_size);
    f.con.defer_timeout_carry_data.connection = &f.con;
}

static void red_fixture_teardown() {
    for (unsigned i = 0; i < f.channel.defer_q.count; i++) {
        freeRastaByteArray(&f.channel.defer_q.elements[i].packet.data.data);
        freeRastaByteArray(&f.channel.defer_q.elements[i].packet.data.checksum);
    }
    deferqueue_destroy(&f.channel.defer_q);
    fixture_teardown();
}

// A redundancy layer PDU carrying a heartbeat
static struct RastaRedundancyPacket red_packet(uint32_t sequence_number) {
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 0, 0, 0, 0, &f.hashing_context);
    // as if parsed from a received PDU with a correct safety code
    hb.checksum_correct = 1;
    struct RastaRedundancyPacket packet;
    createRedundancyPacket(sequence_number, &hb, f.info.redundancy.crc_type, &packet);
    return packet;
}

void test_conformance_redundancy_sequence_overflow() {
    red_fixture_setup();
    f.channel.seq_rx = 0xFFFFFFFF;
    f.channel.seq_tx = 5;

    // 6.3.4: SeqPDU = 0 directly follows SeqRX = 0xFFFFFFFF, so it is stored in the defer queue
    red_f_receiveData(&f.con, &f.channel, red_packet(0), 0);
    CU_ASSERT_TRUE(deferqueue_contains(&f.channel.defer_q, 0));

    // SeqPDU = 0xFFFFFFFE lies before SeqRX and is discarded
    red_f_receiveData(&f.con, &f.channel, red_packet(0xFFFFFFFE), 0);
    CU_ASSERT_EQUAL(0xFFFFFFFF, f.channel.seq_rx);
    CU_ASSERT_EQUAL(1, f.channel.defer_q.count);

    // the expected SeqPDU = 0xFFFFFFFF is delivered, followed by SeqPDU = 0 from the defer queue
    red_f_receiveData(&f.con, &f.channel, red_packet(0xFFFFFFFF), 0);
    CU_ASSERT_EQUAL(1, f.channel.seq_rx);
    CU_ASSERT_EQUAL(0, f.channel.defer_q.count);

    red_fixture_teardown();
}

void test_conformance_redundancy_delivers_in_sequence_with_full_defer_queue() {
    red_fixture_setup();
    f.channel.seq_rx = 10;
    f.channel.seq_tx = 5;

    // fill the defer queue (N_deferQueueSize = 2) with messages out of sequence
    red_f_receiveData(&f.con, &f.channel, red_packet(12), 0);
    red_f_receiveData(&f.con, &f.channel, red_packet(13), 0);
    CU_ASSERT_TRUE(deferqueue_isfull(&f.channel.defer_q));

    // Figure 17: the message in sequence is delivered regardless of the defer queue,
    // which then delivers nothing (11 is missing)
    red_f_receiveData(&f.con, &f.channel, red_packet(10), 0);
    CU_ASSERT_EQUAL(11, f.channel.seq_rx);
    CU_ASSERT_EQUAL(2, f.channel.defer_q.count);

    red_fixture_teardown();
}

void test_conformance_wrong_safety_code_is_detected() {
    red_fixture_setup();
    // use the lower half of MD4 as safety code (5.3.11 option 2)
    f.channel.hashing_context.hash_length = RASTA_CHECKSUM_8B;
    f.hashing_context.hash_length = RASTA_CHECKSUM_8B;
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();
    f.channel.seq_rx = 3;
    f.channel.seq_tx = 3;

    // a heartbeat whose safety code is corrupted on the transport channel
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, f.con.cts_r, &f.hashing_context);
    struct RastaRedundancyPacket packet;
    createRedundancyPacket(3, &hb, f.info.redundancy.crc_type, &packet);
    struct RastaByteArray wire = rastaRedundancyPacketToBytes(&packet, &f.hashing_context);
    wire.bytes[wire.length - 1] ^= 0x01;
    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);

    struct RastaRedundancyPacket received;
    bytesToRastaRedundancyPacket(wire, f.info.redundancy.crc_type, &f.channel.hashing_context, &received);
    freeRastaByteArray(&wire);
    red_f_receiveData(&f.con, &f.channel, received, 0);

    // 5.5.2 step 1: the message is discarded and EC_safety is increased
    CU_ASSERT_EQUAL(1, f.con.errors.safety);
    CU_ASSERT_EQUAL(10, f.con.sn_r);

    red_fixture_teardown();
}

void test_conformance_defer_timeout() {
    red_fixture_setup();
    f.channel.seq_rx = 10;
    f.channel.seq_tx = 5;

    // 6.6.1: a message out of sequence is stored for at most T_seq
    red_f_receiveData(&f.con, &f.channel, red_packet(12), 0);
    CU_ASSERT_EQUAL(1, f.channel.defer_q.count);
    CU_ASSERT_TRUE(f.con.defer_timeout_event.enabled);
    CU_ASSERT(f.con.defer_timeout_event.interval <= (uint64_t)f.info.redundancy.t_seq * NS_PER_MS);

    // nothing happens before T_seq has elapsed
    CU_ASSERT_EQUAL(0, event_defer_timeout(&f.con.defer_timeout_carry_data, -1));
    CU_ASSERT_EQUAL(10, f.channel.seq_rx);

    // 6.6.4.4.5: after T_seq, SeqRX is set to the smallest sequence number in the defer queue and the queue is delivered
    f.channel.defer_q.elements[0].received_timestamp -= f.info.redundancy.t_seq;
    event_defer_timeout(&f.con.defer_timeout_carry_data, -1);
    CU_ASSERT_EQUAL(13, f.channel.seq_rx);
    CU_ASSERT_EQUAL(0, f.channel.defer_q.count);
    CU_ASSERT_FALSE(f.con.defer_timeout_event.enabled);

    red_fixture_teardown();
}

void test_conformance_server_down_state() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_CLOSED);
    f.channel.defer_q = deferqueue_init(2);
    struct RastaPacket sent;

    // Table 18: a ConnReq in Closed is ignored
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 0, 20, (unsigned char *)"0303", &f.hashing_context));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    CU_ASSERT_FALSE(pop_sent(&sent));

    // 5.5.12: opening the connection as server enters Down and starts T_down = 10 * T_max
    sr_open_server_connection(&f.con);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_DOWN, f.con.current_state);
    CU_ASSERT_TRUE(f.con.tdown_event.enabled);
    CU_ASSERT_EQUAL(10ull * f.info.sending.t_max * NS_PER_MS, f.con.tdown_event.interval);

    // Table 18: a DiscReq in Down is ignored
    feed(createDisconnectionRequest(LOCAL_ID, REMOTE_ID, 0, 0, 0, 0, (struct RastaDisconnectionData){0, 0}, &f.hashing_context));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_DOWN, f.con.current_state);

    // Table 18, event T_down in Down: -> Closed
    f.con.tdown_carry_data.connection = &f.con;
    CU_ASSERT_EQUAL(1, event_tdown_expired(&f.con.tdown_carry_data, -1));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_CLOSED, f.con.current_state);
    CU_ASSERT_FALSE(pop_sent(&sent));

    deferqueue_destroy(&f.channel.defer_q);
    fixture_teardown();
}

void test_conformance_little_endian_encoding() {
    // 5.3.1 / 6.3.1: little-endian byte order regardless of the host
    unsigned char bytes[4];
    hostLongToLe(0x11223344, bytes);
    CU_ASSERT_EQUAL(0x44, bytes[0]);
    CU_ASSERT_EQUAL(0x33, bytes[1]);
    CU_ASSERT_EQUAL(0x22, bytes[2]);
    CU_ASSERT_EQUAL(0x11, bytes[3]);
    CU_ASSERT_EQUAL(0x11223344, leLongToHost(bytes));

    hostShortTole(0x1862, bytes);
    CU_ASSERT_EQUAL(0x62, bytes[0]);
    CU_ASSERT_EQUAL(0x18, bytes[1]);
    CU_ASSERT_EQUAL(0x1862, leShortToHost(bytes));
}

void test_conformance_length_field_is_checked() {
    // 5.3.2: a PDU whose length field does not match the received data is not parsed
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 1, 2, 3, 4, &f.hashing_context);
    struct RastaByteArray bytes = rastaModuleToBytes(&hb, &f.hashing_context);
    hostShortTole(200, bytes.bytes);

    struct RastaPacket parsed;
    bytesToRastaPacket(bytes, &f.hashing_context, &parsed);
    CU_ASSERT_FALSE(parsed.checksum_correct);
    getRastamoduleLastError();

    freeRastaByteArray(&bytes);
    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);
    fixture_teardown();
}

void test_conformance_invalid_payload_structure() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();

    // 5.5.10: the application message lengths have to match the payload
    struct RastaPacket data = create_data(10, 16, 0, f.con.cts_r, 0x42);
    hostShortTole(100, data.data.bytes);
    CU_ASSERT_FALSE(messageDataValid(&data));
    feed(data);

    CU_ASSERT_EQUAL(10, f.con.sn_r);
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_receive));

    fixture_teardown();
}

void test_conformance_channel_quality_monitoring() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.info.sending.diag_window = 2;
    sr_diagnostic_interval_init(&f.con, &f.info.sending);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    uint32_t now = cur_timestamp();
    f.con.cts_r = now - 1200;

    // 5.5.6.4: T_rtd (here ~100 ms) and T_alive (here ~1200 ms) are counted in their sub intervals
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 10, 16, 0, now - 100, &f.hashing_context));
    CU_ASSERT_EQUAL(1, f.con.received_diagnostic_message_count);
    CU_ASSERT_EQUAL(1, f.con.diagnostic_intervals[0].message_count);
    CU_ASSERT_EQUAL(0, f.con.diagnostic_intervals[0].t_alive_message_count);
    CU_ASSERT_EQUAL(1, f.con.diagnostic_intervals[1200 / DIAGNOSTIC_INTERVAL_SIZE].t_alive_message_count);

    // after N_diagWindow messages the counters are reported and reset
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 11, 16, 0, now - 100, &f.hashing_context));
    CU_ASSERT_EQUAL(0, f.con.received_diagnostic_message_count);
    CU_ASSERT_EQUAL(0, f.con.diagnostic_intervals[0].message_count);

    fixture_teardown();
}

static struct {
    int calls;
    int n_diagnose[2];
    int n_missed[2];
    unsigned long t_drift[2];
    unsigned int transport_channel[2];
} red_diag;

static void capture_red_diagnostics(redundancy_mux *mux, int n_diagnose, int n_missed, unsigned long t_drift,
                                    unsigned long t_drift2, unsigned long redundancy_channel_id, unsigned int transport_channel) {
    (void)mux;
    (void)t_drift2;
    (void)redundancy_channel_id;
    if (red_diag.calls < 2) {
        red_diag.n_diagnose[red_diag.calls] = n_diagnose;
        red_diag.n_missed[red_diag.calls] = n_missed;
        red_diag.t_drift[red_diag.calls] = t_drift;
        red_diag.transport_channel[red_diag.calls] = transport_channel;
    }
    red_diag.calls++;
}

void test_conformance_redundancy_diagnostics() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    memset(&red_diag, 0, sizeof(red_diag));
    rasta_transport_channel transport_channels[2];
    memset(transport_channels, 0, sizeof(transport_channels));
    f.channel.transport_channels = transport_channels;
    f.channel.transport_channel_count = 2;
    f.channel.configuration_parameters = f.info.redundancy;
    f.channel.configuration_parameters.n_diagnose = 3;
    f.mux.notifications.on_diagnostics_available = capture_red_diagnostics;
    red_diagnostics_init(&f.channel, 10);

    // 6.6.3.2: message 1 on both channels, message 2 only on channel 0, message 3 first on channel 1
    red_diagnostics_message_received(&f.channel, 0, 1, true);
    red_diagnostics_message_received(&f.channel, 1, 1, false);
    red_diagnostics_message_received(&f.channel, 0, 2, true);
    red_diagnostics_message_received(&f.channel, 1, 3, true);
    red_diagnostics_message_received(&f.channel, 0, 3, false);
    CU_ASSERT_EQUAL(0, red_diag.calls);

    // T_seq elapses: the three messages are evaluated, which completes the measurement window of N_diagnose = 3
    for (unsigned i = 0; i < f.channel.diagnostics_entry_count; i++) {
        f.channel.diagnostics_entries[i].first_received -= f.info.redundancy.t_seq + 1;
    }
    red_diagnostics_message_received(&f.channel, 0, 4, true);

    CU_ASSERT_EQUAL_FATAL(2, red_diag.calls);
    CU_ASSERT_EQUAL(3, red_diag.n_diagnose[0]);
    CU_ASSERT_EQUAL(0, red_diag.transport_channel[0]);
    CU_ASSERT_EQUAL(0, red_diag.n_missed[0]);
    CU_ASSERT_EQUAL(1, red_diag.transport_channel[1]);
    CU_ASSERT_EQUAL(1, red_diag.n_missed[1]);
    // the counters are reset for the next window, message 4 is still observed
    CU_ASSERT_EQUAL(0, transport_channels[1].diagnostics_data.n_missed);
    CU_ASSERT_EQUAL(1, f.channel.diagnostics_entry_count);

    // a message arriving more than T_seq after the first arrival counts as missed, not as delay
    f.channel.diagnostics_entries[0].first_received -= f.info.redundancy.t_seq + 1;
    red_diagnostics_message_received(&f.channel, 1, 4, false);
    CU_ASSERT_EQUAL(0, transport_channels[1].diagnostics_data.t_drift);
    CU_ASSERT_EQUAL(1, transport_channels[1].diagnostics_data.n_missed);

    red_diagnostics_free(&f.channel);
    f.channel.transport_channels = &f.transport;
    f.channel.transport_channel_count = 1;
    fixture_teardown();
}

static struct {
    int state_changes;
    rasta_connection_state last_state;
    int remote_receive_buffer_size;
    unsigned int buffer_used;
    int receives;
    int disconnection_requests;
    unsigned short reason;
    unsigned short detail;
} notified;

static void capture_state_change(struct rasta_notification_result *result) {
    notified.state_changes++;
    notified.last_state = result->state;
    notified.remote_receive_buffer_size = result->remote_receive_buffer_size;
    notified.buffer_used = result->buffer_used;
}

static void capture_receive(struct rasta_notification_result *result) {
    (void)result;
    notified.receives++;
}

static void capture_disconnection_request(struct rasta_notification_result *result, unsigned short reason, unsigned short detail) {
    (void)result;
    notified.disconnection_requests++;
    notified.reason = reason;
    notified.detail = detail;
}

void test_conformance_notifications() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    memset(&notified, 0, sizeof(notified));
    f.con.receive_handle.handle = &f.handle;
    f.handle.notifications.on_connection_state_change = capture_state_change;
    f.handle.notifications.on_receive = capture_receive;
    f.handle.notifications.on_disconnection_request_received = capture_disconnection_request;
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();
    push_data_to_retransmission_queue(17);

    // 5.2.2 receiveNotification
    feed(create_data(10, 16, 0, f.con.cts_r, 1));
    CU_ASSERT_EQUAL(1, notified.receives);

    // 5.2.2 connectionStateNotification: state, buffer utilization and receive buffer size of the partner
    feed(createHeartbeat(LOCAL_ID, REMOTE_ID, 13, 16, 0, f.con.cts_r, &f.hashing_context));
    CU_ASSERT_EQUAL(1, notified.state_changes);
    CU_ASSERT_EQUAL(RASTA_STATE_RETRANSMISSION_REQUESTED, notified.last_state);
    CU_ASSERT_EQUAL(f.info.sending.send_max, notified.remote_receive_buffer_size);
    CU_ASSERT_EQUAL(1, notified.buffer_used);

    // disconnection request with reason and detailed reason
    feed(createDisconnectionRequest(LOCAL_ID, REMOTE_ID, 11, 16, 0, 0, (struct RastaDisconnectionData){.details = 42, .reason = 0}, &f.hashing_context));
    CU_ASSERT_EQUAL(1, notified.disconnection_requests);
    CU_ASSERT_EQUAL(42, notified.detail);
    CU_ASSERT_EQUAL(RASTA_STATE_CLOSED, notified.last_state);

    fixture_teardown();
}

void test_conformance_services() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_t = 20;
    f.con.cs_r = 19;
    struct RastaPacket sent;

    // 5.2.1 ConnectionStateRequest: state, buffer utilization and receive buffer size of the partner
    CU_ASSERT_EQUAL(0, send_app_message(0x01));
    CU_ASSERT_EQUAL(0, send_app_message(0x02));
    struct rasta_notification_result state = rasta_get_connection_state(&f.con);
    CU_ASSERT_EQUAL(RASTA_STATE_UP, state.state);
    CU_ASSERT_EQUAL(2, state.buffer_used);
    CU_ASSERT_EQUAL(f.info.sending.send_max, state.remote_receive_buffer_size);
    CU_ASSERT_EQUAL(LOCAL_ID, state.sender_id);
    CU_ASSERT_EQUAL(REMOTE_ID, state.receiver_id);

    // 5.2.1 SendData with PacketizingIndicator: no further data -> the queued messages are sent immediately
    sr_flush_send_queue(&f.con);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    free_packet(&sent);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DATA, sent.type);
    free_packet(&sent);
    CU_ASSERT_EQUAL(0, sr_send_queue_item_count(&f.con));

    // 5.2.1 CloseConnection with detailedReason, which is entered in the DiscReq (5.4.6)
    sr_disconnect(&f.con, 1234);
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_DISCREQ, sent.type);
    struct RastaDisconnectionData data = extractRastaDisconnectionData(&sent);
    CU_ASSERT_EQUAL(RASTA_DISC_REASON_USERREQUEST, data.reason);
    CU_ASSERT_EQUAL(1234, data.details);
    free_packet(&sent);

    fixture_teardown();
}

void test_conformance_conreq_state_notifications() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_DOWN);
    memset(&notified, 0, sizeof(notified));
    f.con.receive_handle.handle = &f.handle;
    f.handle.notifications.on_connection_state_change = capture_state_change;
    f.info.initial_sequence_number = 1000;

    // 5.2.2: the application is notified once per state change. Down / ConnReq -> Start is a single change,
    // the connection does not pass through Closed and Down again
    feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, 500, 4711, 20, (unsigned char *)"0303", &f.hashing_context));
    CU_ASSERT_EQUAL(RASTA_CONNECTION_START, f.con.current_state);
    CU_ASSERT_EQUAL(1, notified.state_changes);
    CU_ASSERT_EQUAL(RASTA_STATE_START, notified.last_state);

    fixture_teardown();
}

void test_conformance_flow_control_after_retrreq() {
    setup_retrreq_scenario(RASTA_CONNECTION_UP);
    // the receiver accepts at most 5 unconfirmed messages
    f.con.connected_recv_buffer_size = 5;
    CU_ASSERT_EQUAL(0, send_app_message(0x01));
    CU_ASSERT_EQUAL(0, send_app_message(0x02));
    CU_ASSERT_EQUAL(0, send_app_message(0x03));

    // RetrResp(20), RetrData(21), RetrData(22) are sent. 6 messages after CS_PDU = 16 are unconfirmed, but
    // 5.5.9 rule 4: on receipt of a RetrReq, up to N_sendmax messages may be sent again without confirmation.
    // Only the messages sent after the RetrReq count, so the queued data closes the retransmission (5.5.11).
    feed(createRetransmissionRequest(LOCAL_ID, REMOTE_ID, 10, 16, 0, 0, &f.hashing_context));

    assert_sent_type(RASTA_TYPE_RETRRESP);
    assert_sent_type(RASTA_TYPE_RETRDATA);
    assert_sent_type(RASTA_TYPE_RETRDATA);
    assert_sent_type(RASTA_TYPE_DATA);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    // 5.5.9 rule 1 still applies to the messages sent after the RetrReq: 4 are unconfirmed, one more may be sent
    sr_flush_send_queue(&f.con);
    assert_sent_type(RASTA_TYPE_DATA);
    CU_ASSERT_FALSE(pop_sent(&sent));
    CU_ASSERT_EQUAL(1, sr_send_queue_item_count(&f.con));

    // once the partner confirms messages sent after the RetrReq, CS_R is the reference again
    f.con.cs_r = 22;
    CU_ASSERT_TRUE(sr_flow_control_allows_sending(&f.con));
    f.con.cs_r = 19;
    CU_ASSERT_FALSE(sr_flow_control_allows_sending(&f.con));

    fixture_teardown();
}

/*
 * A client that fails the handshake in several ways before it finally connects. Every step is one message
 * received by the server, the script is driven by the event loop of rasta_accept().
 */
static struct {
    int step;
    bool reopened;
} accept_script;

static int accept_script_step(void *carry_data, int fd) {
    (void)carry_data;
    (void)fd;
    int step = accept_script.step++;

    if (step % 2 == 0 && f.con.current_state != RASTA_CONNECTION_DOWN) {
        // the server does not wait for a new connection request: cancel rasta_accept() instead of hanging
        f.con.current_state = RASTA_CONNECTION_DOWN;
        return 1;
    }
    if (step == 2) {
        accept_script.reopened = true;
    }

    uint32_t client_sn = 500 + 100 * (uint32_t)(step / 2);
    switch (step) {
    case 1:
        // Table 18, Start / Data: [1] send DiscReq(2) -> Closed
        return feed(create_data(client_sn + 1, 1000, 0, cur_timestamp(), 0x42));
    case 3:
        // Table 18, Start / HB with SNinSeq == false (server): [1] send DiscReq(3) -> Closed
        return feed(createHeartbeat(LOCAL_ID, REMOTE_ID, client_sn + 7, 1000, 0, cur_timestamp(), &f.hashing_context));
    case 5:
        // Table 18, Start / DiscReq: [1] -> Closed
        return feed(createDisconnectionRequest(LOCAL_ID, REMOTE_ID, client_sn + 1, 1000, 0, 0, (struct RastaDisconnectionData){0, 0}, &f.hashing_context));
    case 7:
        // the handshake is completed with a HB
        return feed(createHeartbeat(LOCAL_ID, REMOTE_ID, client_sn + 1, 1000, 0, cur_timestamp(), &f.hashing_context));
    default:
        // even steps: a new connection request
        return feed(createConnectionRequest(LOCAL_ID, REMOTE_ID, client_sn, 0, 20, (unsigned char *)"0303", &f.hashing_context));
    }
}

void test_conformance_accept_after_failed_handshakes() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_CLOSED);
    f.info.initial_sequence_number = 1000;
    f.channel.defer_q = deferqueue_init(2);
    memset(&accept_script, 0, sizeof(accept_script));

    rasta r;
    memset(&r, 0, sizeof(r));
    r.h = f.handle;
    timed_event script = {.callback = accept_script_step, .interval = NS_PER_MS};
    add_timed_event(&r.rasta_lib_event_system, &script);
    enable_timed_event(&script);

    // a server waiting in rasta_accept() keeps waiting for a new connection request when a handshake fails:
    // the connection is closed according to Table 18 and opened again
    rasta_connection *connection = rasta_accept(&r);
    CU_ASSERT_PTR_EQUAL(&f.con, connection);
    CU_ASSERT_EQUAL(8, accept_script.step);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_UP, f.con.current_state);

    assert_sent_type(RASTA_TYPE_CONNRESP);
    assert_sent_discreq(RASTA_DISC_REASON_UNEXPECTEDTYPE);
    assert_sent_type(RASTA_TYPE_CONNRESP);
    assert_sent_discreq(RASTA_DISC_REASON_SEQNERROR);
    assert_sent_type(RASTA_TYPE_CONNRESP);
    // no DiscReq is sent on a received DiscReq
    assert_sent_type(RASTA_TYPE_CONNRESP);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    deferqueue_destroy(&f.channel.defer_q);
    fixture_teardown();
}

void test_conformance_malformed_pdu_does_not_break_sending() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);

    // a received PDU whose length field does not match the received data
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, REMOTE_ID, 1, 2, 3, 4, &f.hashing_context);
    struct RastaByteArray bytes = rastaModuleToBytes(&hb, &f.hashing_context);
    hostShortTole(200, bytes.bytes);
    struct RastaPacket parsed;
    bytesToRastaPacket(bytes, &f.hashing_context, &parsed);
    CU_ASSERT_FALSE(parsed.checksum_correct);

    // the following PDUs are still serialized correctly
    sendHeartbeat(&f.con, 1);
    struct RastaPacket sent;
    CU_ASSERT_FATAL(pop_sent(&sent));
    CU_ASSERT_EQUAL(RASTA_TYPE_HB, sent.type);
    CU_ASSERT_EQUAL(28 + 8 * f.hashing_context.hash_length, sent.length);
    free_packet(&sent);

    getRastamoduleLastError();
    freeRastaByteArray(&bytes);
    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);
    fixture_teardown();
}

void test_conformance_new_connection_discards_old_state() {
    fixture_setup(RASTA_ROLE_SERVER, RASTA_CONNECTION_UP);
    f.channel.defer_q = deferqueue_init(2);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cs_t = 9;
    f.con.ts_r = 1234;
    f.con.cts_r = cur_timestamp();
    // MWA is not reached by the received message, so the queued message is not sent as confirmation
    f.con.cs_t_sent = 9;

    // leftovers of the connection: an unsent and an unconfirmed application message and an unread received message
    CU_ASSERT_EQUAL(0, send_app_message(0x42));
    push_data_to_retransmission_queue(18);
    feed(create_data(10, 16, 1234, f.con.cts_r, 0x43));
    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_send));
    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_retransmission));
    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_receive));
    CU_ASSERT_TRUE(f.con.send_handle.send_event.enabled);

    sr_disconnect(&f.con, 0);
    assert_sent_discreq(RASTA_DISC_REASON_USERREQUEST);
    CU_ASSERT_FALSE(f.con.send_handle.send_event.enabled);

    // Table 18: no Data is sent outside of Up, RetrReq and RetrRun
    data_send_event(&f.con.send_handle, -1);
    struct RastaPacket sent;
    CU_ASSERT_FALSE(pop_sent(&sent));

    // a new connection starts without the messages and variables of the previous one (5.6.2)
    sr_open_server_connection(&f.con);
    CU_ASSERT_EQUAL(RASTA_CONNECTION_DOWN, f.con.current_state);
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_send));
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_retransmission));
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_receive));
    CU_ASSERT_EQUAL(0, f.con.sn_r);
    CU_ASSERT_EQUAL(0, f.con.cs_r);
    CU_ASSERT_EQUAL(0, f.con.cs_t);
    CU_ASSERT_EQUAL(0, f.con.ts_r);
    CU_ASSERT_EQUAL(0, f.con.cts_r);

    deferqueue_destroy(&f.channel.defer_q);
    fixture_teardown();
}

void test_conformance_invalid_payload_is_counted() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_UP);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    f.con.cts_r = cur_timestamp();

    // the length of the application message exceeds the payload (5.5.10)
    struct RastaPacket data = create_data(10, 16, 1234, f.con.cts_r, 0x42);
    hostShortTole(5, data.data.bytes);
    feed(data);

    CU_ASSERT_EQUAL(1, f.con.errors.payload);
    CU_ASSERT_EQUAL(10, f.con.sn_r);
    CU_ASSERT_EQUAL(0, fifo_get_size(f.con.fifo_receive));

    // the checks of 5.5.2 steps 1 - 4 come first: a message out of range only increases EC_SN
    data = create_data(1000, 16, 1234, f.con.cts_r, 0x42);
    hostShortTole(5, data.data.bytes);
    feed(data);
    CU_ASSERT_EQUAL(1, f.con.errors.sn);
    CU_ASSERT_EQUAL(1, f.con.errors.payload);

    fixture_teardown();
}

void test_conformance_unexpected_sender_reaches_sr_layer() {
    red_fixture_setup();
    f.channel.seq_rx = 0;
    f.channel.seq_tx = 1;
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;

    // a PDU with an unexpected sender identifier on the transport channel of this redundancy channel
    struct RastaPacket hb = createHeartbeat(LOCAL_ID, 0x99, 10, 16, 0, 0, &f.hashing_context);
    struct RastaRedundancyPacket packet;
    createRedundancyPacket(0, &hb, f.info.redundancy.crc_type, &packet);
    struct RastaByteArray wire = rastaRedundancyPacketToBytes(&packet, &f.hashing_context);
    freeRastaByteArray(&hb.data);
    freeRastaByteArray(&hb.checksum);

    receive_packet(&f.con, &f.mux, &f.transport, wire.bytes, wire.length);
    freeRastaByteArray(&wire);

    // the redundancy layer processes it (4.1), the SR layer discards it and increases EC_address (5.5.2 step 2)
    CU_ASSERT_EQUAL(1, f.channel.seq_rx);
    CU_ASSERT_EQUAL(1, f.con.errors.address);
    CU_ASSERT_EQUAL(10, f.con.sn_r);

    red_fixture_teardown();
}

void test_conformance_retrresp_removes_confirmed_messages() {
    fixture_setup(RASTA_ROLE_CLIENT, RASTA_CONNECTION_RETRREQ);
    f.con.sn_r = 10;
    f.con.sn_t = 20;
    f.con.cs_r = 15;
    push_data_to_retransmission_queue(17);
    push_data_to_retransmission_queue(19);

    // the RetrResp confirms message 17 (5.5.11)
    feed(createRetransmissionResponse(LOCAL_ID, REMOTE_ID, 12, 17, 0, 0, &f.hashing_context));

    CU_ASSERT_EQUAL(RASTA_CONNECTION_RETRRUN, f.con.current_state);
    CU_ASSERT_EQUAL(1, fifo_get_size(f.con.fifo_retransmission));
    struct RastaByteArray *remaining = fifo_peek(f.con.fifo_retransmission);
    CU_ASSERT_EQUAL(19, leLongToHost(&remaining->bytes[12]));

    fixture_teardown();
}

void test_conformance_redundancy_close_clears_defer_queue() {
    red_fixture_setup();
    f.channel.seq_rx = 10;
    f.channel.seq_tx = 5;

    red_f_receiveData(&f.con, &f.channel, red_packet(12), 0);
    CU_ASSERT_EQUAL(1, f.channel.defer_q.count);
    CU_ASSERT_TRUE(f.con.defer_timeout_event.enabled);

    // f_cleanup(): deferred messages are not delivered after the channel has been closed
    redundancy_channel_close(&f.con, &f.channel);
    CU_ASSERT_EQUAL(0, f.channel.defer_q.count);
    CU_ASSERT_FALSE(f.con.defer_timeout_event.enabled);

    red_fixture_teardown();
}
