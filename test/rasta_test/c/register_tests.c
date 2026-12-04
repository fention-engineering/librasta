
#include <CUnit/Basic.h>

// INCLUDE TESTS
#include "blake2_test.h"
#include "config_test.h"
#include "conformance_test.h"
#include "dictionary_test.h"
#include "fifo_test.h"
#include "opaque_test.h"
#include "rastacrc_test.h"
#include "rastadeferqueue_test.h"
#include "rastafactory_test.h"
#include "rastamd4_test.h"
#include "rastamodule_test.h"
#include "redundancy_channel_test.h"
#include "safety_retransmission_test.h"

int suite_init(void) {
    return 0;
}

int suite_clean(void) {
    return 0;
}

void cunit_register() {
    CU_pSuite pSuiteRasta = CU_add_suite("rasta tests", suite_init, suite_clean);
    CU_add_test(pSuiteRasta, "testConversion", testConversion);

    // MD4 tests
    CU_add_test(pSuiteRasta, "testMD4function", testMD4function);
    CU_add_test(pSuiteRasta, "testRastaMD4Sample", testRastaMD4Sample);

    // Tests for the crc module
    CU_add_test(pSuiteRasta, "test_opt_b", test_opt_b);
    CU_add_test(pSuiteRasta, "test_opt_c", test_opt_c);
    CU_add_test(pSuiteRasta, "test_opt_d", test_opt_d);
    CU_add_test(pSuiteRasta, "test_opt_e", test_opt_e);
    CU_add_test(pSuiteRasta, "test_without_gen_table", test_without_gen_table);

    // Tests for rastafactory
    CU_add_test(pSuiteRasta, "checkConnectionPacket", checkConnectionPacket);
    CU_add_test(pSuiteRasta, "checkNormalPacket", checkNormalPacket);
    CU_add_test(pSuiteRasta, "checkDisconnectionRequest", checkDisconnectionRequest);
    CU_add_test(pSuiteRasta, "checkMessagePacket", checkMessagePacket);

    // Tests for the Redundancy layer factory and model
    CU_add_test(pSuiteRasta, "testRedundancyConversionWithCrcChecksumCorrect", testRedundancyConversionWithCrcChecksumCorrect);
    CU_add_test(pSuiteRasta, "testRedundancyConversionWithoutChecksum", testRedundancyConversionWithoutChecksum);
    CU_add_test(pSuiteRasta, "testRedundancyConversionIncorrectChecksum", testRedundancyConversionIncorrectChecksum);
    CU_add_test(pSuiteRasta, "testCreateRedundancyPacket", testCreateRedundancyPacket);
    CU_add_test(pSuiteRasta, "testCreateRedundancyPacketNoChecksum", testCreateRedundancyPacketNoChecksum);

    // Test for dictionary
    CU_add_test(pSuiteRasta, "testDictionary", testDictionary);

    // Test for config
    CU_add_test(pSuiteRasta, "check_std_config", check_std_config);
    CU_add_test(pSuiteRasta, "check_var_config", check_var_config);

    // Tests for the defer queue
    CU_add_test(pSuiteRasta, "test_deferqueue_init", test_deferqueue_init);
    CU_add_test(pSuiteRasta, "test_deferqueue_add", test_deferqueue_add);
    CU_add_test(pSuiteRasta, "test_deferqueue_add_full", test_deferqueue_add_full);
    CU_add_test(pSuiteRasta, "test_deferqueue_remove", test_deferqueue_remove);
    CU_add_test(pSuiteRasta, "test_deferqueue_remove_not_in_queue", test_deferqueue_remove_not_in_queue);
    CU_add_test(pSuiteRasta, "test_deferqueue_contains", test_deferqueue_contains);
    CU_add_test(pSuiteRasta, "test_deferqueue_smallestseqnr", test_deferqueue_smallestseqnr);
    CU_add_test(pSuiteRasta, "test_deferqueue_destroy", test_deferqueue_destroy);
    CU_add_test(pSuiteRasta, "test_deferqueue_isfull", test_deferqueue_isfull);
    CU_add_test(pSuiteRasta, "test_deferqueue_get", test_deferqueue_get);
    CU_add_test(pSuiteRasta, "test_deferqueue_sorted", test_deferqueue_sorted);
    CU_add_test(pSuiteRasta, "test_deferqueue_get_ts", test_deferqueue_get_ts);
    CU_add_test(pSuiteRasta, "test_deferqueue_clear", test_deferqueue_clear);
    CU_add_test(pSuiteRasta, "test_deferqueue_get_ts_doesnt_contain", test_deferqueue_get_ts_doesnt_contain);
    CU_add_test(pSuiteRasta, "test_deferqueue_sorted_across_timestamp_overflow", test_deferqueue_sorted_across_timestamp_overflow);

    // Tests for the FIFO
    CU_add_test(pSuiteRasta, "test_push", test_push);
    CU_add_test(pSuiteRasta, "test_pop", test_pop);

    // Tests for BLAKE2 hashes
    CU_add_test(pSuiteRasta, "testBlake2Hash", testBlake2Hash);

    // Tests for Safety and Retransmission layer
    CU_add_test(pSuiteRasta, "test_sr_retransmit_data_shouldSendFinalHeartbeat", test_sr_retransmit_data_shouldSendFinalHeartbeat);
    CU_add_test(pSuiteRasta, "test_sr_retransmit_data_shouldRetransmitPackage", test_sr_retransmit_data_shouldRetransmitPackage);
    CU_add_test(pSuiteRasta, "test_sr_handle_conreq_shouldInitializeSequenceNumberFromConfig", test_sr_handle_conreq_shouldInitializeSequenceNumberFromConfig);

    CU_add_test(pSuiteRasta, "test_redundancy_channel", test_redundancy_channel);

    // Tests for the conformance with DIN VDE 0831-200
    CU_add_test(pSuiteRasta, "test_conformance_sn_range_overflow", test_conformance_sn_range_overflow);
    CU_add_test(pSuiteRasta, "test_conformance_cs_overflow", test_conformance_cs_overflow);
    CU_add_test(pSuiteRasta, "test_conformance_cts_overflow", test_conformance_cts_overflow);
    CU_add_test(pSuiteRasta, "test_conformance_remove_confirmed_keeps_unconfirmed", test_conformance_remove_confirmed_keeps_unconfirmed);
    CU_add_test(pSuiteRasta, "test_conformance_remove_confirmed_overflow", test_conformance_remove_confirmed_overflow);
    CU_add_test(pSuiteRasta, "test_conformance_hb_in_start_server_sn_not_in_seq", test_conformance_hb_in_start_server_sn_not_in_seq);
    CU_add_test(pSuiteRasta, "test_conformance_hb_in_start_client", test_conformance_hb_in_start_client);
    CU_add_test(pSuiteRasta, "test_conformance_conreq_initializes_csr_and_ctsr", test_conformance_conreq_initializes_csr_and_ctsr);
    CU_add_test(pSuiteRasta, "test_conformance_hb_in_start_sets_ctsr", test_conformance_hb_in_start_sets_ctsr);
    CU_add_test(pSuiteRasta, "test_conformance_retrresp_does_not_set_ctsr", test_conformance_retrresp_does_not_set_ctsr);
    CU_add_test(pSuiteRasta, "test_conformance_connresp_confirms_timestamp", test_conformance_connresp_confirms_timestamp);
    CU_add_test(pSuiteRasta, "test_conformance_ti_is_calculated_from_cts", test_conformance_ti_is_calculated_from_cts);
    CU_add_test(pSuiteRasta, "test_conformance_expired_ti_closes_before_processing", test_conformance_expired_ti_closes_before_processing);
    CU_add_test(pSuiteRasta, "test_conformance_hb_out_of_sequence_in_up", test_conformance_hb_out_of_sequence_in_up);
    CU_add_test(pSuiteRasta, "test_conformance_hb_out_of_sequence_in_retrrun", test_conformance_hb_out_of_sequence_in_retrrun);
    CU_add_test(pSuiteRasta, "test_conformance_data_in_retrrun_is_delivered", test_conformance_data_in_retrrun_is_delivered);
    CU_add_test(pSuiteRasta, "test_conformance_retrdata_in_start", test_conformance_retrdata_in_start);
    CU_add_test(pSuiteRasta, "test_conformance_hb_cts_not_in_seq", test_conformance_hb_cts_not_in_seq);
    CU_add_test(pSuiteRasta, "test_conformance_retrdata_keeps_original_cts", test_conformance_retrdata_keeps_original_cts);
    CU_add_test(pSuiteRasta, "test_conformance_retrreq_in_seq_in_up", test_conformance_retrreq_in_seq_in_up);
    CU_add_test(pSuiteRasta, "test_conformance_retrreq_not_in_seq_in_up", test_conformance_retrreq_not_in_seq_in_up);
    CU_add_test(pSuiteRasta, "test_conformance_retrreq_in_seq_in_retrrun", test_conformance_retrreq_in_seq_in_retrrun);
    CU_add_test(pSuiteRasta, "test_conformance_retrreq_data_not_available", test_conformance_retrreq_data_not_available);
    CU_add_test(pSuiteRasta, "test_conformance_retrreq_in_start", test_conformance_retrreq_in_start);
    CU_add_test(pSuiteRasta, "test_conformance_data_cts_is_taken_at_senddata", test_conformance_data_cts_is_taken_at_senddata);
    CU_add_test(pSuiteRasta, "test_conformance_no_heartbeat_while_data_pending", test_conformance_no_heartbeat_while_data_pending);
    CU_add_test(pSuiteRasta, "test_conformance_retransmission_completed_with_pending_data", test_conformance_retransmission_completed_with_pending_data);
    CU_add_test(pSuiteRasta, "test_conformance_flow_control_nsendmax", test_conformance_flow_control_nsendmax);
    CU_add_test(pSuiteRasta, "test_conformance_flow_control_mwa", test_conformance_flow_control_mwa);
    CU_add_test(pSuiteRasta, "test_conformance_receive_buffer_full", test_conformance_receive_buffer_full);
    CU_add_test(pSuiteRasta, "test_conformance_th_restarted_on_every_message", test_conformance_th_restarted_on_every_message);
    CU_add_test(pSuiteRasta, "test_conformance_server_arms_ti_and_th_on_conreq", test_conformance_server_arms_ti_and_th_on_conreq);
    CU_add_test(pSuiteRasta, "test_conformance_heartbeat_in_start", test_conformance_heartbeat_in_start);
    CU_add_test(pSuiteRasta, "test_conformance_ti_expires_in_start", test_conformance_ti_expires_in_start);
    CU_add_test(pSuiteRasta, "test_conformance_send_data_in_retransmission_states", test_conformance_send_data_in_retransmission_states);
    CU_add_test(pSuiteRasta, "test_conformance_send_data_in_start", test_conformance_send_data_in_start);
    CU_add_test(pSuiteRasta, "test_conformance_connect_when_not_closed", test_conformance_connect_when_not_closed);
    CU_add_test(pSuiteRasta, "test_conformance_corrupt_conreq_is_discarded", test_conformance_corrupt_conreq_is_discarded);
    CU_add_test(pSuiteRasta, "test_conformance_invalid_connresp_is_discarded", test_conformance_invalid_connresp_is_discarded);
    CU_add_test(pSuiteRasta, "test_conformance_error_counters", test_conformance_error_counters);
    CU_add_test(pSuiteRasta, "test_conformance_error_counters_kept_on_close", test_conformance_error_counters_kept_on_close);
    CU_add_test(pSuiteRasta, "test_conformance_discreq_confirms_triggering_message", test_conformance_discreq_confirms_triggering_message);
    CU_add_test(pSuiteRasta, "test_conformance_client_version_check", test_conformance_client_version_check);
    CU_add_test(pSuiteRasta, "test_conformance_redundancy_sequence_overflow", test_conformance_redundancy_sequence_overflow);
    CU_add_test(pSuiteRasta, "test_conformance_redundancy_delivers_in_sequence_with_full_defer_queue", test_conformance_redundancy_delivers_in_sequence_with_full_defer_queue);
    CU_add_test(pSuiteRasta, "test_conformance_wrong_safety_code_is_detected", test_conformance_wrong_safety_code_is_detected);
    CU_add_test(pSuiteRasta, "test_conformance_defer_timeout", test_conformance_defer_timeout);
    CU_add_test(pSuiteRasta, "test_conformance_server_down_state", test_conformance_server_down_state);
    CU_add_test(pSuiteRasta, "test_conformance_little_endian_encoding", test_conformance_little_endian_encoding);
    CU_add_test(pSuiteRasta, "test_conformance_length_field_is_checked", test_conformance_length_field_is_checked);
    CU_add_test(pSuiteRasta, "test_conformance_invalid_payload_structure", test_conformance_invalid_payload_structure);
    CU_add_test(pSuiteRasta, "test_conformance_channel_quality_monitoring", test_conformance_channel_quality_monitoring);
    CU_add_test(pSuiteRasta, "test_conformance_redundancy_diagnostics", test_conformance_redundancy_diagnostics);
    CU_add_test(pSuiteRasta, "test_conformance_notifications", test_conformance_notifications);
    CU_add_test(pSuiteRasta, "test_conformance_services", test_conformance_services);
    CU_add_test(pSuiteRasta, "test_conformance_server_rejects_version", test_conformance_server_rejects_version);
    CU_add_test(pSuiteRasta, "test_conformance_recv_during_retransmission", test_conformance_recv_during_retransmission);
    CU_add_test(pSuiteRasta, "test_conformance_conreq_state_notifications", test_conformance_conreq_state_notifications);
    CU_add_test(pSuiteRasta, "test_conformance_flow_control_after_retrreq", test_conformance_flow_control_after_retrreq);
    CU_add_test(pSuiteRasta, "test_conformance_accept_after_failed_handshakes", test_conformance_accept_after_failed_handshakes);
    CU_add_test(pSuiteRasta, "test_conformance_malformed_pdu_does_not_break_sending", test_conformance_malformed_pdu_does_not_break_sending);
    CU_add_test(pSuiteRasta, "test_conformance_new_connection_discards_old_state", test_conformance_new_connection_discards_old_state);
    CU_add_test(pSuiteRasta, "test_conformance_invalid_payload_is_counted", test_conformance_invalid_payload_is_counted);
    CU_add_test(pSuiteRasta, "test_conformance_unexpected_sender_reaches_sr_layer", test_conformance_unexpected_sender_reaches_sr_layer);
    CU_add_test(pSuiteRasta, "test_conformance_retrresp_removes_confirmed_messages", test_conformance_retrresp_removes_confirmed_messages);
    CU_add_test(pSuiteRasta, "test_conformance_redundancy_close_clears_defer_queue", test_conformance_redundancy_close_clears_defer_queue);

    // Tests for OPAQUE
#ifdef ENABLE_OPAQUE
    CU_add_test(pSuiteRasta, "opaque_wrapper_test", opaque_wrapper_test);
#endif
}

int main() {
    if (CUE_SUCCESS != CU_initialize_registry())
        return CU_get_error();

    cunit_register();

    CU_basic_run_tests();
    int ret = CU_get_number_of_failures();
    CU_cleanup_registry();
    return ret;
}
