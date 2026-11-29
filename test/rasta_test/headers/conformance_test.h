#pragma once

// Tests for the conformance with DIN VDE 0831-200:2026-08
void test_conformance_sn_range_overflow();
void test_conformance_cs_overflow();
void test_conformance_cts_overflow();
void test_conformance_remove_confirmed_keeps_unconfirmed();
void test_conformance_remove_confirmed_overflow();
void test_conformance_hb_in_start_server_sn_not_in_seq();
void test_conformance_hb_in_start_client();
void test_conformance_conreq_initializes_csr_and_ctsr();
void test_conformance_hb_in_start_sets_ctsr();
void test_conformance_retrresp_does_not_set_ctsr();
void test_conformance_connresp_confirms_timestamp();
void test_conformance_ti_is_calculated_from_cts();
void test_conformance_expired_ti_closes_before_processing();
void test_conformance_hb_out_of_sequence_in_up();
void test_conformance_hb_out_of_sequence_in_retrrun();
void test_conformance_data_in_retrrun_is_delivered();
void test_conformance_retrdata_in_start();
void test_conformance_hb_cts_not_in_seq();
void test_conformance_retrdata_keeps_original_cts();
void test_conformance_retrreq_in_seq_in_up();
void test_conformance_retrreq_not_in_seq_in_up();
void test_conformance_retrreq_in_seq_in_retrrun();
void test_conformance_retrreq_data_not_available();
void test_conformance_retrreq_in_start();
void test_conformance_data_cts_is_taken_at_senddata();
