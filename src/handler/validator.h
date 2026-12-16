#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* key 4 (big endian) | fork version 4 | genesis_validators_root 32 */
#define DUTY_HEADER       40
#define ATTESTATION_SIZE  128
#define BLOCK_HEADER_SIZE 112

/* First byte after the header of STREAM_BEGIN. */
#define STREAM_AGGREGATE         0
#define STREAM_AGGREGATE_ELECTRA 1
#define STREAM_CONTRIBUTION      2
#define STREAM_AGGREGATE_GLOAS   3

int handler_enable(const uint8_t genesis_root[32]);
int handler_sign_attestation(const uint8_t *data, const uint8_t *share);
int handler_sign_block(const uint8_t *data);
int handler_get_mark(uint32_t key);
int handler_sign_small(uint8_t ins, const uint8_t *data);
int handler_stream_begin(const uint8_t *data, size_t len);
int handler_stream_bits(const uint8_t *data, size_t len);
int handler_stream_end(const uint8_t *data);
int handler_sign_exit(const uint8_t *data);
int handler_set_fee(const uint8_t *data);
int handler_sign_registration(const uint8_t *data);

/* Gloas. beacon_block_root 32 | slot 8 | payload_present 1 | blob_data_available 1 */
#define PAYLOAD_ATTESTATION_SIZE 42
/* roots of the payload and of the execution requests 64 | builder_index 8 | beacon_block_root 32 |
 * parent_beacon_block_root 32 */
#define ENVELOPE_SIZE 136
/* dependent_root 32 | proposal_slot 8 | validator_index 8 | fee recipient 20 | gas limit 8 */
#define PREFERENCES_SIZE 76
/* withdrawal_credentials 32 | amount 8, in Gwei */
#define DEPOSIT_SIZE 40
int handler_sign_payload_attestation(const uint8_t *data);
int handler_sign_deposit(const uint8_t *data);
int handler_sign_envelope(const uint8_t *data);
int handler_sign_preferences(const uint8_t *data);

/* slot 1 | share 1 | group key 48 | source 8 | target 8 | block slot 8 | flags 1 | sender key 65 | nonce 12 | share 32 | tag 16 */
#define IMPORT_HEADER 75
#define IMPORT_SIZE   (IMPORT_HEADER + 65 + 12 + 32 + 16)

int handler_get_pk(uint32_t key);
int handler_get_import_key(void);
int handler_import_share(const uint8_t *data);

/* key 4 (big endian) | validator key 48 | genesis_validators_root 32 | flags 1 | source 8 | target 8 | block slot 8 | tag 32 */
#define RECORD_BODY 109
#define RECORD_SIZE (RECORD_BODY + 32)

/* What a key may be started from: flags 1 | source 8 | target 8 | block slot 8, little endian,
 * then the genesis_validators_root 32 of the network the floor was read on. */
#define FLOOR_SIZE 57
int handler_start_key(const uint8_t *d, size_t len);
int handler_export_record(uint32_t key);
int handler_import_record(const uint8_t *data);
/* Derived keys started on this install have lost their states to a cut write. */
bool keys_need_records(void);

#ifdef TEST_BUILD
int handler_import_mark(const uint8_t *data);
int handler_reset(void);
int handler_test_sign_envelope(const uint8_t *data);
int handler_test_sign_deposit(const uint8_t *data);
#endif
