/**
 * This module provides functions to calculate the CRC checksum of a bytearray.
 * The CRC options as specified in 6.3.6 can be generated using the functions
 * crc_init_opt_b, crc_init_opt_c, crc_init_opt_d, crc_init_opt_e (defined in config.h)
 *
 * Example:
 *
 *      struct RastaByteArray data;
 *      allocateRastaByteArray(&data, 9);
 *      data.bytes = (unsigned char*)"123456789";
 *
 *      // initialize the options as in 6.3.6 b)
 *      struct crc_options options_b = crc_init_opt_b();
 *
 *      // pre generate the crc table, this is optional but recommended if not called the table will be generated when
 *      // the checksum is calculated, thus making the first computation slower
 *      crc_generate_table(&options_b);
 *
 *      // calculate the checksum
 *      unsigned long res = crc_calculate(&options_b, data);
 *
 *      // res has value 0x0E7C650A now
 */

#pragma once

#include <rasta/config.h>

#include "rastautil.h"

/**
 * generate the crc lookup table for the given @p options
 * @param options the options which the table is generated for
 */
void crc_generate_table(struct crc_options *options);

/**
 * calculates the crc of the given @p data with the given @p options
 * if the crc lookup table has not been generated yet, it will be generated first.
 * @param options the options which are used
 * @param data the data which's checksum is calculated
 * @return the calculated checksum
 */
unsigned long crc_calculate(struct crc_options *options, struct RastaByteArray data);
