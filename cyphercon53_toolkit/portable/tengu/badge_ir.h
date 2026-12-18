/* badge_ir.h - a byte-level IR link for badge programs (loadable ELF apps), next to badge.h.
 *
 * NOT PART OF THE STOCK FIRMWARE. These four functions exist only on a badge whose firmware carries the change
 * in firmware-patch/ (it adds them to the table in rs/src/elf/api.rs). See "Is it there?" below.
 *
 * The link is a UART on infrared:
 *
 *     3000 baud, 8 data bits, no parity, 1 stop bit, least significant bit first,
 *     on a 38 kHz carrier, carrier ON = logic 0 (start bit and 0 bits), no carrier = idle.
 *
 * That is the physical layer of the Cyphercon 5.3 (2022) badge and vending machine. The output of a
 * demodulating receiver (the badge's TSOP38238) is then an ordinary idle-high UART line, so received bytes
 * come from a UART; transmitted bytes are turned into carrier bursts.
 *
 * Nothing is sent unless a program calls badge_ir_send. The link is half duplex in practice: the receiver
 * sees the badge's own LEDs, so expect to read back what you send (not guaranteed: it depends on reflection).
 *
 * Is it there?
 *   The loader resolves every undefined symbol when it loads a program (sdk/README.md: an unknown symbol
 *   makes loading fail with "unknown symbol (-88)"). A program that calls these functions therefore does
 *   not start on stock firmware: the Files app shows that message and the serial log names the symbol.
 *   There is no way to start and then find out. Once a program is running the API is present, and
 *   badge_ir_version() tells which revision.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Revision of this API that the header describes. */
#define BADGE_IR_API_VERSION 1

/* Line parameters, for reference. */
#define BADGE_IR_BAUD 3000
#define BADGE_IR_CARRIER_HZ 38000

/* Most bytes one badge_ir_send call takes (1.7 s on the air). */
#define BADGE_IR_MAX_SEND 512

/* Returned by badge_ir_send and badge_ir_recv when the link cannot be used. */
#define BADGE_IR_ERROR (-1)

/* Revision of the API in the running firmware (BADGE_IR_API_VERSION of the firmware's build). Never fails
 * and touches no hardware. */
int badge_ir_version(void);

/* Transmits len bytes (1..BADGE_IR_MAX_SEND) and returns when the last bit has left: len * 10 / 3 ms.
 * Returns len, or BADGE_IR_ERROR if data is NULL, len is out of range or the link is unavailable.
 * The bytes go out back to back as one burst train; nothing is added or retried. */
int badge_ir_send(const uint8_t *data, size_t len);

/* Receives bytes. Waits up to timeout_ms for the first byte (0 = do not wait), then returns at once with
 * that byte and any others already received, at most cap. Returns the number of bytes stored in buf
 * (0 = nothing arrived in time) or BADGE_IR_ERROR. Bytes that arrive between calls are kept in a
 * 1024-byte buffer; when it is full, bytes are lost. The wait is counted in RTOS ticks (10 ms each). */
int badge_ir_recv(uint8_t *buf, size_t cap, uint32_t timeout_ms);

/* Discards every byte received so far. */
void badge_ir_flush(void);

#ifdef __cplusplus
}
#endif
