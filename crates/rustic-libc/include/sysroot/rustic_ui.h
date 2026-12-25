/* SPDX-License-Identifier: Apache-2.0 */
/* RusticOS Ring-3 capability-scoped UI, Audio, and VFS helpers for freestanding C11 apps
 * compiled against the `rustic-libc` v3 sysroot (`<stdio.h>`, `<stdlib.h>`, `<math.h>`). */

#ifndef _RUSTIC_UI_H
#define _RUSTIC_UI_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RUSTIC_UI_EVENT_NONE 0
#define RUSTIC_UI_EVENT_CLICK 1
#define RUSTIC_UI_EVENT_CLOSE 2
#define RUSTIC_UI_EVENT_KEY 3

struct rustic_ui_button {
    uint32_t id;
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
    const char *name;
    const char *text;
};

int64_t rustic_ui_open(
    const char *title,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    uint32_t scale
);
int32_t rustic_ui_set_buttons(
    uint64_t win_id,
    const char *title,
    uint32_t client_w,
    uint32_t client_h,
    const struct rustic_ui_button *buttons,
    size_t count
);
int32_t rustic_ui_present_rgba(
    uint64_t win_id,
    const uint8_t *rgba,
    uint32_t w,
    uint32_t h,
    uint32_t scale
);
int32_t rustic_ui_poll_event(uint64_t win_id, char *out_arg, size_t arg_cap);
int32_t rustic_ui_poll_event_ex(
    uint64_t win_id,
    uint32_t *out_node_id,
    char *out_arg,
    size_t arg_cap
);
int32_t rustic_ui_close(uint64_t win_id);
void rustic_sleep_ticks(uint64_t ticks);
ssize_t rustic_vfs_write(const char *path, const void *data, size_t len);

int32_t rustic_audio_tone(uint32_t freq_hz, uint32_t duration_ms);
int32_t rustic_audio_pcm_write(const uint8_t *pcm_ptr, size_t byte_len);
int32_t rustic_audio_pcm_write_ch(
    uint32_t channel,
    const uint8_t *pcm_ptr,
    size_t byte_len,
    int32_t flush
);

ssize_t rustic_js_claim_job(uint64_t job_id, char *out_buf, size_t cap);
int32_t rustic_js_complete_job(uint64_t job_id, const char *result_json, size_t len);

#ifdef __cplusplus
}
#endif

#endif
