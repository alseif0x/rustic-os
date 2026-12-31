/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Linux ALSA + deterministic test-sink audio bridge (`audio_bridge.c`, M99).
 *
 * Bridges host `DD-CTRL v1` binary audio operations (`AUDIO_LIST`, `AUDIO_PCM_TX`,
 * `AUDIO_SET_VOL`, `AUDIO_CAPTURE`) onto either:
 *   1. An explicit output file (`RUSTIC_DD_AUDIO_OUT`) for deterministic host/PTY E2E tests, or
 *   2. Real Linux ALSA PCM character devices (`/dev/snd/pcmC*D*p` playback and
 *      `/dev/snd/pcmC*D*c` capture) using direct `<sound/asound.h>` kernel ioctls
 *      with zero shared-library dependencies, plus a bounded 16 KiB FIFO loopback ring.
 */
#include "protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sound/asound.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static uint16_t aud_read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t aud_read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

static void aud_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void aud_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void aud_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void aud_ring_clear(audio_bridge_t *aud) {
    aud->ring_read_pos = 0u;
    aud->ring_len = 0u;
}

static void aud_ring_push(audio_bridge_t *aud, const uint8_t *data, size_t len) {
    if (!aud || !data || len == 0u) {
        return;
    }
    const size_t cap = DD_AUDIO_RING_BYTES;
    const uint8_t *src = data;
    size_t n = len;
    if (n >= cap) {
        aud->ring_read_pos = 0u;
        aud->ring_len = 0u;
        src = data + (len - cap);
        n = cap;
    } else if (aud->ring_len + n > cap) {
        size_t overflow = (aud->ring_len + n) - cap;
        aud->ring_read_pos = (aud->ring_read_pos + overflow) % cap;
        aud->ring_len -= overflow;
    }
    size_t write_pos = (aud->ring_read_pos + aud->ring_len) % cap;
    size_t first = cap - write_pos;
    if (first > n) {
        first = n;
    }
    memcpy(aud->ring + write_pos, src, first);
    if (n > first) {
        memcpy(aud->ring, src + first, n - first);
    }
    aud->ring_len += n;
}

static size_t aud_ring_pop(audio_bridge_t *aud, uint8_t *dst, size_t want) {
    if (!aud || !dst || want == 0u || aud->ring_len == 0u) {
        return 0u;
    }
    const size_t cap = DD_AUDIO_RING_BYTES;
    size_t take = aud->ring_len < want ? aud->ring_len : want;
    size_t first = cap - aud->ring_read_pos;
    if (first > take) {
        first = take;
    }
    memcpy(dst, aud->ring + aud->ring_read_pos, first);
    if (take > first) {
        memcpy(dst + first, aud->ring, take - first);
    }
    aud->ring_read_pos = (aud->ring_read_pos + take) % cap;
    aud->ring_len -= take;
    return take;
}

static uint8_t aud_capture_flags(const audio_bridge_t *aud) {
    uint8_t flags = 0u;
    if (aud->hw_capture_present) {
        flags |= DD_AUDIO_CAP_FLAG_HW_PRESENT;
    }
    if (aud->capturing) {
        flags |= DD_AUDIO_CAP_FLAG_CAPTURING;
    }
    if (aud->loopback) {
        flags |= DD_AUDIO_CAP_FLAG_LOOPBACK;
    }
    return flags;
}

static void scale_s16le_pcm(const uint8_t *src, size_t len, uint8_t vol_pct, uint8_t *dst) {
    int32_t vol = (int32_t)(vol_pct > 100u ? 100u : vol_pct);
    size_t even_len = len & ~(size_t)1u;
    for (size_t i = 0u; i < even_len; i += 2u) {
        uint16_t raw_u = (uint16_t)((uint16_t)src[i] | ((uint16_t)src[i + 1u] << 8u));
        int16_t sample = (int16_t)raw_u;
        int32_t scaled = ((int32_t)sample * vol) / 100;
        if (scaled < -32768) {
            scaled = -32768;
        } else if (scaled > 32767) {
            scaled = 32767;
        }
        uint16_t out_u = (uint16_t)(int16_t)scaled;
        dst[i] = (uint8_t)(out_u & 0xFFu);
        dst[i + 1u] = (uint8_t)((out_u >> 8u) & 0xFFu);
    }
    if (even_len < len) {
        dst[even_len] = 0u;
    }
}

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (w == 0) {
            return false;
        }
        sent += (size_t)w;
    }
    return true;
}

static void alsa_mask_set(struct snd_pcm_hw_params *p, int param, unsigned int bit) {
    struct snd_mask *m = &p->masks[param - SNDRV_PCM_HW_PARAM_FIRST_MASK];
    memset(m, 0, sizeof(*m));
    if (bit < SNDRV_MASK_MAX) {
        m->bits[bit >> 5u] |= (1u << (bit & 31u));
    }
}

static void alsa_interval_set_exact(struct snd_pcm_hw_params *p, int param, unsigned int val) {
    struct snd_interval *iv = &p->intervals[param - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
    iv->min = val;
    iv->max = val;
    iv->openmin = 0u;
    iv->openmax = 0u;
    iv->integer = 1u;
    iv->empty = 0u;
}

static void alsa_hw_params_any(struct snd_pcm_hw_params *p) {
    memset(p, 0, sizeof(*p));
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_MASK; i <= SNDRV_PCM_HW_PARAM_LAST_MASK; i++) {
        memset(&p->masks[i - SNDRV_PCM_HW_PARAM_FIRST_MASK], 0xFF, sizeof(struct snd_mask));
    }
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_INTERVAL; i <= SNDRV_PCM_HW_PARAM_LAST_INTERVAL; i++) {
        struct snd_interval *iv = &p->intervals[i - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
        iv->min = 0u;
        iv->max = UINT_MAX;
        iv->integer = 0u;
    }
    p->rmask = ~0u;
}

static bool alsa_configure_pcm_fmt(int fd,
                                   uint32_t rate,
                                   uint8_t channels,
                                   unsigned int fmt_bit) {
    if (fd < 0) {
        return false;
    }
    struct snd_pcm_hw_params hw;
    alsa_hw_params_any(&hw);
    alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_ACCESS, (unsigned int)SNDRV_PCM_ACCESS_RW_INTERLEAVED);
    alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_FORMAT, fmt_bit);
    alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_SUBFORMAT, (unsigned int)SNDRV_PCM_SUBFORMAT_STD);
    alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_CHANNELS, (unsigned int)channels);
    alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_RATE, (unsigned int)rate);
    alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, 1024u);
    alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_PERIODS, 4u);

    if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw) < 0) {
        /* Retry without rigid period constraints in case hardware prefers its own period size. */
        alsa_hw_params_any(&hw);
        alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_ACCESS, (unsigned int)SNDRV_PCM_ACCESS_RW_INTERLEAVED);
        alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_FORMAT, fmt_bit);
        alsa_mask_set(&hw, SNDRV_PCM_HW_PARAM_SUBFORMAT, (unsigned int)SNDRV_PCM_SUBFORMAT_STD);
        alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_CHANNELS, (unsigned int)channels);
        alsa_interval_set_exact(&hw, SNDRV_PCM_HW_PARAM_RATE, (unsigned int)rate);
        if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw) < 0) {
            return false;
        }
    }

    struct snd_pcm_sw_params sw;
    memset(&sw, 0, sizeof(sw));
    sw.tstamp_mode = SNDRV_PCM_TSTAMP_NONE;
    sw.period_step = 1u;
    sw.avail_min = 256u;
    sw.start_threshold = 256u;
    sw.stop_threshold = 4096u;
    sw.boundary = 0x40000000ul;
    (void)ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw);

    return ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0;
}

static bool alsa_configure_pcm(int fd, uint32_t rate, uint8_t channels) {
    return alsa_configure_pcm_fmt(fd, rate, channels, (unsigned int)SNDRV_PCM_FORMAT_S16_LE);
}

static bool alsa_configure_capture(audio_bridge_t *aud) {
    if (!aud || aud->capture_fd < 0) {
        return false;
    }
    static const struct {
        uint32_t rate;
        uint8_t ch;
        unsigned int fmt;
        bool s32;
    } profiles[] = {
        { 48000u, 2u, (unsigned int)SNDRV_PCM_FORMAT_S16_LE, false },
        { 48000u, 2u, (unsigned int)SNDRV_PCM_FORMAT_S32_LE, true  },
        { 48000u, 4u, (unsigned int)SNDRV_PCM_FORMAT_S32_LE, true  },
        { 48000u, 4u, (unsigned int)SNDRV_PCM_FORMAT_S16_LE, false },
        { 48000u, 1u, (unsigned int)SNDRV_PCM_FORMAT_S16_LE, false },
        { 16000u, 2u, (unsigned int)SNDRV_PCM_FORMAT_S16_LE, false },
    };
    for (size_t i = 0u; i < sizeof(profiles) / sizeof(profiles[0]); i++) {
        if (alsa_configure_pcm_fmt(aud->capture_fd, profiles[i].rate, profiles[i].ch, profiles[i].fmt)) {
            aud->alsa_cap_prepared = true;
            aud->alsa_cap_rate = profiles[i].rate;
            aud->alsa_cap_channels = profiles[i].ch;
            aud->alsa_cap_s32 = profiles[i].s32;
            return true;
        }
    }
    return false;
}

static bool alsa_write_frames(audio_bridge_t *aud,
                              const uint8_t *pcm,
                              size_t frames,
                              uint32_t rate,
                              uint8_t channels) {
    if (aud->playback_fd < 0) {
        return false;
    }
    if (!aud->alsa_play_prepared || aud->alsa_rate != rate || aud->alsa_channels != channels) {
        if (!alsa_configure_pcm(aud->playback_fd, rate, channels)) {
            return false;
        }
        aud->alsa_play_prepared = true;
        aud->alsa_rate = rate;
        aud->alsa_channels = channels;
    }
    struct snd_xferi xfer;
    memset(&xfer, 0, sizeof(xfer));
    xfer.buf = (void *)(uintptr_t)pcm;
    xfer.frames = (snd_pcm_uframes_t)frames;
    if (ioctl(aud->playback_fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer) < 0) {
        if (errno == EPIPE || errno == ESTRPIPE) {
            if (ioctl(aud->playback_fd, SNDRV_PCM_IOCTL_PREPARE) == 0) {
                memset(&xfer, 0, sizeof(xfer));
                xfer.buf = (void *)(uintptr_t)pcm;
                xfer.frames = (snd_pcm_uframes_t)frames;
                return ioctl(aud->playback_fd, SNDRV_PCM_IOCTL_WRITEI_FRAMES, &xfer) == 0;
            }
        }
        return false;
    }
    return true;
}

static void alsa_poll_capture_to_ring(audio_bridge_t *aud, size_t max_bytes) {
    if (!aud->is_alsa_capture || aud->capture_fd < 0) {
        return;
    }
    if (!aud->alsa_cap_prepared) {
        if (!alsa_configure_capture(aud)) {
            return;
        }
    }
    size_t ch = aud->alsa_cap_channels > 0u ? (size_t)aud->alsa_cap_channels : 2u;
    size_t sample_bytes = aud->alsa_cap_s32 ? 4u : 2u;
    size_t in_frame_bytes = ch * sample_bytes;
    uint8_t raw_tmp[DD_AUDIO_MAX_PCM_BYTES];
    uint8_t out_tmp[DD_AUDIO_MAX_PCM_BYTES];
    size_t want_out_frames = (max_bytes < sizeof(out_tmp) ? max_bytes : sizeof(out_tmp)) / 4u;
    size_t max_in_frames = sizeof(raw_tmp) / in_frame_bytes;
    size_t want_frames = want_out_frames < max_in_frames ? want_out_frames : max_in_frames;
    if (want_frames == 0u) {
        return;
    }
    struct snd_xferi xfer;
    memset(&xfer, 0, sizeof(xfer));
    xfer.buf = raw_tmp;
    xfer.frames = (snd_pcm_uframes_t)want_frames;
    if (ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_READI_FRAMES, &xfer) == 0 && xfer.result > 0) {
        size_t got_frames = (size_t)xfer.result;
        if (got_frames > want_frames) {
            got_frames = want_frames;
        }
        if (!aud->alsa_cap_s32 && ch == 2u) {
            size_t got_bytes = got_frames * 4u;
            aud_ring_push(aud, raw_tmp, got_bytes);
            aud->frames_captured += (uint64_t)got_frames;
        } else {
            for (size_t f = 0u; f < got_frames; f++) {
                const uint8_t *fp = raw_tmp + f * in_frame_bytes;
                int16_t l = 0, r = 0;
                if (aud->alsa_cap_s32) {
                    int32_t l32 = (int32_t)aud_read_u32_le(fp);
                    int32_t r32 = (ch >= 2u) ? (int32_t)aud_read_u32_le(fp + 4u) : l32;
                    l = (int16_t)(l32 >> 16);
                    r = (int16_t)(r32 >> 16);
                } else {
                    l = (int16_t)aud_read_u16_le(fp);
                    r = (ch >= 2u) ? (int16_t)aud_read_u16_le(fp + 2u) : l;
                }
                aud_write_u16_le(out_tmp + f * 4u, (uint16_t)l);
                aud_write_u16_le(out_tmp + f * 4u + 2u, (uint16_t)r);
            }
            aud_ring_push(aud, out_tmp, got_frames * 4u);
            aud->frames_captured += (uint64_t)got_frames;
        }
    } else if (errno == EPIPE || errno == ESTRPIPE) {
        (void)ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_PREPARE);
    }
}

static int cmp_pcm_names(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static bool is_pcm_node_name(const char *name, char dir_suffix) {
    if (!name || strncmp(name, "pcmC", 4) != 0) {
        return false;
    }
    size_t len = strlen(name);
    if (len < 8u || name[len - 1u] != dir_suffix) {
        return false;
    }
    return isdigit((unsigned char)name[4]) != 0;
}

static bool card_is_virtio_snd(const sys_paths_t *paths, unsigned int card_num) {
    if (!paths || !paths->sys_root) {
        return false;
    }
    char link_path[PATH_MAX];
    char target[PATH_MAX];
    int n = snprintf(link_path, sizeof(link_path),
                     "%s/class/sound/card%u/device/driver", paths->sys_root, card_num);
    if (n <= 0 || (size_t)n >= sizeof(link_path)) {
        return false;
    }
    ssize_t r = readlink(link_path, target, sizeof(target) - 1u);
    if (r <= 0) {
        return false;
    }
    target[r] = '\0';
    return strstr(target, "virtio_snd") != NULL || strstr(target, "virtio-snd") != NULL;
}

static bool pcm_node_matches_tag(const sys_paths_t *paths,
                                 const char *pcm_name,
                                 const char *needle1,
                                 const char *needle2,
                                 const char *needle3) {
    if (!paths || !paths->proc_root || !pcm_name || strncmp(pcm_name, "pcmC", 4) != 0) {
        return false;
    }
    const char *dptr = strchr(pcm_name + 4, 'D');
    if (!dptr) {
        return false;
    }
    unsigned long card = strtoul(pcm_name + 4, NULL, 10);
    unsigned long dev = strtoul(dptr + 1, NULL, 10);
    char tag[16];
    (void)snprintf(tag, sizeof(tag), "%02lu-%02lu:", card, dev);

    char pcm_path[PATH_MAX];
    int n = snprintf(pcm_path, sizeof(pcm_path), "%s/asound/pcm", paths->proc_root);
    if (n <= 0 || (size_t)n >= sizeof(pcm_path)) {
        return false;
    }
    int fd = open(pcm_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[4096];
    ssize_t r = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (r <= 0) {
        return false;
    }
    buf[r] = '\0';
    const char *hit = strstr(buf, tag);
    if (!hit) {
        return false;
    }
    const char *nl = strchr(hit, '\n');
    size_t llen = nl ? (size_t)(nl - hit) : strlen(hit);
    char line[256];
    if (llen >= sizeof(line)) {
        llen = sizeof(line) - 1u;
    }
    memcpy(line, hit, llen);
    line[llen] = '\0';
    return (needle1 && strstr(line, needle1) != NULL) ||
           (needle2 && strstr(line, needle2) != NULL) ||
           (needle3 && strstr(line, needle3) != NULL);
}

static bool pcm_node_looks_hdmi(const sys_paths_t *paths, const char *pcm_name) {
    return pcm_node_matches_tag(paths, pcm_name, "HDMI", "hdmi", "DisplayPort");
}

static bool pcm_node_looks_dmic(const sys_paths_t *paths, const char *pcm_name) {
    return pcm_node_matches_tag(paths, pcm_name, "DMIC", "dmic", "Digital Mic");
}

static bool scan_alsa_devices(audio_bridge_t *aud) {
    bool opened_new = false;
    const char *dev_root = aud->paths.dev_root ? aud->paths.dev_root : "/dev";
    char snd_dir[PATH_MAX];
    int n = snprintf(snd_dir, sizeof(snd_dir), "%s/snd", dev_root);
    if (n > 0 && (size_t)n < sizeof(snd_dir)) {
        DIR *d = opendir(snd_dir);
        if (d) {
            char play_names[32][64];
            char cap_names[32][64];
            size_t n_play = 0u, n_cap = 0u;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (is_pcm_node_name(ent->d_name, 'p') && n_play < 32u) {
                    unsigned int card_num = (unsigned int)strtoul(ent->d_name + 4, NULL, 10);
                    if (!card_is_virtio_snd(&aud->paths, card_num)) {
                        aud_copy_str(play_names[n_play++], sizeof(play_names[0]), ent->d_name);
                    }
                } else if (is_pcm_node_name(ent->d_name, 'c') && n_cap < 32u) {
                    unsigned int card_num = (unsigned int)strtoul(ent->d_name + 4, NULL, 10);
                    if (!card_is_virtio_snd(&aud->paths, card_num)) {
                        aud_copy_str(cap_names[n_cap++], sizeof(cap_names[0]), ent->d_name);
                    }
                }
            }
            closedir(d);

            if (aud->playback_fd < 0 && n_play > 0u) {
                char *ptrs[32];
                for (size_t i = 0u; i < n_play; i++) {
                    ptrs[i] = play_names[i];
                }
                qsort(ptrs, n_play, sizeof(ptrs[0]), cmp_pcm_names);
                /* Pass 0: prefer non-HDMI speaker/analog output; Pass 1: fallback to any node. */
                for (int pass = 0; pass < 2 && aud->playback_fd < 0; pass++) {
                    for (size_t i = 0u; i < n_play; i++) {
                        bool is_hdmi = pcm_node_looks_hdmi(&aud->paths, ptrs[i]);
                        if ((pass == 0 && is_hdmi) || (pass == 1 && !is_hdmi)) {
                            continue;
                        }
                        char cand[256];
                        int pn = snprintf(cand, sizeof(cand), "%.180s/%.60s", snd_dir, ptrs[i]);
                        if (pn <= 0 || (size_t)pn >= sizeof(cand)) {
                            continue;
                        }
                        int fd = open(cand, O_RDWR | O_NONBLOCK | O_CLOEXEC);
                        if (fd >= 0) {
                            aud_copy_str(aud->playback_dev, sizeof(aud->playback_dev), cand);
                            aud->playback_fd = fd;
                            aud->is_alsa_playback = true;
                            aud->has_audio = true;
                            opened_new = true;
                            break;
                        }
                    }
                }
            }
            if (aud->capture_fd < 0 && n_cap > 0u) {
                char *ptrs[32];
                for (size_t i = 0u; i < n_cap; i++) {
                    ptrs[i] = cap_names[i];
                }
                qsort(ptrs, n_cap, sizeof(ptrs[0]), cmp_pcm_names);
                /* Pass 0: prefer built-in laptop DMIC when exposed by SOF; Pass 1: any capture node. */
                for (int pass = 0; pass < 2 && aud->capture_fd < 0; pass++) {
                    for (size_t i = 0u; i < n_cap; i++) {
                        bool is_dmic = pcm_node_looks_dmic(&aud->paths, ptrs[i]);
                        if ((pass == 0 && !is_dmic) || (pass == 1 && is_dmic)) {
                            continue;
                        }
                        char cand[256];
                        int pn = snprintf(cand, sizeof(cand), "%.180s/%.60s", snd_dir, ptrs[i]);
                        if (pn <= 0 || (size_t)pn >= sizeof(cand)) {
                            continue;
                        }
                        int fd = open(cand, O_RDWR | O_NONBLOCK | O_CLOEXEC);
                        if (fd >= 0) {
                            aud_copy_str(aud->capture_dev, sizeof(aud->capture_dev), cand);
                            aud->capture_fd = fd;
                            aud->is_alsa_capture = true;
                            aud->hw_capture_present = true;
                            aud->has_audio = true;
                            opened_new = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    char list_buf[1024];
    int sys_cnt = 0;
    (void)sys_list_audio(&aud->paths, list_buf, sizeof(list_buf), &sys_cnt);
    if (sys_cnt > 0) {
        aud->has_audio = true;
    }

    if (!aud->has_audio && aud->paths.proc_root) {
        char cards_path[PATH_MAX];
        n = snprintf(cards_path, sizeof(cards_path), "%s/asound/cards", aud->paths.proc_root);
        if (n > 0 && (size_t)n < sizeof(cards_path)) {
            int fd = open(cards_path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                char buf[256];
                ssize_t r = read(fd, buf, sizeof(buf) - 1u);
                close(fd);
                if (r > 0) {
                    buf[r] = '\0';
                    if (strstr(buf, "no soundcards") == NULL && strchr(buf, '[') != NULL) {
                        aud->has_audio = true;
                    }
                }
            }
        }
    }
    return opened_new;
}

bool audio_bridge_refresh(audio_bridge_t *aud) {
    if (!aud || aud->out_file[0] != '\0') {
        return false;
    }
    if (aud->playback_fd >= 0 && aud->capture_fd >= 0) {
        return false;
    }
    return scan_alsa_devices(aud);
}

size_t audio_bridge_format_ready_log(const audio_bridge_t *aud, char *out, size_t cap) {
    if (!aud || !out || cap == 0u) {
        return 0u;
    }
    int n = snprintf(out, cap, "RUSTIC-DD:AUDIO-READY play=%s cap=%s hw_cap=%d\n",
                     aud->playback_dev[0] ? aud->playback_dev : "none",
                     aud->capture_dev[0] ? aud->capture_dev : "none",
                     aud->hw_capture_present ? 1 : 0);
    if (n <= 0) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n >= cap ? (cap - 1u) : (size_t)n;
}

void audio_bridge_init_with_file(audio_bridge_t *aud,
                                 const sys_paths_t *paths,
                                 const char *out_file) {
    if (!aud) {
        return;
    }
    memset(aud, 0, sizeof(*aud));
    aud->playback_fd = -1;
    aud->capture_fd = -1;
    aud->volume_pct = DD_AUDIO_DEFAULT_VOL_PCT;
    if (paths) {
        aud->paths = *paths;
    } else {
        sys_paths_default(&aud->paths);
    }

    if (out_file && out_file[0] != '\0') {
        aud_copy_str(aud->out_file, sizeof(aud->out_file), out_file);
        aud_copy_str(aud->playback_dev, sizeof(aud->playback_dev), out_file);
        int fd = open(out_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            aud->playback_fd = fd;
            aud->is_alsa_playback = false;
            aud->has_audio = true;
        }
    } else {
        scan_alsa_devices(aud);
    }
}

void audio_bridge_init(audio_bridge_t *aud, const sys_paths_t *paths) {
    const char *env_out = getenv("RUSTIC_DD_AUDIO_OUT");
    audio_bridge_init_with_file(aud, paths, env_out);
}

void audio_bridge_close(audio_bridge_t *aud) {
    if (!aud) {
        return;
    }
    if (aud->playback_fd >= 0) {
        close(aud->playback_fd);
        aud->playback_fd = -1;
    }
    if (aud->capture_fd >= 0) {
        close(aud->capture_fd);
        aud->capture_fd = -1;
    }
    aud->alsa_play_prepared = false;
    aud->alsa_cap_prepared = false;
    aud->capturing = false;
    aud->loopback = false;
    aud_ring_clear(aud);
}

size_t audio_bridge_list(audio_bridge_t *aud, char *out, size_t cap, int *count_out) {
    if (count_out) {
        *count_out = 0;
    }
    if (!aud || !out || cap == 0u) {
        return 0u;
    }
    out[0] = '\0';

    if (aud->out_file[0] != '\0' && aud->playback_fd >= 0) {
        int n = snprintf(out, cap, "card0\tRustic-DD-Audio-Out\tfile-sink\n");
        if (n <= 0) {
            out[0] = '\0';
            return 0u;
        }
        if (count_out) {
            *count_out = 1;
        }
        return (size_t)n >= cap ? (cap - 1u) : (size_t)n;
    }

    char raw[DD_CTRL_MAX_PAYLOAD + 1u];
    int raw_cnt = 0;
    size_t raw_len = sys_list_audio(&aud->paths, raw, sizeof(raw), &raw_cnt);
    if (raw_len == 0u) {
        return 0u;
    }

    /* Filter out virtual `virtio_snd` cards so only real passthrough audio hardware is exported. */
    size_t pos = 0u;
    int kept = 0;
    const char *cur = raw;
    while (*cur != '\0') {
        const char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur + 1) : strlen(cur);
        char line[384];
        size_t copy_n = llen < sizeof(line) - 1u ? llen : (sizeof(line) - 1u);
        memcpy(line, cur, copy_n);
        line[copy_n] = '\0';
        if (strstr(line, "\tvirtio_snd") == NULL && strstr(line, "\tvirtio-snd") == NULL) {
            if (pos + copy_n < cap) {
                memcpy(out + pos, line, copy_n);
                pos += copy_n;
                out[pos] = '\0';
                kept++;
            }
        }
        if (!nl) {
            break;
        }
        cur = nl + 1;
    }
    if (count_out) {
        *count_out = kept;
    }
    return pos;
}

static size_t write_pcm_tx_resp(uint8_t *resp, size_t cap, uint8_t status, uint32_t frames) {
    if (!resp || cap < DD_AUDIO_PCM_TX_RESP_LEN) {
        return 0u;
    }
    resp[0] = status;
    resp[1] = 0u;
    resp[2] = 0u;
    resp[3] = 0u;
    aud_write_u32_le(resp + 4u, frames);
    return DD_AUDIO_PCM_TX_RESP_LEN;
}

size_t audio_bridge_handle_pcm_tx(audio_bridge_t *aud,
                                  const uint8_t *req,
                                  size_t req_len,
                                  uint8_t *resp,
                                  size_t resp_cap) {
    if (!aud || !req || req_len < DD_AUDIO_PCM_TX_HDR_LEN) {
        return write_pcm_tx_resp(resp, resp_cap, DD_AUDIO_STATUS_INVALID, 0u);
    }
    uint8_t stream_id = req[0];
    uint8_t volume_pct = req[1];
    uint8_t channels = req[2];
    uint32_t sample_rate = aud_read_u32_le(req + 4u);
    (void)stream_id;

    size_t pcm_len = req_len - DD_AUDIO_PCM_TX_HDR_LEN;
    if (volume_pct > 100u ||
        (channels != 1u && channels != 2u) ||
        sample_rate < 8000u || sample_rate > 192000u ||
        pcm_len == 0u ||
        pcm_len > DD_AUDIO_MAX_PCM_BYTES ||
        (pcm_len % ((size_t)channels * 2u)) != 0u) {
        return write_pcm_tx_resp(resp, resp_cap, DD_AUDIO_STATUS_INVALID, 0u);
    }

    aud->volume_pct = volume_pct;
    uint8_t scaled[DD_AUDIO_MAX_PCM_BYTES];
    scale_s16le_pcm(req + DD_AUDIO_PCM_TX_HDR_LEN, pcm_len, volume_pct, scaled);
    size_t frames = pcm_len / ((size_t)channels * 2u);

    if (aud->capturing && aud->loopback) {
        aud_ring_push(aud, scaled, pcm_len);
        aud->frames_captured += (uint64_t)frames;
    }

    if (aud->playback_fd >= 0) {
        bool ok = aud->is_alsa_playback
            ? alsa_write_frames(aud, scaled, frames, sample_rate, channels)
            : write_all_fd(aud->playback_fd, scaled, pcm_len);
        if (!ok) {
            return write_pcm_tx_resp(resp, resp_cap, DD_AUDIO_STATUS_IO, 0u);
        }
    } else if (!aud->has_audio && !(aud->capturing && aud->loopback)) {
        return write_pcm_tx_resp(resp, resp_cap, DD_AUDIO_STATUS_UNSUPPORTED, 0u);
    }

    aud->frames_written += (uint64_t)frames;
    return write_pcm_tx_resp(resp, resp_cap, DD_AUDIO_STATUS_OK, (uint32_t)frames);
}

size_t audio_bridge_handle_set_vol(audio_bridge_t *aud,
                                   const uint8_t *req,
                                   size_t req_len,
                                   uint8_t *resp,
                                   size_t resp_cap) {
    if (!resp || resp_cap < DD_AUDIO_SET_VOL_RESP_LEN) {
        return 0u;
    }
    if (!aud || !req || req_len != 1u) {
        resp[0] = DD_AUDIO_STATUS_INVALID;
        resp[1] = aud ? aud->volume_pct : 0u;
        return DD_AUDIO_SET_VOL_RESP_LEN;
    }
    uint8_t vol = req[0] > 100u ? 100u : req[0];
    aud->volume_pct = vol;
    resp[0] = DD_AUDIO_STATUS_OK;
    resp[1] = vol;
    return DD_AUDIO_SET_VOL_RESP_LEN;
}

static size_t write_cap_hdr(uint8_t *resp, size_t cap, uint8_t status, uint8_t flags, uint16_t len) {
    if (!resp || cap < DD_AUDIO_CAP_RESP_HDR) {
        return 0u;
    }
    resp[0] = status;
    resp[1] = flags;
    aud_write_u16_le(resp + 2u, len);
    return DD_AUDIO_CAP_RESP_HDR + (size_t)len;
}

size_t audio_bridge_handle_capture(audio_bridge_t *aud,
                                   const uint8_t *req,
                                   size_t req_len,
                                   uint8_t *resp,
                                   size_t resp_cap) {
    if (!resp || resp_cap < DD_AUDIO_CAP_RESP_HDR) {
        return 0u;
    }
    if (!aud || !req || req_len != DD_AUDIO_CAP_REQ_LEN) {
        return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_INVALID,
                             aud ? aud_capture_flags(aud) : 0u, 0u);
    }
    uint8_t cmd = req[0];
    uint8_t loopback = req[1];
    uint16_t max_bytes = aud_read_u16_le(req + 2u);

    if (cmd > DD_AUDIO_CAP_CMD_INFO || loopback > 1u || max_bytes > DD_AUDIO_MAX_PCM_BYTES) {
        return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_INVALID, aud_capture_flags(aud), 0u);
    }

    switch (cmd) {
        case DD_AUDIO_CAP_CMD_INFO:
            (void)audio_bridge_refresh(aud);
            return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_OK, aud_capture_flags(aud), 0u);

        case DD_AUDIO_CAP_CMD_STOP:
            if (aud->is_alsa_capture && aud->capture_fd >= 0 && aud->alsa_cap_prepared) {
                (void)ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_DROP);
                (void)ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_PREPARE);
            }
            aud->capturing = false;
            aud->loopback = false;
            aud_ring_clear(aud);
            return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_OK, aud_capture_flags(aud), 0u);

        case DD_AUDIO_CAP_CMD_START:
            (void)audio_bridge_refresh(aud);
            if (loopback == 0u && !aud->hw_capture_present) {
                return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_UNSUPPORTED,
                                     aud_capture_flags(aud), 0u);
            }
            aud_ring_clear(aud);
            aud->capturing = true;
            aud->loopback = (loopback != 0u);
            if (!aud->loopback && aud->is_alsa_capture && aud->capture_fd >= 0) {
                if (!aud->alsa_cap_prepared) {
                    (void)alsa_configure_capture(aud);
                } else {
                    (void)ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_PREPARE);
                }
                if (aud->alsa_cap_prepared) {
                    (void)ioctl(aud->capture_fd, SNDRV_PCM_IOCTL_START);
                }
            }
            return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_OK, aud_capture_flags(aud), 0u);

        case DD_AUDIO_CAP_CMD_READ: {
            if (!aud->capturing || max_bytes == 0u || (max_bytes % 4u) != 0u) {
                return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_INVALID,
                                     aud_capture_flags(aud), 0u);
            }
            size_t avail_cap = resp_cap - DD_AUDIO_CAP_RESP_HDR;
            size_t want = (size_t)max_bytes;
            if (want > avail_cap) {
                want = avail_cap;
            }
            want &= ~(size_t)3u;
            if (!aud->loopback) {
                alsa_poll_capture_to_ring(aud, want);
            }
            size_t aligned_avail = aud->ring_len & ~(size_t)3u;
            if (want > aligned_avail) {
                want = aligned_avail;
            }
            size_t got = aud_ring_pop(aud, resp + DD_AUDIO_CAP_RESP_HDR, want);
            return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_OK,
                                 aud_capture_flags(aud), (uint16_t)got);
        }

        default:
            return write_cap_hdr(resp, resp_cap, DD_AUDIO_STATUS_INVALID,
                                 aud_capture_flags(aud), 0u);
    }
}
