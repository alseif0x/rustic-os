/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11 interactive graphical application for RusticOS Ring-3.
 *
 * Linked strictly against `crates/rustic-libc` (zero glibc, zero host headers):
 * renders a 96x64 4x-scaled (384x256) procedural graphical canvas over RBus `ui.*`
 * and cycles between 3 vivid color palettes whenever the user clicks the window
 * or presses a key. */
#include "rustic_libc.h"

#define CANVAS_W 96u
#define CANVAS_H 64u
#define CANVAS_SCALE 4u

static void write_str(const char *s) {
    rustic_console_write(s, strlen(s));
}

static void put_px(uint8_t *rgba, uint32_t x, uint32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x >= CANVAS_W || y >= CANVAS_H) {
        return;
    }
    size_t off = ((size_t)y * CANVAS_W + (size_t)x) * 4u;
    rgba[off + 0] = r;
    rgba[off + 1] = g;
    rgba[off + 2] = b;
    rgba[off + 3] = 255u;
}

static void fill_rect(
    uint8_t *rgba,
    uint32_t x0,
    uint32_t y0,
    uint32_t w,
    uint32_t h,
    uint8_t r,
    uint8_t g,
    uint8_t b
) {
    for (uint32_t dy = 0; dy < h; ++dy) {
        for (uint32_t dx = 0; dx < w; ++dx) {
            put_px(rgba, x0 + dx, y0 + dy, r, g, b);
        }
    }
}

/* Crisp 3x5 bitmap glyphs for the "C11" emblem rendered at 2x pixel blocks. */
static void draw_glyph_2x(
    uint8_t *rgba,
    uint32_t ox,
    uint32_t oy,
    const uint8_t rows[5],
    uint8_t r,
    uint8_t g,
    uint8_t b
) {
    for (uint32_t ry = 0; ry < 5u; ++ry) {
        for (uint32_t rx = 0; rx < 4u; ++rx) {
            if ((rows[ry] >> (3u - rx)) & 1u) {
                fill_rect(rgba, ox + rx * 2u, oy + ry * 2u, 2u, 2u, r, g, b);
            }
        }
    }
}

static void render_scene(uint8_t *rgba, uint32_t palette) {
    /* 1. Vibrant gradient backdrop unique to each palette. */
    for (uint32_t y = 0; y < CANVAS_H; ++y) {
        for (uint32_t x = 0; x < CANVAS_W; ++x) {
            uint8_t r = 0, g = 0, b = 0;
            if (palette == 0u) {
                /* Ocean Neon: deep sapphire -> glowing cyan */
                r = (uint8_t)(12u + (x * 26u) / CANVAS_W);
                g = (uint8_t)(38u + (y * 125u) / CANVAS_H);
                b = (uint8_t)(108u + ((x + y) * 120u) / (CANVAS_W + CANVAS_H));
            } else if (palette == 1u) {
                /* Sunset Plasma: rich crimson -> warm violet-gold */
                r = (uint8_t)(155u + (x * 92u) / CANVAS_W);
                g = (uint8_t)(28u + (y * 90u) / CANVAS_H);
                b = (uint8_t)(72u + ((CANVAS_W - x) * 115u) / CANVAS_W);
            } else {
                /* Emerald Matrix: deep pine -> bright mint-jade */
                r = (uint8_t)(10u + (y * 35u) / CANVAS_H);
                g = (uint8_t)(82u + ((x + y) * 140u) / (CANVAS_W + CANVAS_H));
                b = (uint8_t)(52u + (x * 85u) / CANVAS_W);
            }
            put_px(rgba, x, y, r, g, b);
        }
    }

    /* 2. Centered geometric emblem differing per palette (sun circle / diamond / ring). */
    int32_t cx = 68;
    int32_t cy = 28;
    for (int32_t y = 8; y < 48; ++y) {
        for (int32_t x = 46; x < 90; ++x) {
            int32_t dx = x - cx;
            int32_t dy = y - cy;
            if (palette == 0u) {
                int32_t d2 = dx * dx + dy * dy;
                if (d2 <= 196) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 250u, 204u, 21u);
                } else if (d2 <= 256) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 56u, 189u, 248u);
                }
            } else if (palette == 1u) {
                int32_t adx = dx < 0 ? -dx : dx;
                int32_t ady = dy < 0 ? -dy : dy;
                int32_t md = adx + ady;
                if (md <= 14) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 52u, 211u, 153u);
                } else if (md <= 18) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 254u, 240u, 138u);
                }
            } else {
                int32_t d2 = dx * dx + dy * dy;
                if (d2 >= 81 && d2 <= 225) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 56u, 189u, 248u);
                } else if (d2 < 49) {
                    put_px(rgba, (uint32_t)x, (uint32_t)y, 251u, 191u, 36u);
                }
            }
        }
    }

    /* 3. Framed badge card on the left with crisp pixel-art "C11" text. */
    fill_rect(rgba, 6u, 12u, 38u, 22u, 15u, 23u, 42u);
    fill_rect(rgba, 6u, 12u, 38u, 1u, 148u, 163u, 184u);
    fill_rect(rgba, 6u, 33u, 38u, 1u, 148u, 163u, 184u);
    fill_rect(rgba, 6u, 12u, 1u, 22u, 148u, 163u, 184u);
    fill_rect(rgba, 43u, 12u, 1u, 22u, 148u, 163u, 184u);

    static const uint8_t GLYPH_C[5] = { 0x0Eu, 0x08u, 0x08u, 0x08u, 0x0Eu };
    static const uint8_t GLYPH_1[5] = { 0x04u, 0x0Cu, 0x04u, 0x04u, 0x0Eu };
    uint8_t tr = palette == 0u ? 125u : (palette == 1u ? 253u : 110u);
    uint8_t tg = palette == 0u ? 211u : (palette == 1u ? 224u : 231u);
    uint8_t tb = palette == 0u ? 252u : (palette == 1u ? 71u : 183u);
    draw_glyph_2x(rgba, 11u, 18u, GLYPH_C, tr, tg, tb);
    draw_glyph_2x(rgba, 22u, 18u, GLYPH_1, 248u, 250u, 252u);
    draw_glyph_2x(rgba, 32u, 18u, GLYPH_1, 248u, 250u, 252u);

    /* 4. Bottom accent bar & 3 interactive palette selector pills. */
    fill_rect(rgba, 0u, 52u, CANVAS_W, 12u, 15u, 23u, 42u);
    for (uint32_t i = 0; i < 3u; ++i) {
        uint32_t px = 12u + i * 28u;
        uint8_t pr = i == 0u ? 56u : (i == 1u ? 244u : 52u);
        uint8_t pg = i == 0u ? 189u : (i == 1u ? 63u : 211u);
        uint8_t pb = i == 0u ? 248u : (i == 1u ? 94u : 153u);
        if (i == palette) {
            fill_rect(rgba, px - 1u, 54u, 20u, 8u, 255u, 255u, 255u);
        }
        fill_rect(rgba, px, 55u, 18u, 6u, pr, pg, pb);
    }
}

int main(void) {
    size_t buf_bytes = (size_t)CANVAS_W * (size_t)CANVAS_H * 4u;
    uint8_t *rgba = (uint8_t *)malloc(buf_bytes);
    if (!rgba) {
        write_str("C11_GUI fail=malloc\n");
        return 1;
    }

    int64_t win_res = rustic_ui_open(
        "C11 Native Studio",
        220u,
        96u,
        CANVAS_W,
        CANVAS_H,
        CANVAS_SCALE
    );
    if (win_res <= 0) {
        free(rgba);
        write_str("C11_GUI fail=ui_open\n");
        return 2;
    }
    uint64_t win_id = (uint64_t)win_res;

    uint32_t palette = 0u;
    render_scene(rgba, palette);
    if (rustic_ui_present_rgba(win_id, rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE) != 0) {
        rustic_ui_close(win_id);
        free(rgba);
        write_str("C11_GUI fail=present_initial\n");
        return 3;
    }
    write_str("C11_GUI ready palette=0\n");

    char arg_buf[32];
    for (;;) {
        int32_t ev = rustic_ui_poll_event(win_id, arg_buf, sizeof(arg_buf));
        if (ev == RUSTIC_UI_EVENT_CLOSE || ev < 0) {
            break;
        }
        if (ev == RUSTIC_UI_EVENT_CLICK || ev == RUSTIC_UI_EVENT_KEY) {
            palette = (palette + 1u) % 3u;
            render_scene(rgba, palette);
            if (rustic_ui_present_rgba(win_id, rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE) != 0) {
                break;
            }
            if (palette == 0u) {
                write_str("C11_GUI click palette=0\n");
            } else if (palette == 1u) {
                write_str("C11_GUI click palette=1\n");
            } else {
                write_str("C11_GUI click palette=2\n");
            }
        } else {
            rustic_sleep_ticks(2u);
        }
    }

    rustic_ui_close(win_id);
    free(rgba);
    write_str("C11_GUI exit=0\n");
    return 0;
}
