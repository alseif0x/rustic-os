/* SPDX-License-Identifier: Apache-2.0 */
/* RusticDOOM 3D — Classic Freestanding C11 Textured 3D Raycasting Arena & PCM Audio Showcase
 * for RusticOS Ring-3 (`x86_64-unknown-rustic`), linked strictly against `crates/rustic-libc` v3.
 *
 * Features:
 *   - Real-time 96x72 RGBA8888 (scaled 5x -> 480x360) textured DDA raycaster with 4 wall materials,
 *     perspective floor/ceiling shading, distance fog, and directional side darkening
 *   - Z-buffered 3D enemy sprites with hit-flash, elimination, and line-of-sight hit-scan combat
 *   - First-person bobbing plasma blaster with recoil + muzzle flash, crosshair, corner minimap,
 *     and retro Doom-style bottom status bar (`HP`, `SCORE`, `TARGETS`)
 *   - Synthesized 48 kHz 16-bit stereo PCM SFX via `rustic_audio_pcm_write` (plasma blast, hit boom,
 *     footsteps) and score persistence via `fopen`/`fprintf`/`fclose`
 *   - Full keyboard (`W/A/S/D`, arrows, `Space`/`F`, `R`, `Q`/`Escape`) + clickable GUI buttons */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rustic_ui.h>

#define CANVAS_W 112u
#define CANVAS_H 68u
#define VIEW_H 54u
#define CANVAS_SCALE 4u
#define CLIENT_W (CANVAS_W * CANVAS_SCALE)
#define CLIENT_H (CANVAS_H * CANVAS_SCALE)

#define MAP_W 16
#define MAP_H 16
#define TEX_SIZE 16
#define NUM_SPRITES 5

#define NODE_LEFT 2u
#define NODE_FWD 3u
#define NODE_FIRE 4u
#define NODE_RIGHT 5u
#define NODE_RESET 6u

#define SCORE_PATH "/home/user/doom3d-score.txt"

/* 16x16 Arena Map: 1=Hell Brick, 2=Tech Metal, 3=Basalt Stone, 4=Amber Core Gate */
static const uint8_t WORLD_MAP[MAP_H][MAP_W] = {
    {1,1,1,1,1,1,2,2,2,2,1,1,1,1,1,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,3,3,0,0,1},
    {1,0,0,2,0,0,0,0,0,0,0,3,0,0,0,1},
    {1,0,0,2,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,2,2,0,0,0,0,0,0,1},
    {3,0,0,0,0,0,0,2,0,0,0,0,0,2,0,2},
    {3,0,0,0,0,0,0,0,0,0,0,0,0,2,0,4},
    {3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4},
    {3,0,0,0,0,0,0,0,0,0,0,0,0,2,0,2},
    {1,0,0,3,3,0,0,0,0,0,0,0,0,2,0,1},
    {1,0,0,3,0,0,0,0,0,1,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,1,1,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,1,1,1,1,1,3,3,3,3,1,1,1,1,1,1},
};

typedef struct {
    double x;
    double y;
    int hp;
    int flash;
    uint8_t kind;
} TargetSprite;

typedef struct {
    double px;
    double py;
    double dir_x;
    double dir_y;
    double plane_x;
    double plane_y;
    int hp;
    int score;
    int ammo;
    int muzzle_timer;
    int bob_phase;
    int shots_fired;
    int hits_landed;
    TargetSprite sprites[NUM_SPRITES];
} GameState;

static uint8_t g_rgba[CANVAS_W * CANVAS_H * 4u];
static double g_zbuf[CANVAS_W];
static int16_t g_pcm_buf[2048 * 2];

/* Crisp 3x5 bitmap digits 0..9 and letters for retro HUD */
static const uint8_t FONT_3X5[10][5] = {
    {0x7, 0x5, 0x5, 0x5, 0x7}, /* 0 */
    {0x2, 0x6, 0x2, 0x2, 0x7}, /* 1 */
    {0x7, 0x1, 0x7, 0x4, 0x7}, /* 2 */
    {0x7, 0x1, 0x7, 0x1, 0x7}, /* 3 */
    {0x5, 0x5, 0x7, 0x1, 0x1}, /* 4 */
    {0x7, 0x4, 0x7, 0x1, 0x7}, /* 5 */
    {0x7, 0x4, 0x7, 0x5, 0x7}, /* 6 */
    {0x7, 0x1, 0x2, 0x2, 0x2}, /* 7 */
    {0x7, 0x5, 0x7, 0x5, 0x7}, /* 8 */
    {0x7, 0x5, 0x7, 0x1, 0x7}, /* 9 */
};

static inline void put_px(uint32_t x, uint32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x >= CANVAS_W || y >= CANVAS_H) {
        return;
    }
    size_t idx = ((size_t)y * CANVAS_W + (size_t)x) * 4u;
    g_rgba[idx + 0u] = r;
    g_rgba[idx + 1u] = g;
    g_rgba[idx + 2u] = b;
    g_rgba[idx + 3u] = 255u;
}

static inline uint8_t clamp_u8(int v) {
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return (uint8_t)v;
}

static void draw_digit(uint32_t x, uint32_t y, int d, uint8_t r, uint8_t g, uint8_t b) {
    if (d < 0 || d > 9) return;
    for (uint32_t row = 0; row < 5u; ++row) {
        uint8_t bits = FONT_3X5[d][row];
        for (uint32_t col = 0; col < 3u; ++col) {
            if (bits & (1u << (2u - col))) {
                put_px(x + col, y + row, r, g, b);
            }
        }
    }
}

static void draw_number(uint32_t x, uint32_t y, int val, int digits, uint8_t r, uint8_t g, uint8_t b) {
    if (val < 0) val = 0;
    for (int i = digits - 1; i >= 0; --i) {
        draw_digit(x + (uint32_t)i * 4u, y, val % 10, r, g, b);
        val /= 10;
    }
}

static void play_sfx_plasma(void) {
    const int frames = 1600;
    double phase = 0.0;
    uint32_t rng = 0x51a7c3u;
    for (int i = 0; i < frames; ++i) {
        double t = (double)i / (double)frames;
        double freq = 960.0 * (1.0 - 0.78 * t);
        phase += 2.0 * M_PI * freq / 48000.0;
        rng = rng * 1664525u + 1013904223u;
        double noise = ((double)((int)(rng >> 16) & 0x7fff) / 16384.0) - 1.0;
        double env = (1.0 - t) * (1.0 - t);
        double sig = (0.72 * sin(phase) + 0.28 * noise) * env * 15000.0;
        int16_t s = (int16_t)sig;
        g_pcm_buf[i * 2] = s;
        g_pcm_buf[i * 2 + 1] = s;
    }
    (void)rustic_audio_pcm_write((const uint8_t *)g_pcm_buf, (size_t)frames * 4u);
}

static void play_sfx_explosion(void) {
    const int frames = 2048;
    double phase = 0.0;
    uint32_t rng = 0xdeadbeefu;
    for (int i = 0; i < frames; ++i) {
        double t = (double)i / (double)frames;
        double freq = 240.0 * (1.0 - 0.72 * t);
        phase += 2.0 * M_PI * freq / 48000.0;
        rng = rng * 1664525u + 1013904223u;
        double noise = ((double)((int)(rng >> 16) & 0x7fff) / 16384.0) - 1.0;
        double env = (1.0 - t);
        double sig = (0.55 * sin(phase) + 0.45 * noise) * env * 18000.0;
        int16_t s = (int16_t)sig;
        g_pcm_buf[i * 2] = s;
        g_pcm_buf[i * 2 + 1] = s;
    }
    (void)rustic_audio_pcm_write((const uint8_t *)g_pcm_buf, (size_t)frames * 4u);
}

static void init_game(GameState *gs) {
    gs->px = 2.5;
    gs->py = 8.0;
    gs->dir_x = 1.0;
    gs->dir_y = 0.0;
    gs->plane_x = 0.0;
    gs->plane_y = 0.66;
    gs->hp = 100;
    gs->score = 0;
    gs->ammo = 40;
    gs->muzzle_timer = 0;
    gs->bob_phase = 0;
    gs->shots_fired = 0;
    gs->hits_landed = 0;

    /* Iconic enemy placements visible straight down the hall & side rooms */
    const double sx[NUM_SPRITES] = {6.2, 10.5, 12.2, 5.5, 11.5};
    const double sy[NUM_SPRITES] = {8.0, 6.2, 9.6, 3.2, 12.5};
    for (int i = 0; i < NUM_SPRITES; ++i) {
        gs->sprites[i].x = sx[i];
        gs->sprites[i].y = sy[i];
        gs->sprites[i].hp = 2;
        gs->sprites[i].flash = 0;
        gs->sprites[i].kind = (uint8_t)(i & 1);
    }
}

static void save_score(const GameState *gs) {
    FILE *fp = fopen(SCORE_PATH, "wb");
    if (!fp) return;
    fprintf(fp, "SCORE=%d HITS=%d SHOTS=%d\n", gs->score, gs->hits_landed, gs->shots_fired);
    fclose(fp);
}

static void sample_wall_tex(uint8_t wall_type, int tx, int ty, uint8_t *r, uint8_t *g, uint8_t *b) {
    tx &= (TEX_SIZE - 1);
    ty &= (TEX_SIZE - 1);
    int grain = ((tx * 17 + ty * 31) ^ (tx * ty)) & 15;
    if (wall_type == 1u) {
        /* Crimson Doom Hell-Brick */
        int mortar = (ty == 0 || ty == 8) || ((ty < 8) ? (tx == 0 || tx == 8) : (tx == 4 || tx == 12));
        if (mortar) {
            *r = 58u; *g = 34u; *b = 30u;
        } else {
            *r = clamp_u8(168 + grain * 2);
            *g = clamp_u8(54 + grain);
            *b = clamp_u8(44 + grain);
        }
    } else if (wall_type == 2u) {
        /* Industrial Tech-Metal with glowing cyan conduit */
        if (ty == 7 || ty == 8) {
            *r = 52u; *g = 215u; *b = 245u;
        } else if (tx == 0 || tx == 15 || ty == 0 || ty == 15) {
            *r = 68u; *g = 78u; *b = 92u;
        } else if ((tx == 2 || tx == 13) && (ty == 2 || ty == 13)) {
            *r = 185u; *g = 198u; *b = 212u;
        } else {
            *r = clamp_u8(96 + grain);
            *g = clamp_u8(108 + grain);
            *b = clamp_u8(124 + grain);
        }
    } else if (wall_type == 3u) {
        /* Mossy Basalt Dungeon Stone */
        int moss = ((tx + ty * 3) % 7 == 0) && (ty > 8);
        if (moss) {
            *r = 46u; *g = 132u; *b = 64u;
        } else if (tx == 0 || ty == 0 || ty == 7) {
            *r = 44u; *g = 48u; *b = 54u;
        } else {
            *r = clamp_u8(84 + grain * 2);
            *g = clamp_u8(88 + grain * 2);
            *b = clamp_u8(96 + grain * 2);
        }
    } else {
        /* Glowing Amber Exit Core */
        int stripe = ((tx + ty) & 3) == 0;
        if (tx >= 4 && tx <= 11 && ty >= 4 && ty <= 11) {
            *r = 255u; *g = 200u; *b = 64u;
        } else if (stripe) {
            *r = 215u; *g = 132u; *b = 28u;
        } else {
            *r = 62u; *g = 52u; *b = 46u;
        }
    }
}

static void render_scene(const GameState *gs) {
    /* 1. Ceiling & Floor perspective gradient */
    for (uint32_t y = 0u; y < VIEW_H; ++y) {
        uint8_t r, g, b;
        if (y < VIEW_H / 2u) {
            double t = 1.0 - (double)y / (double)(VIEW_H / 2u);
            r = clamp_u8((int)(22.0 + t * 52.0));
            g = clamp_u8((int)(18.0 + t * 24.0));
            b = clamp_u8((int)(34.0 + t * 58.0));
        } else {
            double t = (double)(y - VIEW_H / 2u) / (double)(VIEW_H / 2u);
            r = clamp_u8((int)(24.0 + t * 54.0));
            g = clamp_u8((int)(22.0 + t * 46.0));
            b = clamp_u8((int)(28.0 + t * 44.0));
        }
        for (uint32_t x = 0u; x < CANVAS_W; ++x) {
            put_px(x, y, r, g, b);
        }
    }

    /* 2. DDA Textured Raycasting for every vertical column */
    for (uint32_t x = 0u; x < CANVAS_W; ++x) {
        double cam_x = 2.0 * (double)x / (double)CANVAS_W - 1.0;
        double ray_dx = gs->dir_x + gs->plane_x * cam_x;
        double ray_dy = gs->dir_y + gs->plane_y * cam_x;

        int map_x = (int)gs->px;
        int map_y = (int)gs->py;
        double delta_x = (fabs(ray_dx) < 1e-9) ? 1e30 : fabs(1.0 / ray_dx);
        double delta_y = (fabs(ray_dy) < 1e-9) ? 1e30 : fabs(1.0 / ray_dy);

        int step_x, step_y;
        double side_x, side_y;
        if (ray_dx < 0.0) {
            step_x = -1;
            side_x = (gs->px - (double)map_x) * delta_x;
        } else {
            step_x = 1;
            side_x = ((double)map_x + 1.0 - gs->px) * delta_x;
        }
        if (ray_dy < 0.0) {
            step_y = -1;
            side_y = (gs->py - (double)map_y) * delta_y;
        } else {
            step_y = 1;
            side_y = ((double)map_y + 1.0 - gs->py) * delta_y;
        }

        uint8_t hit = 0u;
        int side = 0;
        for (int iter = 0; iter < 48 && hit == 0u; ++iter) {
            if (side_x < side_y) {
                side_x += delta_x;
                map_x += step_x;
                side = 0;
            } else {
                side_y += delta_y;
                map_y += step_y;
                side = 1;
            }
            if (map_x < 0 || map_x >= MAP_W || map_y < 0 || map_y >= MAP_H) {
                hit = 1u;
            } else if (WORLD_MAP[map_y][map_x] > 0u) {
                hit = WORLD_MAP[map_y][map_x];
            }
        }

        double perp_dist = (side == 0) ? (side_x - delta_x) : (side_y - delta_y);
        if (perp_dist < 0.12) perp_dist = 0.12;
        g_zbuf[x] = perp_dist;

        int line_h = (int)((double)VIEW_H / perp_dist);
        int draw_start = -line_h / 2 + (int)(VIEW_H / 2u);
        int draw_end = line_h / 2 + (int)(VIEW_H / 2u);
        if (draw_start < 0) draw_start = 0;
        if (draw_end >= (int)VIEW_H) draw_end = (int)VIEW_H - 1;

        double wall_x = (side == 0) ? (gs->py + perp_dist * ray_dy) : (gs->px + perp_dist * ray_dx);
        wall_x -= floor(wall_x);
        int tex_x = (int)(wall_x * (double)TEX_SIZE);
        if (tex_x < 0) tex_x = 0;
        if (tex_x >= TEX_SIZE) tex_x = TEX_SIZE - 1;

        double shade = 1.0 / (1.0 + perp_dist * perp_dist * 0.045);
        if (side == 1) shade *= 0.72;
        if (gs->muzzle_timer > 0) {
            shade = fmin(1.25, shade + 0.18);
        }

        for (int y = draw_start; y <= draw_end; ++y) {
            int d = y * 256 - (int)VIEW_H * 128 + line_h * 128;
            int tex_y = ((d * TEX_SIZE) / (line_h > 0 ? line_h : 1)) / 256;
            uint8_t r, g, b;
            sample_wall_tex(hit, tex_x, tex_y, &r, &g, &b);
            put_px(
                x,
                (uint32_t)y,
                clamp_u8((int)((double)r * shade)),
                clamp_u8((int)((double)g * shade)),
                clamp_u8((int)((double)b * shade))
            );
        }
    }

    /* 3. Z-Buffered 3D Enemy Sprites (sorted far-to-near) */
    int order[NUM_SPRITES];
    double dists[NUM_SPRITES];
    for (int i = 0; i < NUM_SPRITES; ++i) {
        order[i] = i;
        double dx = gs->sprites[i].x - gs->px;
        double dy = gs->sprites[i].y - gs->py;
        dists[i] = dx * dx + dy * dy;
    }
    for (int i = 0; i < NUM_SPRITES; ++i) {
        for (int j = i + 1; j < NUM_SPRITES; ++j) {
            if (dists[order[j]] > dists[order[i]]) {
                int tmp = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
        }
    }

    double inv_det = 1.0 / (gs->plane_x * gs->dir_y - gs->dir_x * gs->plane_y);
    for (int s = 0; s < NUM_SPRITES; ++s) {
        const TargetSprite *sp = &gs->sprites[order[s]];
        if (sp->hp <= 0) continue;

        double sx = sp->x - gs->px;
        double sy = sp->y - gs->py;
        double tx = inv_det * (gs->dir_y * sx - gs->dir_x * sy);
        double ty = inv_det * (-gs->plane_y * sx + gs->plane_x * sy);
        if (ty <= 0.25) continue;

        int screen_x = (int)((double)(CANVAS_W / 2u) * (1.0 + tx / ty));
        int sp_h = abs((int)((double)VIEW_H / ty));
        int sp_w = sp_h;
        int y0 = -sp_h / 2 + (int)(VIEW_H / 2u);
        int y1 = sp_h / 2 + (int)(VIEW_H / 2u);
        int x0 = -sp_w / 2 + screen_x;
        int x1 = sp_w / 2 + screen_x;
        double shade = 1.0 / (1.0 + ty * ty * 0.035);

        for (int stripe = x0; stripe < x1; ++stripe) {
            if (stripe < 0 || stripe >= (int)CANVAS_W) continue;
            if (ty >= g_zbuf[stripe]) continue;
            int u = ((stripe - x0) * 16) / (sp_w > 0 ? sp_w : 1);
            for (int y = y0; y < y1; ++y) {
                if (y < 0 || y >= (int)VIEW_H) continue;
                int v = ((y - y0) * 16) / (sp_h > 0 ? sp_h : 1);
                /* Procedural Cyber-Imp silhouette (16x16) */
                int dx = u - 8;
                int dy = v - 8;
                int in_body = (dx * dx * 2 + dy * dy) <= 36;
                int in_horns = (v >= 1 && v <= 4 && (u == 4 || u == 5 || u == 10 || u == 11));
                int in_legs = (v >= 12 && v <= 15 && ((u >= 4 && u <= 6) || (u >= 9 && u <= 11)));
                if (!in_body && !in_horns && !in_legs) continue;

                uint8_t r, g, b;
                if (sp->flash > 0) {
                    r = 255u; g = 255u; b = 220u;
                } else if (v == 6 && (u == 6 || u == 9)) {
                    /* Glowing eyes */
                    r = 255u; g = 240u; b = 60u;
                } else if (v == 9 && u >= 6 && u <= 9) {
                    /* Glowing core mouth */
                    r = 255u; g = 90u; b = 40u;
                } else if (in_horns) {
                    r = 230u; g = 210u; b = 175u;
                } else if (sp->kind == 0u) {
                    r = 212u; g = 58u; b = 52u;
                } else {
                    r = 162u; g = 64u; b = 216u;
                }
                put_px(
                    (uint32_t)stripe,
                    (uint32_t)y,
                    clamp_u8((int)((double)r * shade)),
                    clamp_u8((int)((double)g * shade)),
                    clamp_u8((int)((double)b * shade))
                );
            }
        }
    }

    /* 4. Center Crosshair */
    uint32_t cx = CANVAS_W / 2u;
    uint32_t cy = VIEW_H / 2u;
    put_px(cx - 2u, cy, 80u, 255u, 140u);
    put_px(cx + 2u, cy, 80u, 255u, 140u);
    put_px(cx, cy - 2u, 80u, 255u, 140u);
    put_px(cx, cy + 2u, 80u, 255u, 140u);

    /* 5. First-Person Plasma Blaster + Muzzle Flash */
    int bob = (gs->bob_phase & 1) ? 1 : 0;
    int kick = (gs->muzzle_timer > 0) ? 2 : 0;
    uint32_t gun_y0 = (uint32_t)((int)VIEW_H - 13 + bob + kick);
    if (gs->muzzle_timer > 0) {
        for (int dy = -6; dy <= 3; ++dy) {
            for (int dx = -6; dx <= 6; ++dx) {
                if (dx * dx + dy * dy <= 28) {
                    uint8_t r = (dx * dx + dy * dy <= 10) ? 255u : 80u;
                    uint8_t g = (dx * dx + dy * dy <= 10) ? 255u : 228u;
                    uint8_t b = 255u;
                    put_px((uint32_t)((int)cx + dx), (uint32_t)((int)gun_y0 - 2 + dy), r, g, b);
                }
            }
        }
    }
    for (uint32_t gy = gun_y0; gy < VIEW_H; ++gy) {
        uint32_t row = gy - gun_y0;
        uint32_t half_w = 3u + row / 2u;
        for (uint32_t gx = cx - half_w; gx <= cx + half_w; ++gx) {
            uint8_t r = 74u, g = 82u, b = 96u;
            if (gx == cx - 1u || gx == cx + 1u) {
                r = 46u; g = 198u; b = 248u; /* glowing plasma rails */
            } else if (gx == cx - half_w || gx == cx + half_w) {
                r = 38u; g = 42u; b = 50u;
            }
            put_px(gx, gy, r, g, b);
        }
    }

    /* 6. Top-Left Corner Minimap (16x16 + 1px border) */
    for (uint32_t my = 0u; my < 18u; ++my) {
        for (uint32_t mx = 0u; mx < 18u; ++mx) {
            if (mx == 0u || my == 0u || mx == 17u || my == 17u) {
                put_px(mx + 2u, my + 2u, 90u, 110u, 130u);
            } else {
                uint8_t cell = WORLD_MAP[my - 1u][mx - 1u];
                if (cell > 0u) {
                    put_px(mx + 2u, my + 2u, 150u, 85u, 78u);
                } else {
                    put_px(mx + 2u, my + 2u, 18u, 22u, 30u);
                }
            }
        }
    }
    for (int i = 0; i < NUM_SPRITES; ++i) {
        if (gs->sprites[i].hp > 0) {
            put_px((uint32_t)gs->sprites[i].x + 3u, (uint32_t)gs->sprites[i].y + 3u, 255u, 64u, 64u);
        }
    }
    put_px((uint32_t)gs->px + 3u, (uint32_t)gs->py + 3u, 255u, 235u, 60u);
    put_px(
        (uint32_t)(gs->px + gs->dir_x * 1.1) + 3u,
        (uint32_t)(gs->py + gs->dir_y * 1.1) + 3u,
        80u,
        245u,
        160u
    );

    /* 7. Classic Doom Metallic Bottom Status HUD (y = 54..68) */
    for (uint32_t y = VIEW_H; y < CANVAS_H; ++y) {
        uint8_t shade = (y == VIEW_H) ? 148u : ((y == CANVAS_H - 1u) ? 26u : 42u);
        for (uint32_t x = 0u; x < CANVAS_W; ++x) {
            put_px(x, y, shade, (uint8_t)(shade + 4u), (uint8_t)(shade + 12u));
        }
    }
    /* HP gauge bar (left, x=4..28) */
    int hp_w = (gs->hp * 24) / 100;
    for (uint32_t y = VIEW_H + 3u; y <= VIEW_H + 9u; ++y) {
        for (int dx = 0; dx < 24; ++dx) {
            if (dx < hp_w) {
                put_px((uint32_t)(4 + dx), y, 54u, 224u, 118u);
            } else {
                put_px((uint32_t)(4 + dx), y, 36u, 24u, 28u);
            }
        }
    }
    /* Score (center-left, gold digits) */
    draw_number(36u, VIEW_H + 4u, gs->score, 4, 255u, 212u, 72u);

    /* Ammo (center-right, cyan digits) */
    draw_number(64u, VIEW_H + 4u, gs->ammo, 2, 72u, 224u, 255u);

    /* Remaining targets (far right, crimson digits) */
    int alive = 0;
    for (int i = 0; i < NUM_SPRITES; ++i) {
        if (gs->sprites[i].hp > 0) alive++;
    }
    draw_number(88u, VIEW_H + 4u, alive, 2, 255u, 96u, 88u);
}

static void move_player(GameState *gs, double dist) {
    double nx = gs->px + gs->dir_x * dist;
    double ny = gs->py + gs->dir_y * dist;
    double pad = (dist >= 0.0) ? 0.25 : -0.25;
    int cx = (int)(nx + gs->dir_x * pad);
    int cy = (int)(ny + gs->dir_y * pad);
    if (cx >= 0 && cx < MAP_W && WORLD_MAP[(int)gs->py][cx] == 0u) {
        gs->px = nx;
    }
    if (cy >= 0 && cy < MAP_H && WORLD_MAP[cy][(int)gs->px] == 0u) {
        gs->py = ny;
    }
    gs->bob_phase++;
}

static void rotate_player(GameState *gs, double angle) {
    double c = cos(angle);
    double s = sin(angle);
    double old_dx = gs->dir_x;
    gs->dir_x = gs->dir_x * c - gs->dir_y * s;
    gs->dir_y = old_dx * s + gs->dir_y * c;
    double old_px = gs->plane_x;
    gs->plane_x = gs->plane_x * c - gs->plane_y * s;
    gs->plane_y = old_px * s + gs->plane_y * c;
}

static void fire_blaster(GameState *gs) {
    if (gs->ammo <= 0) return;
    gs->ammo--;
    gs->shots_fired++;
    gs->muzzle_timer = 3;
    play_sfx_plasma();

    /* Hit-scan down center ray against closest alive sprite within center cone */
    double center_wall = g_zbuf[CANVAS_W / 2u];
    int best_idx = -1;
    double best_dist = center_wall;
    for (int i = 0; i < NUM_SPRITES; ++i) {
        if (gs->sprites[i].hp <= 0) continue;
        double dx = gs->sprites[i].x - gs->px;
        double dy = gs->sprites[i].y - gs->py;
        double forward = dx * gs->dir_x + dy * gs->dir_y;
        double side = fabs(dx * (-gs->dir_y) + dy * gs->dir_x);
        if (forward > 0.2 && forward < best_dist && side < 0.55) {
            best_dist = forward;
            best_idx = i;
        }
    }
    if (best_idx >= 0) {
        gs->sprites[best_idx].hp--;
        gs->sprites[best_idx].flash = 3;
        gs->hits_landed++;
        gs->score += (gs->sprites[best_idx].hp <= 0) ? 150 : 50;
        play_sfx_explosion();
        save_score(gs);
    }
}

static int str_eq(const char *a, const char *b) {
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    int64_t wid = rustic_ui_open("RusticDOOM 3D (C11)", 220u, 110u, CANVAS_W, CANVAS_H, CANVAS_SCALE);
    if (wid < 0) {
        fprintf(stderr, "rustic-doom3d: failed to open desktop window\n");
        return 1;
    }

    const struct rustic_ui_button buttons[5] = {
        {NODE_LEFT, 8u, CLIENT_H - 48u, 76u, 40u, "btn_left", "TURN L"},
        {NODE_FWD, 92u, CLIENT_H - 48u, 76u, 40u, "btn_fwd", "MOVE"},
        {NODE_FIRE, 176u, CLIENT_H - 48u, 96u, 40u, "btn_fire", "FIRE"},
        {NODE_RIGHT, 280u, CLIENT_H - 48u, 76u, 40u, "btn_right", "TURN R"},
        {NODE_RESET, 364u, CLIENT_H - 48u, 76u, 40u, "btn_reset", "RESET"},
    };
    (void)rustic_ui_set_buttons((uint64_t)wid, "RusticDOOM 3D (C11)", CLIENT_W, CLIENT_H, buttons, 5u);

    GameState gs;
    init_game(&gs);
    render_scene(&gs);
    if (rustic_ui_present_rgba((uint64_t)wid, g_rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE) != 0) {
        fprintf(stderr, "rustic-doom3d: present_rgba failed\n");
        (void)rustic_ui_close((uint64_t)wid);
        return 2;
    }

    int running = 1;
    while (running) {
        int dirty = 0;
        for (int poll = 0; poll < 8; ++poll) {
            uint32_t node_id = 0u;
            char arg[32];
            arg[0] = '\0';
            int ev = rustic_ui_poll_event_ex((uint64_t)wid, &node_id, arg, sizeof(arg));
            if (ev == RUSTIC_UI_EVENT_NONE) {
                break;
            }
            if (ev == RUSTIC_UI_EVENT_CLOSE) {
                running = 0;
                break;
            }
            if (ev == RUSTIC_UI_EVENT_CLICK) {
                if (node_id == NODE_LEFT) {
                    rotate_player(&gs, -0.30);
                    dirty = 1;
                } else if (node_id == NODE_RIGHT) {
                    rotate_player(&gs, 0.30);
                    dirty = 1;
                } else if (node_id == NODE_FWD) {
                    move_player(&gs, 0.65);
                    dirty = 1;
                } else if (node_id == NODE_FIRE) {
                    fire_blaster(&gs);
                    dirty = 1;
                } else if (node_id == NODE_RESET) {
                    init_game(&gs);
                    dirty = 1;
                }
            } else if (ev == RUSTIC_UI_EVENT_KEY) {
                if (str_eq(arg, "w") || str_eq(arg, "W") || str_eq(arg, "Up")) {
                    move_player(&gs, 0.65);
                    dirty = 1;
                } else if (str_eq(arg, "s") || str_eq(arg, "S") || str_eq(arg, "Down")) {
                    move_player(&gs, -0.55);
                    dirty = 1;
                } else if (str_eq(arg, "a") || str_eq(arg, "A") || str_eq(arg, "Left")) {
                    rotate_player(&gs, -0.30);
                    dirty = 1;
                } else if (str_eq(arg, "d") || str_eq(arg, "D") || str_eq(arg, "Right")) {
                    rotate_player(&gs, 0.30);
                    dirty = 1;
                } else if (str_eq(arg, "Space") || str_eq(arg, " ") || str_eq(arg, "f") ||
                           str_eq(arg, "F") || str_eq(arg, "Enter")) {
                    fire_blaster(&gs);
                    dirty = 1;
                } else if (str_eq(arg, "r") || str_eq(arg, "R")) {
                    init_game(&gs);
                    dirty = 1;
                } else if (str_eq(arg, "q") || str_eq(arg, "Q") || str_eq(arg, "Escape")) {
                    running = 0;
                    break;
                }
            }
        }

        if (!running) {
            break;
        }
        if (gs.muzzle_timer > 0) {
            gs.muzzle_timer--;
            dirty = 1;
        }
        for (int i = 0; i < NUM_SPRITES; ++i) {
            if (gs.sprites[i].flash > 0) {
                gs.sprites[i].flash--;
                dirty = 1;
            }
        }
        if (dirty) {
            render_scene(&gs);
            (void)rustic_ui_present_rgba((uint64_t)wid, g_rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE);
        }
        rustic_sleep_ticks(3u);
    }

    save_score(&gs);
    (void)rustic_ui_close((uint64_t)wid);
    printf("RUSTIC_DOOM3D_EXIT score=%d hits=%d shots=%d\n", gs.score, gs.hits_landed, gs.shots_fired);
    return 0;
}
