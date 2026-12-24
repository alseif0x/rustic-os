/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding C11 CHIP-8 Virtual Machine & Playable Retro Arcade Game for RusticOS Ring-3.
 *
 * Compiled with `-std=c11 -ffreestanding -Wall -Wextra -Werror` and linked strictly against
 * `crates/rustic-libc` (zero glibc, zero host headers):
 *   - Genuine CHIP-8 CPU executing an embedded original "Rustic Breakout" bytecode ROM
 *   - 64x32 retro phosphor CRT display inside a 96x64 4x-scaled (384x256) RBus UI window
 *   - Interactive keyboard (`A`/`D`/`Left`/`Right`/`R`/`S`) + semantic clickable buttons
 *   - Real VirtIO-Snd/HDA PCM beeps via `rustic_audio_tone` driven by CHIP-8 sound timer
 *   - Persistent score saving/readback via C11 `fopen`/`fwrite`/`fread`/`fseek`/`ftell`/`fclose`,
 *     `opendir`/`readdir`/`closedir`, and `snprintf`/`printf`. */
#include "rustic_libc.h"

#define CANVAS_W 96u
#define CANVAS_H 64u
#define CANVAS_SCALE 4u
#define CLIENT_W (CANVAS_W * CANVAS_SCALE)
#define CLIENT_H (CANVAS_H * CANVAS_SCALE)

#define CHIP8_W 64u
#define CHIP8_H 32u
#define CHIP8_MEM_SIZE 4096u
#define CHIP8_FONT_BASE 0x050u
#define CHIP8_PROG_BASE 0x200u
#define CHIP8_SPRITE_BASE 0x320u
#define CHIP8_BCD_BASE 0x330u

#define NODE_LEFT 2u
#define NODE_RIGHT 3u
#define NODE_RESET 4u
#define NODE_SAVE 5u

#define SCORE_PATH "/home/user/chip8-score.txt"
#define HOME_DIR "/home/user"

/* Classic 80-byte CHIP-8 4x5 hexadecimal fontset (0..F). */
static const uint8_t CHIP8_FONT[80] = {
    0xF0, 0x90, 0x90, 0x90, 0xF0, /* 0 */
    0x20, 0x60, 0x20, 0x20, 0x70, /* 1 */
    0xF0, 0x10, 0xF0, 0x80, 0xF0, /* 2 */
    0xF0, 0x10, 0xF0, 0x10, 0xF0, /* 3 */
    0x90, 0x90, 0xF0, 0x10, 0x10, /* 4 */
    0xF0, 0x80, 0xF0, 0x10, 0xF0, /* 5 */
    0xF0, 0x80, 0xF0, 0x90, 0xF0, /* 6 */
    0xF0, 0x10, 0x20, 0x40, 0x40, /* 7 */
    0xF0, 0x90, 0xF0, 0x90, 0xF0, /* 8 */
    0xF0, 0x90, 0xF0, 0x10, 0xF0, /* 9 */
    0xF0, 0x90, 0xF0, 0x90, 0x90, /* A */
    0xE0, 0x90, 0xE0, 0x90, 0xE0, /* B */
    0xF0, 0x80, 0x80, 0x80, 0xF0, /* C */
    0xE0, 0x90, 0x90, 0x90, 0xE0, /* D */
    0xF0, 0x80, 0xF0, 0x80, 0xF0, /* E */
    0xF0, 0x80, 0xF0, 0x80, 0x80  /* F */
};

typedef struct {
    uint8_t mem[CHIP8_MEM_SIZE];
    uint8_t v[16];
    uint16_t index_reg;
    uint16_t pc;
    uint16_t stack[16];
    uint8_t sp;
    uint8_t delay_timer;
    uint8_t sound_timer;
    uint8_t vram[CHIP8_W * CHIP8_H];
    uint8_t keys[16];
    uint8_t key_hold[16];
    uint32_t rng;
    uint32_t opcodes_executed;
    uint32_t tones_played;
    uint32_t frames;
} Chip8;

static void emit_op(Chip8 *vm, uint16_t *addr, uint16_t op) {
    if ((size_t)(*addr) + 1u < CHIP8_MEM_SIZE) {
        vm->mem[*addr] = (uint8_t)(op >> 8);
        vm->mem[*addr + 1u] = (uint8_t)(op & 0xFFu);
        *addr = (uint16_t)(*addr + 2u);
    }
}

/* Builds an original, playable CHIP-8 bytecode ROM ("Rustic Breakout") directly into `0x200`:
 *   V0..V2 : scratch / BCD digits (safe for FX65!)
 *   V3, V4 : ball X (2..60), ball Y (7..25)
 *   V5, V6 : ball dX (+1 / -1), ball dY (+1 / -1)
 *   V7, V8 : paddle X (2..54), paddle Y (28)
 *   V9     : score (0..99, rendered inside CHIP-8 VRAM using FX33 + FX29!)
 *   VA     : scratch (key index / timer value)
 *   VB..VD : score display coordinates (54, 59, 1) */
static void load_rustic_breakout_rom(Chip8 *vm) {
    /* Place sprites at 0x320: ball (2x2), paddle (8x2), top bumper brick (8x2). */
    vm->mem[CHIP8_SPRITE_BASE + 0u] = 0xC0u;
    vm->mem[CHIP8_SPRITE_BASE + 1u] = 0xC0u;
    vm->mem[CHIP8_SPRITE_BASE + 2u] = 0xFFu;
    vm->mem[CHIP8_SPRITE_BASE + 3u] = 0xFFu;
    vm->mem[CHIP8_SPRITE_BASE + 4u] = 0xFFu;
    vm->mem[CHIP8_SPRITE_BASE + 5u] = 0x99u;

    /* Helper subroutine at 0x2E0: XOR 2-digit BCD score (V9) at (VB=54, VD=1) and (VC=59, VD=1). */
    const uint16_t sub_score = 0x2E0u;
    uint16_t sa = sub_score;
    emit_op(vm, &sa, (uint16_t)(0xA000u | CHIP8_BCD_BASE)); /* LD I, 0x330 */
    emit_op(vm, &sa, 0xF933u);                              /* LD B, V9 (BCD -> mem[I..I+2]) */
    emit_op(vm, &sa, 0xF265u);                              /* LD V0..V2, [I] (V1=tens, V2=ones) */
    emit_op(vm, &sa, 0xF129u);                              /* LD I, FONT(V1) */
    emit_op(vm, &sa, 0xDBD5u);                              /* DRW VB, VD, 5 */
    emit_op(vm, &sa, 0xF229u);                              /* LD I, FONT(V2) */
    emit_op(vm, &sa, 0xDCD5u);                              /* DRW VC, VD, 5 */
    emit_op(vm, &sa, 0x00EEu);                              /* RET */

    uint16_t pc = CHIP8_PROG_BASE;
    emit_op(vm, &pc, 0x00E0u); /* CLS */

    /* Initialize game state registers. */
    emit_op(vm, &pc, 0x631Cu); /* LD V3, 28 (ball X) */
    emit_op(vm, &pc, 0x640Cu); /* LD V4, 12 (ball Y) */
    emit_op(vm, &pc, 0x6501u); /* LD V5, +1 (dX) */
    emit_op(vm, &pc, 0x6601u); /* LD V6, +1 (dY) */
    emit_op(vm, &pc, 0x6716u); /* LD V7, 22 (paddle X, step 4 in 2..54) */
    emit_op(vm, &pc, 0x681Cu); /* LD V8, 28 (paddle Y) */
    emit_op(vm, &pc, 0x6900u); /* LD V9, 0  (score) */
    emit_op(vm, &pc, 0x6B36u); /* LD VB, 54 (score tens X) */
    emit_op(vm, &pc, 0x6C3Bu); /* LD VC, 59 (score ones X) */
    emit_op(vm, &pc, 0x6D01u); /* LD VD, 1  (score Y) */

    /* Draw 4 decorative top bumper bricks at y=3 (x=4, 15, 26, 37). */
    emit_op(vm, &pc, (uint16_t)(0xA000u | (CHIP8_SPRITE_BASE + 4u)));
    emit_op(vm, &pc, 0x6103u); /* LD V1, 3 */
    emit_op(vm, &pc, 0x6004u);
    emit_op(vm, &pc, 0xD012u);
    emit_op(vm, &pc, 0x600Fu);
    emit_op(vm, &pc, 0xD012u);
    emit_op(vm, &pc, 0x601Au);
    emit_op(vm, &pc, 0xD012u);
    emit_op(vm, &pc, 0x6025u);
    emit_op(vm, &pc, 0xD012u);

    /* Draw initial paddle, ball, and BCD score. */
    emit_op(vm, &pc, (uint16_t)(0xA000u | (CHIP8_SPRITE_BASE + 2u)));
    emit_op(vm, &pc, 0xD782u); /* DRW V7, V8, 2 (paddle) */
    emit_op(vm, &pc, (uint16_t)(0xA000u | CHIP8_SPRITE_BASE));
    emit_op(vm, &pc, 0xD342u); /* DRW V3, V4, 2 (ball) */
    emit_op(vm, &pc, (uint16_t)(0x2000u | sub_score)); /* CALL draw_score */

    /* Main frame loop: wait for delay timer tick, update paddle/ball/bounces/score. */
    uint16_t loop_addr = pc;
    emit_op(vm, &pc, 0x6A01u); /* LD VA, 1 */
    emit_op(vm, &pc, 0xFA15u); /* LD DT, VA */
    uint16_t wait_dt = pc;
    emit_op(vm, &pc, 0xFA07u); /* LD VA, DT */
    emit_op(vm, &pc, 0x3A00u); /* SE VA, 0 */
    emit_op(vm, &pc, (uint16_t)(0x1000u | wait_dt)); /* JP wait_dt */

    /* Erase previous ball & paddle via XOR. */
    emit_op(vm, &pc, (uint16_t)(0xA000u | CHIP8_SPRITE_BASE));
    emit_op(vm, &pc, 0xD342u);
    emit_op(vm, &pc, (uint16_t)(0xA000u | (CHIP8_SPRITE_BASE + 2u)));
    emit_op(vm, &pc, 0xD782u);

    /* Read CHIP-8 key 4 (LEFT): if pressed and V7 != 2, V7 -= 4. */
    emit_op(vm, &pc, 0x6A04u); /* LD VA, 4 */
    emit_op(vm, &pc, 0xEAA1u); /* SKNP VA */
    uint16_t jp_left_done = pc;
    emit_op(vm, &pc, 0x0000u); /* placeholder JP left_done if skipped? Wait: SKNP skips next if NOT pressed! */
    /* Correct sequence with SKP/SKNP:
     *   EXA1 (SKNP VA) skips the NEXT 1 instruction if key is NOT pressed.
     *   So place `JP do_left` right after `EXA1`, followed by `JP check_right`! */
    pc = jp_left_done;
    uint16_t do_left_addr = (uint16_t)(pc + 4u);
    uint16_t check_right_addr = (uint16_t)(pc + 8u);
    emit_op(vm, &pc, (uint16_t)(0x1000u | do_left_addr));
    emit_op(vm, &pc, (uint16_t)(0x1000u | check_right_addr));
    /* do_left_addr: */
    emit_op(vm, &pc, 0x3702u); /* SE V7, 2 (skip decrement if at left wall) */
    emit_op(vm, &pc, 0x77FCu); /* ADD V7, -4 */

    /* check_right_addr: Read CHIP-8 key 6 (RIGHT): if pressed and V7 != 54, V7 += 4. */
    emit_op(vm, &pc, 0x6A06u); /* LD VA, 6 */
    emit_op(vm, &pc, 0xEAA1u); /* SKNP VA */
    uint16_t do_right_addr = (uint16_t)(pc + 4u);
    uint16_t move_ball_addr = (uint16_t)(pc + 8u);
    emit_op(vm, &pc, (uint16_t)(0x1000u | do_right_addr));
    emit_op(vm, &pc, (uint16_t)(0x1000u | move_ball_addr));
    /* do_right_addr: */
    emit_op(vm, &pc, 0x3736u); /* SE V7, 54 (skip increment if at right wall) */
    emit_op(vm, &pc, 0x7704u); /* ADD V7, +4 */

    /* move_ball_addr: advance ball X += dX, Y += dY. */
    emit_op(vm, &pc, 0x8354u); /* ADD V3, V5 */
    emit_op(vm, &pc, 0x8464u); /* ADD V4, V6 */

    /* Left wall bounce (V3 == 2 -> dX = +1, sound = 2). */
    emit_op(vm, &pc, 0x4302u); /* SNE V3, 2 */
    emit_op(vm, &pc, 0x6501u); /* LD V5, +1 */

    /* Right wall bounce (V3 == 60 -> dX = -1). */
    emit_op(vm, &pc, 0x433Cu); /* SNE V3, 60 */
    emit_op(vm, &pc, 0x65FFu); /* LD V5, -1 */

    /* Top bumper bounce (V4 == 7 -> dY = +1, increment score, trigger sound timer!). */
    emit_op(vm, &pc, 0x3407u); /* SE V4, 7 */
    uint16_t skip_top = (uint16_t)(pc + 14u);
    emit_op(vm, &pc, (uint16_t)(0x1000u | skip_top));
    emit_op(vm, &pc, 0x6601u); /* LD V6, +1 */
    emit_op(vm, &pc, (uint16_t)(0x2000u | sub_score)); /* erase old score */
    emit_op(vm, &pc, 0x7901u); /* ADD V9, 1 */
    emit_op(vm, &pc, (uint16_t)(0x2000u | sub_score)); /* draw new score */
    emit_op(vm, &pc, 0x6A03u); /* LD VA, 3 */
    emit_op(vm, &pc, 0xFA18u); /* LD ST, VA -> triggers audio beep! */

    /* Bottom paddle zone bounce (V4 == 25 -> dY = -1, increment score, trigger sound timer!). */
    emit_op(vm, &pc, 0x3419u); /* SE V4, 25 */
    uint16_t skip_bot = (uint16_t)(pc + 14u);
    emit_op(vm, &pc, (uint16_t)(0x1000u | skip_bot));
    emit_op(vm, &pc, 0x66FFu); /* LD V6, -1 */
    emit_op(vm, &pc, (uint16_t)(0x2000u | sub_score)); /* erase old score */
    emit_op(vm, &pc, 0x7901u); /* ADD V9, 1 */
    emit_op(vm, &pc, (uint16_t)(0x2000u | sub_score)); /* draw new score */
    emit_op(vm, &pc, 0x6A04u); /* LD VA, 4 */
    emit_op(vm, &pc, 0xFA18u); /* LD ST, VA -> triggers audio beep! */

    /* Redraw updated paddle & ball, then loop. */
    emit_op(vm, &pc, (uint16_t)(0xA000u | (CHIP8_SPRITE_BASE + 2u)));
    emit_op(vm, &pc, 0xD782u);
    emit_op(vm, &pc, (uint16_t)(0xA000u | CHIP8_SPRITE_BASE));
    emit_op(vm, &pc, 0xD342u);
    emit_op(vm, &pc, (uint16_t)(0x1000u | loop_addr));
}

static void chip8_reset(Chip8 *vm) {
    memset(vm, 0, sizeof(*vm));
    memcpy(&vm->mem[CHIP8_FONT_BASE], CHIP8_FONT, sizeof(CHIP8_FONT));
    vm->pc = CHIP8_PROG_BASE;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        vm->rng = (uint32_t)(ts.tv_nsec ^ (ts.tv_sec << 7)) | 1u;
    } else {
        vm->rng = 0xC118CAFEu;
    }
    load_rustic_breakout_rom(vm);
}

static uint8_t chip8_rand_byte(Chip8 *vm) {
    uint32_t x = vm->rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    vm->rng = x ? x : 0xA5A55A5Au;
    return (uint8_t)(vm->rng & 0xFFu);
}

static void chip8_step(Chip8 *vm) {
    if (vm->pc + 1u >= CHIP8_MEM_SIZE) {
        vm->pc = CHIP8_PROG_BASE;
        return;
    }
    uint16_t op = (uint16_t)(((uint16_t)vm->mem[vm->pc] << 8) | (uint16_t)vm->mem[vm->pc + 1u]);
    vm->pc = (uint16_t)(vm->pc + 2u);
    vm->opcodes_executed += 1u;

    uint16_t nnn = (uint16_t)(op & 0x0FFFu);
    uint8_t n = (uint8_t)(op & 0x000Fu);
    uint8_t x = (uint8_t)((op >> 8) & 0x0Fu);
    uint8_t y = (uint8_t)((op >> 4) & 0x0Fu);
    uint8_t kk = (uint8_t)(op & 0x00FFu);

    switch (op & 0xF000u) {
    case 0x0000u:
        if (op == 0x00E0u) {
            memset(vm->vram, 0, sizeof(vm->vram));
        } else if (op == 0x00EEu && vm->sp > 0u) {
            vm->sp -= 1u;
            vm->pc = vm->stack[vm->sp];
        }
        break;
    case 0x1000u:
        vm->pc = nnn;
        break;
    case 0x2000u:
        if (vm->sp < 16u) {
            vm->stack[vm->sp++] = vm->pc;
            vm->pc = nnn;
        }
        break;
    case 0x3000u:
        if (vm->v[x] == kk) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        }
        break;
    case 0x4000u:
        if (vm->v[x] != kk) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        }
        break;
    case 0x5000u:
        if (n == 0u && vm->v[x] == vm->v[y]) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        }
        break;
    case 0x6000u:
        vm->v[x] = kk;
        break;
    case 0x7000u:
        vm->v[x] = (uint8_t)(vm->v[x] + kk);
        break;
    case 0x8000u:
        switch (n) {
        case 0x0u:
            vm->v[x] = vm->v[y];
            break;
        case 0x1u:
            vm->v[x] |= vm->v[y];
            break;
        case 0x2u:
            vm->v[x] &= vm->v[y];
            break;
        case 0x3u:
            vm->v[x] ^= vm->v[y];
            break;
        case 0x4u: {
            uint16_t sum = (uint16_t)vm->v[x] + (uint16_t)vm->v[y];
            vm->v[0xFu] = sum > 255u ? 1u : 0u;
            vm->v[x] = (uint8_t)(sum & 0xFFu);
            break;
        }
        case 0x5u:
            vm->v[0xFu] = vm->v[x] >= vm->v[y] ? 1u : 0u;
            vm->v[x] = (uint8_t)(vm->v[x] - vm->v[y]);
            break;
        case 0x6u:
            vm->v[0xFu] = vm->v[x] & 1u;
            vm->v[x] >>= 1;
            break;
        case 0x7u:
            vm->v[0xFu] = vm->v[y] >= vm->v[x] ? 1u : 0u;
            vm->v[x] = (uint8_t)(vm->v[y] - vm->v[x]);
            break;
        case 0xEu:
            vm->v[0xFu] = (vm->v[x] >> 7) & 1u;
            vm->v[x] <<= 1;
            break;
        default:
            break;
        }
        break;
    case 0x9000u:
        if (n == 0u && vm->v[x] != vm->v[y]) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        }
        break;
    case 0xA000u:
        vm->index_reg = nnn;
        break;
    case 0xB000u:
        vm->pc = (uint16_t)((nnn + (uint16_t)vm->v[0]) & 0x0FFFu);
        break;
    case 0xC000u:
        vm->v[x] = (uint8_t)(chip8_rand_byte(vm) & kk);
        break;
    case 0xD000u: {
        uint8_t vx = vm->v[x] % CHIP8_W;
        uint8_t vy = vm->v[y] % CHIP8_H;
        vm->v[0xFu] = 0u;
        for (uint8_t row = 0u; row < n; ++row) {
            if ((size_t)vm->index_reg + (size_t)row >= CHIP8_MEM_SIZE) {
                break;
            }
            uint8_t sprite = vm->mem[vm->index_reg + row];
            uint32_t py = (uint32_t)(vy + row) % CHIP8_H;
            for (uint8_t col = 0u; col < 8u; ++col) {
                if ((sprite & (0x80u >> col)) != 0u) {
                    uint32_t px = (uint32_t)(vx + col) % CHIP8_W;
                    size_t idx = (size_t)py * CHIP8_W + (size_t)px;
                    if (vm->vram[idx] != 0u) {
                        vm->v[0xFu] = 1u;
                    }
                    vm->vram[idx] ^= 1u;
                }
            }
        }
        break;
    }
    case 0xE000u: {
        uint8_t k = vm->v[x] & 0x0Fu;
        if (kk == 0x9Eu && vm->keys[k] != 0u) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        } else if (kk == 0xA1u && vm->keys[k] == 0u) {
            vm->pc = (uint16_t)(vm->pc + 2u);
        }
        break;
    }
    case 0xF000u:
        switch (kk) {
        case 0x07u:
            vm->v[x] = vm->delay_timer;
            break;
        case 0x15u:
            vm->delay_timer = vm->v[x];
            break;
        case 0x18u: {
            uint8_t prev = vm->sound_timer;
            vm->sound_timer = vm->v[x];
            if (vm->sound_timer > 0u && prev == 0u) {
                uint32_t freq = vm->v[x] >= 4u ? 880u : 660u;
                if (rustic_audio_tone(freq, 30u) == 0) {
                    vm->tones_played += 1u;
                }
            }
            break;
        }
        case 0x1Eu:
            vm->index_reg = (uint16_t)((vm->index_reg + (uint16_t)vm->v[x]) & 0x0FFFu);
            break;
        case 0x29u:
            vm->index_reg = (uint16_t)(CHIP8_FONT_BASE + (uint16_t)(vm->v[x] & 0x0Fu) * 5u);
            break;
        case 0x33u:
            if ((size_t)vm->index_reg + 2u < CHIP8_MEM_SIZE) {
                uint8_t val = vm->v[x];
                vm->mem[vm->index_reg] = (uint8_t)(val / 100u);
                vm->mem[vm->index_reg + 1u] = (uint8_t)((val / 10u) % 10u);
                vm->mem[vm->index_reg + 2u] = (uint8_t)(val % 10u);
            }
            break;
        case 0x55u:
            for (uint8_t i = 0u; i <= x; ++i) {
                if ((size_t)vm->index_reg + (size_t)i < CHIP8_MEM_SIZE) {
                    vm->mem[vm->index_reg + i] = vm->v[i];
                }
            }
            break;
        case 0x65u:
            for (uint8_t i = 0u; i <= x; ++i) {
                if ((size_t)vm->index_reg + (size_t)i < CHIP8_MEM_SIZE) {
                    vm->v[i] = vm->mem[vm->index_reg + i];
                }
            }
            break;
        default:
            break;
        }
        break;
    default:
        break;
    }
}

/* ---------- 96x64 Retro Phosphor CRT Canvas Rendering ---------- */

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
    for (uint32_t dy = 0u; dy < h; ++dy) {
        for (uint32_t dx = 0u; dx < w; ++dx) {
            put_px(rgba, x0 + dx, y0 + dy, r, g, b);
        }
    }
}

static void stroke_rect(
    uint8_t *rgba,
    uint32_t x0,
    uint32_t y0,
    uint32_t w,
    uint32_t h,
    uint8_t r,
    uint8_t g,
    uint8_t b
) {
    fill_rect(rgba, x0, y0, w, 1u, r, g, b);
    fill_rect(rgba, x0, y0 + h - 1u, w, 1u, r, g, b);
    fill_rect(rgba, x0, y0, 1u, h, r, g, b);
    fill_rect(rgba, x0 + w - 1u, y0, 1u, h, r, g, b);
}

/* Crisp 3x5 micro-glyphs for bezel labels & buttons (rows packed in low 3 bits). */
static void draw_micro_char(
    uint8_t *rgba,
    uint32_t ox,
    uint32_t oy,
    char ch,
    uint8_t r,
    uint8_t g,
    uint8_t b
) {
    uint8_t rows[5] = { 0, 0, 0, 0, 0 };
    switch (ch) {
    case 'C': rows[0]=7; rows[1]=4; rows[2]=4; rows[3]=4; rows[4]=7; break;
    case 'H': rows[0]=5; rows[1]=5; rows[2]=7; rows[3]=5; rows[4]=5; break;
    case 'I': rows[0]=7; rows[1]=2; rows[2]=2; rows[3]=2; rows[4]=7; break;
    case 'P': rows[0]=7; rows[1]=5; rows[2]=7; rows[3]=4; rows[4]=4; break;
    case '8': rows[0]=7; rows[1]=5; rows[2]=7; rows[3]=5; rows[4]=7; break;
    case 'L': rows[0]=4; rows[1]=4; rows[2]=4; rows[3]=4; rows[4]=7; break;
    case 'E': rows[0]=7; rows[1]=4; rows[2]=6; rows[3]=4; rows[4]=7; break;
    case 'F': rows[0]=7; rows[1]=4; rows[2]=6; rows[3]=4; rows[4]=4; break;
    case 'T': rows[0]=7; rows[1]=2; rows[2]=2; rows[3]=2; rows[4]=2; break;
    case 'R': rows[0]=7; rows[1]=5; rows[2]=6; rows[3]=5; rows[4]=5; break;
    case 'G': rows[0]=7; rows[1]=4; rows[2]=5; rows[3]=5; rows[4]=7; break;
    case 'S': rows[0]=7; rows[1]=4; rows[2]=7; rows[3]=1; rows[4]=7; break;
    case 'A': rows[0]=2; rows[1]=5; rows[2]=7; rows[3]=5; rows[4]=5; break;
    case 'V': rows[0]=5; rows[1]=5; rows[2]=5; rows[3]=5; rows[4]=2; break;
    case 'O': rows[0]=7; rows[1]=5; rows[2]=5; rows[3]=5; rows[4]=7; break;
    case 'K': rows[0]=5; rows[1]=5; rows[2]=6; rows[3]=5; rows[4]=5; break;
    case '<': rows[0]=1; rows[1]=2; rows[2]=4; rows[3]=2; rows[4]=1; break;
    case '>': rows[0]=4; rows[1]=2; rows[2]=1; rows[3]=2; rows[4]=4; break;
    case '-': rows[0]=0; rows[1]=0; rows[2]=7; rows[3]=0; rows[4]=0; break;
    case '0': rows[0]=7; rows[1]=5; rows[2]=5; rows[3]=5; rows[4]=7; break;
    case '1': rows[0]=2; rows[1]=6; rows[2]=2; rows[3]=2; rows[4]=7; break;
    case '2': rows[0]=7; rows[1]=1; rows[2]=7; rows[3]=4; rows[4]=7; break;
    case '3': rows[0]=7; rows[1]=1; rows[2]=7; rows[3]=1; rows[4]=7; break;
    case '4': rows[0]=5; rows[1]=5; rows[2]=7; rows[3]=1; rows[4]=1; break;
    case '5': rows[0]=7; rows[1]=4; rows[2]=7; rows[3]=1; rows[4]=7; break;
    case '6': rows[0]=7; rows[1]=4; rows[2]=7; rows[3]=5; rows[4]=7; break;
    case '7': rows[0]=7; rows[1]=1; rows[2]=2; rows[3]=2; rows[4]=2; break;
    case '9': rows[0]=7; rows[1]=5; rows[2]=7; rows[3]=1; rows[4]=7; break;
    default: break;
    }
    for (uint32_t ry = 0u; ry < 5u; ++ry) {
        for (uint32_t rx = 0u; rx < 3u; ++rx) {
            if (((rows[ry] >> (2u - rx)) & 1u) != 0u) {
                put_px(rgba, ox + rx, oy + ry, r, g, b);
            }
        }
    }
}

static void draw_micro_text(
    uint8_t *rgba,
    uint32_t x,
    uint32_t y,
    const char *s,
    uint8_t r,
    uint8_t g,
    uint8_t b
) {
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        draw_micro_char(rgba, x + (uint32_t)i * 4u, y, s[i], r, g, b);
    }
}

static void render_frame(
    uint8_t *rgba,
    const Chip8 *vm,
    uint32_t best_score,
    uint32_t save_flash,
    uint32_t active_btn
) {
    /* 1. Deep dark slate console cabinet background. */
    fill_rect(rgba, 0u, 0u, CANVAS_W, CANVAS_H, 11u, 18u, 32u);

    /* 2. Top status header: "CHIP-8" on left, "S:NN" + SAVED/SND LED on right. */
    fill_rect(rgba, 0u, 0u, CANVAS_W, 8u, 15u, 23u, 42u);
    draw_micro_text(rgba, 3u, 2u, "CHIP-8", 74u, 222u, 128u);

    char score_txt[8];
    uint32_t shown_score = (uint32_t)vm->v[9];
    if (best_score > shown_score) {
        shown_score = best_score;
    }
    snprintf(score_txt, sizeof(score_txt), "%02u", shown_score % 100u);
    draw_micro_text(rgba, 62u, 2u, score_txt, 250u, 204u, 21u);

    if (save_flash > 0u) {
        fill_rect(rgba, 75u, 1u, 18u, 6u, 14u, 116u, 144u);
        draw_micro_text(rgba, 78u, 2u, "SAV", 224u, 242u, 254u);
    } else if (vm->sound_timer > 0u) {
        fill_rect(rgba, 75u, 1u, 18u, 6u, 217u, 119u, 6u);
        draw_micro_text(rgba, 78u, 2u, "SND", 254u, 249u, 195u);
    } else {
        fill_rect(rgba, 75u, 1u, 18u, 6u, 21u, 128u, 61u);
        draw_micro_text(rgba, 78u, 2u, "C11", 220u, 252u, 231u);
    }

    /* 3. Center 64x32 CHIP-8 CRT display (canvas x=16..80, y=10..42) + glowing bezel. */
    uint8_t br = save_flash > 0u ? 56u : (vm->sound_timer > 0u ? 251u : 16u);
    uint8_t bg = save_flash > 0u ? 189u : (vm->sound_timer > 0u ? 191u : 185u);
    uint8_t bb = save_flash > 0u ? 248u : (vm->sound_timer > 0u ? 36u : 129u);
    stroke_rect(rgba, 15u, 9u, CHIP8_W + 2u, CHIP8_H + 2u, br, bg, bb);

    for (uint32_t py = 0u; py < CHIP8_H; ++py) {
        for (uint32_t px = 0u; px < CHIP8_W; ++px) {
            uint8_t lit = vm->vram[py * CHIP8_W + px];
            if (lit != 0u) {
                if (py < 7u && px >= 50u) {
                    /* Score HUD digits inside CHIP-8 VRAM in bright amber. */
                    put_px(rgba, 16u + px, 10u + py, 250u, 204u, 21u);
                } else if (py >= 27u) {
                    /* Player paddle in bright cyan-emerald. */
                    put_px(rgba, 16u + px, 10u + py, 56u, 189u, 248u);
                } else {
                    /* CRT phosphor green ball & bumper bricks. */
                    put_px(rgba, 16u + px, 10u + py, 74u, 222u, 128u);
                }
            } else {
                uint8_t scan = (py & 1u) ? 7u : 4u;
                put_px(rgba, 16u + px, 10u + py, scan, (uint8_t)(22u + scan), 15u);
            }
        }
    }

    /* 4. Decorative side CRT telemetry bars (left: PC meter, right: Audio/Key LEDs). */
    fill_rect(rgba, 3u, 10u, 9u, 32u, 15u, 23u, 42u);
    uint32_t bar_h = 4u + ((vm->opcodes_executed >> 4) % 24u);
    fill_rect(rgba, 5u, 40u - bar_h, 5u, bar_h, 34u, 197u, 94u);

    fill_rect(rgba, 84u, 10u, 9u, 32u, 15u, 23u, 42u);
    fill_rect(rgba, 86u, 13u, 5u, 5u, vm->keys[4] ? 56u : 30u, vm->keys[4] ? 189u : 41u, vm->keys[4] ? 248u : 59u);
    fill_rect(rgba, 86u, 21u, 5u, 5u, vm->keys[6] ? 56u : 30u, vm->keys[6] ? 189u : 41u, vm->keys[6] ? 248u : 59u);
    fill_rect(rgba, 86u, 29u, 5u, 5u, vm->tones_played > 0u ? 250u : 30u, vm->tones_played > 0u ? 204u : 41u, vm->tones_played > 0u ? 21u : 59u);

    /* 5. Bottom interactive button bar (canvas y=47..60, matches semantic buttons 1:1). */
    fill_rect(rgba, 0u, 45u, CANVAS_W, 19u, 15u, 23u, 42u);

    /* [LEFT] x=3..23 */
    fill_rect(rgba, 3u, 47u, 20u, 13u, active_btn == NODE_LEFT ? 56u : 30u, active_btn == NODE_LEFT ? 189u : 58u, active_btn == NODE_LEFT ? 248u : 138u);
    stroke_rect(rgba, 3u, 47u, 20u, 13u, 96u, 165u, 250u);
    draw_micro_text(rgba, 7u, 51u, "<LT", 248u, 250u, 252u);

    /* [RIGHT] x=26..46 */
    fill_rect(rgba, 26u, 47u, 20u, 13u, active_btn == NODE_RIGHT ? 56u : 30u, active_btn == NODE_RIGHT ? 189u : 58u, active_btn == NODE_RIGHT ? 248u : 138u);
    stroke_rect(rgba, 26u, 47u, 20u, 13u, 96u, 165u, 250u);
    draw_micro_text(rgba, 30u, 51u, "RT>", 248u, 250u, 252u);

    /* [RESET] x=49..69 */
    fill_rect(rgba, 49u, 47u, 20u, 13u, active_btn == NODE_RESET ? 245u : 146u, active_btn == NODE_RESET ? 158u : 64u, active_btn == NODE_RESET ? 11u : 14u);
    stroke_rect(rgba, 49u, 47u, 20u, 13u, 251u, 191u, 36u);
    draw_micro_text(rgba, 53u, 51u, "RST", 254u, 249u, 195u);

    /* [SAVE] x=72..92 */
    fill_rect(rgba, 72u, 47u, 20u, 13u, active_btn == NODE_SAVE ? 16u : 6u, active_btn == NODE_SAVE ? 185u : 95u, active_btn == NODE_SAVE ? 129u : 70u);
    stroke_rect(rgba, 72u, 47u, 20u, 13u, 52u, 211u, 153u);
    draw_micro_text(rgba, 76u, 51u, "SAV", 236u, 253u, 245u);
}

/* ---------- C11 POSIX stdio + dirent High-Score Persistence ---------- */

static uint32_t load_best_score_posix(void) {
    FILE *fp = fopen(SCORE_PATH, "r");
    if (fp == NULL) {
        return 0u;
    }
    char buf[256];
    size_t n = fread(buf, 1u, sizeof(buf) - 1u, fp);
    fclose(fp);
    buf[n] = '\0';
    /* Parse `best=<num>` if present. */
    for (size_t i = 0u; i + 5u < n; ++i) {
        if (strncmp(&buf[i], "best=", 5u) == 0) {
            uint32_t val = 0u;
            for (size_t k = i + 5u; k < n && buf[k] >= '0' && buf[k] <= '9'; ++k) {
                val = val * 10u + (uint32_t)(buf[k] - '0');
            }
            return val;
        }
    }
    return 0u;
}

static uint32_t count_home_files_posix(int *found_score_file) {
    *found_score_file = 0;
    DIR *dir = opendir(HOME_DIR);
    if (dir == NULL) {
        return 0u;
    }
    uint32_t count = 0u;
    const struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        count += 1u;
        if (strcmp(ent->d_name, "chip8-score.txt") == 0) {
            *found_score_file = 1;
        }
    }
    closedir(dir);
    return count;
}

static int save_score_posix(const Chip8 *vm, uint32_t *best_score) {
    uint32_t cur = (uint32_t)vm->v[9];
    if (cur > *best_score) {
        *best_score = cur;
    }

    char payload[256];
    int len = snprintf(
        payload,
        sizeof(payload),
        "CHIP8_C11 score=%u best=%u frames=%u opcodes=%u tones=%u paddle_x=%u\n",
        cur,
        *best_score,
        vm->frames,
        vm->opcodes_executed,
        vm->tones_played,
        (uint32_t)vm->v[7]
    );
    if (len <= 0) {
        return -1;
    }
    size_t write_len = (size_t)len < sizeof(payload) ? (size_t)len : (sizeof(payload) - 1u);

    FILE *fp = fopen(SCORE_PATH, "w");
    if (fp == NULL) {
        printf("CHIP8_C11 save_err=fopen_w errno=%d\n", rustic_errno());
        return -1;
    }
    size_t written = fwrite(payload, 1u, write_len, fp);
    fflush(fp);
    if (fclose(fp) != 0 || written != write_len) {
        printf("CHIP8_C11 save_err=fwrite errno=%d\n", rustic_errno());
        return -1;
    }

    /* Verify POSIX fseek/ftell/fread read-back + opendir/readdir listing. */
    FILE *rfp = fopen(SCORE_PATH, "r");
    long file_sz = -1;
    char verify[256];
    size_t got = 0u;
    if (rfp != NULL) {
        if (fseek(rfp, 0L, SEEK_END) == 0) {
            file_sz = ftell(rfp);
            fseek(rfp, 0L, SEEK_SET);
        }
        got = fread(verify, 1u, sizeof(verify) - 1u, rfp);
        verify[got] = '\0';
        fclose(rfp);
    }
    int found_in_dir = 0;
    uint32_t dir_entries = count_home_files_posix(&found_in_dir);
    (void)rustic_audio_tone(1046u, 40u);
    printf(
        "CHIP8_C11 saved bytes=%ld readback=%u dir_entries=%u listed=%d score=%u best=%u\n",
        file_sz,
        (unsigned int)got,
        dir_entries,
        found_in_dir,
        cur,
        *best_score
    );
    return (file_sz == (long)write_len && got == write_len && found_in_dir == 1) ? 0 : -1;
}

int main(void) {
    size_t buf_bytes = (size_t)CANVAS_W * (size_t)CANVAS_H * 4u;
    uint8_t *rgba = (uint8_t *)malloc(buf_bytes);
    if (rgba == NULL) {
        printf("CHIP8_C11 fail=malloc\n");
        return 1;
    }

    int64_t win_res = rustic_ui_open(
        "CHIP-8 Retro VM (C11)",
        220u,
        88u,
        CANVAS_W,
        CANVAS_H,
        CANVAS_SCALE
    );
    if (win_res <= 0) {
        free(rgba);
        printf("CHIP8_C11 fail=ui_open errno=%d\n", rustic_errno());
        return 2;
    }
    uint64_t win_id = (uint64_t)win_res;

    static const struct rustic_ui_button BUTTONS[4] = {
        { NODE_LEFT, 12u, 188u, 80u, 52u, "btn_left", "LEFT" },
        { NODE_RIGHT, 104u, 188u, 80u, 52u, "btn_right", "RIGHT" },
        { NODE_RESET, 196u, 188u, 80u, 52u, "btn_reset", "RESET" },
        { NODE_SAVE, 288u, 188u, 80u, 52u, "btn_save", "SAVE" },
    };
    (void)rustic_ui_set_buttons(win_id, "CHIP-8 Retro VM (C11)", CLIENT_W, CLIENT_H, BUTTONS, 4u);

    Chip8 vm;
    chip8_reset(&vm);
    uint32_t best_score = load_best_score_posix();
    uint32_t save_flash = 0u;
    uint32_t active_btn = 0u;

    /* Run initial ROM init opcodes so bricks, paddle, ball, and score appear on frame 0. */
    for (int i = 0; i < 40; ++i) {
        chip8_step(&vm);
    }
    render_frame(rgba, &vm, best_score, save_flash, active_btn);
    if (rustic_ui_present_rgba(win_id, rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE) != 0) {
        rustic_ui_close(win_id);
        free(rgba);
        printf("CHIP8_C11 fail=present_initial\n");
        return 3;
    }
    printf("CHIP8_C11 ready best=%u pc=0x%03X\n", best_score, (unsigned int)vm.pc);

    char arg_buf[32];
    for (;;) {
        int running = 1;
        active_btn = 0u;
        for (int burst = 0; burst < 8; ++burst) {
            uint32_t node_id = 0u;
            int32_t ev = rustic_ui_poll_event_ex(win_id, &node_id, arg_buf, sizeof(arg_buf));
            if (ev == RUSTIC_UI_EVENT_CLOSE || ev < 0) {
                running = 0;
                break;
            }
            if (ev == RUSTIC_UI_EVENT_NONE) {
                break;
            }
            if (ev == RUSTIC_UI_EVENT_CLICK) {
                if (node_id == NODE_LEFT) {
                    vm.keys[4] = 1u;
                    vm.key_hold[4] = 3u;
                    active_btn = NODE_LEFT;
                } else if (node_id == NODE_RIGHT || node_id == 1u) {
                    vm.keys[6] = 1u;
                    vm.key_hold[6] = 3u;
                    active_btn = NODE_RIGHT;
                } else if (node_id == NODE_RESET) {
                    chip8_reset(&vm);
                    active_btn = NODE_RESET;
                } else if (node_id == NODE_SAVE) {
                    if (save_score_posix(&vm, &best_score) == 0) {
                        save_flash = 10u;
                    }
                    active_btn = NODE_SAVE;
                }
            } else if (ev == RUSTIC_UI_EVENT_KEY) {
                if (strcmp(arg_buf, "a") == 0 || strcmp(arg_buf, "A") == 0 || strcmp(arg_buf, "Left") == 0) {
                    vm.keys[4] = 1u;
                    vm.key_hold[4] = 3u;
                    active_btn = NODE_LEFT;
                } else if (strcmp(arg_buf, "d") == 0 || strcmp(arg_buf, "D") == 0 || strcmp(arg_buf, "Right") == 0) {
                    vm.keys[6] = 1u;
                    vm.key_hold[6] = 3u;
                    active_btn = NODE_RIGHT;
                } else if (strcmp(arg_buf, "r") == 0 || strcmp(arg_buf, "R") == 0) {
                    chip8_reset(&vm);
                    active_btn = NODE_RESET;
                } else if (strcmp(arg_buf, "s") == 0 || strcmp(arg_buf, "S") == 0) {
                    if (save_score_posix(&vm, &best_score) == 0) {
                        save_flash = 10u;
                    }
                    active_btn = NODE_SAVE;
                }
            }
        }
        if (!running) {
            break;
        }

        /* Tick CHIP-8 60 Hz timers and execute one frame's worth of CHIP-8 bytecode. */
        if (vm.delay_timer > 0u) {
            vm.delay_timer -= 1u;
        }
        if (vm.sound_timer > 0u) {
            vm.sound_timer -= 1u;
        }
        for (int s = 0; s < 48; ++s) {
            chip8_step(&vm);
        }
        vm.frames += 1u;
        if ((uint32_t)vm.v[9] > best_score) {
            best_score = (uint32_t)vm.v[9];
        }

        render_frame(rgba, &vm, best_score, save_flash, active_btn);
        if (rustic_ui_present_rgba(win_id, rgba, CANVAS_W, CANVAS_H, CANVAS_SCALE) != 0) {
            break;
        }

        for (int k = 0; k < 16; ++k) {
            if (vm.key_hold[k] > 0u) {
                vm.key_hold[k] -= 1u;
                if (vm.key_hold[k] == 0u) {
                    vm.keys[k] = 0u;
                }
            }
        }
        if (save_flash > 0u) {
            save_flash -= 1u;
        }
        rustic_sleep_ticks(3u);
    }

    rustic_ui_close(win_id);
    free(rgba);
    printf("CHIP8_C11 exit=0 frames=%u score=%u tones=%u\n", vm.frames, (unsigned int)vm.v[9], vm.tones_played);
    return 0;
}
