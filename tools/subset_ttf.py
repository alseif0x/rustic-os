#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproducible zero-dependency TrueType (SFNT) font subsetter for RusticOS M51.

Extracts ASCII, Latin-1 (Spanish/Western European), Greek, common UI punctuation,
and Box Drawing/Block Element glyphs — including all transitive composite glyph
components and format-0 kerning pairs — into a compact, pure-vector `.ttf` file
with hinting instructions stripped and minimal SFNT tables (`cmap`, `glyf`,
`head`, `hhea`, `hmtx`, `kern`, `loca`, `maxp`).
"""

from __future__ import annotations

import argparse
import pathlib
import struct

ARG_1_AND_2_ARE_WORDS = 0x0001
WE_HAVE_A_SCALE = 0x0008
MORE_COMPONENTS = 0x0020
WE_HAVE_AN_X_AND_Y_SCALE = 0x0040
WE_HAVE_A_TWO_BY_TWO = 0x0080
WE_HAVE_INSTRUCTIONS = 0x0100


def default_codepoints() -> list[int]:
    cps: set[int] = set()
    cps.update(range(0x0020, 0x007F))  # Printable ASCII
    cps.update(range(0x00A0, 0x0100))  # Latin-1 Supplement (Spanish/Western Europe)
    cps.update(range(0x0370, 0x0400))  # Greek and Coptic
    cps.update(range(0x2500, 0x25A0))  # Box Drawing + Block Elements
    cps.update(
        [
            0x2013,  # EN DASH
            0x2014,  # EM DASH
            0x2018,  # LEFT SINGLE QUOTE
            0x2019,  # RIGHT SINGLE QUOTE
            0x201C,  # LEFT DOUBLE QUOTE
            0x201D,  # RIGHT DOUBLE QUOTE
            0x2022,  # BULLET
            0x2026,  # HORIZONTAL ELLIPSIS
            0x20AC,  # EURO SIGN
            0x2190,  # LEFTWARDS ARROW
            0x2191,  # UPWARDS ARROW
            0x2192,  # RIGHTWARDS ARROW
            0x2193,  # DOWNWARDS ARROW
            0x2713,  # CHECK MARK
            0x2717,  # BALLOT X
        ]
    )
    return sorted(cps)


def sfnt_checksum(data: bytes) -> int:
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    total = 0
    for i in range(0, len(padded), 4):
        total = (total + struct.unpack(">I", padded[i : i + 4])[0]) & 0xFFFFFFFF
    return total


def parse_tables(data: bytes) -> dict[str, bytes]:
    scaler, num_tables = struct.unpack(">IH", data[:6])
    if scaler not in (0x00010000, 0x74727565):
        raise ValueError(f"Unsupported SFNT scaler 0x{scaler:08x}")
    tables: dict[str, bytes] = {}
    for i in range(num_tables):
        rec = 12 + i * 16
        tag = data[rec : rec + 4].decode("latin1")
        offset, length = struct.unpack(">II", data[rec + 8 : rec + 16])
        tables[tag] = data[offset : offset + length]
    return tables


def parse_cmap_format4(cmap: bytes) -> dict[int, int]:
    num_sub = struct.unpack(">H", cmap[2:4])[0]
    sub_off = None
    for i in range(num_sub):
        rec = 4 + i * 8
        platform, encoding, offset = struct.unpack(">HHI", cmap[rec : rec + 8])
        fmt = struct.unpack(">H", cmap[offset : offset + 2])[0]
        if fmt == 4 and (platform, encoding) in ((3, 1), (0, 3), (0, 4)):
            sub_off = offset
            break
    if sub_off is None:
        for i in range(num_sub):
            rec = 4 + i * 8
            offset = struct.unpack(">I", cmap[rec + 4 : rec + 8])[0]
            if struct.unpack(">H", cmap[offset : offset + 2])[0] == 4:
                sub_off = offset
                break
    if sub_off is None:
        raise ValueError("No format-4 cmap subtable found")

    seg_count = struct.unpack(">H", cmap[sub_off + 6 : sub_off + 8])[0] // 2
    end_off = sub_off + 14
    start_off = end_off + seg_count * 2 + 2
    delta_off = start_off + seg_count * 2
    range_off = delta_off + seg_count * 2

    mapping: dict[int, int] = {}
    for seg in range(seg_count):
        end_c = struct.unpack(">H", cmap[end_off + seg * 2 : end_off + seg * 2 + 2])[0]
        start_c = struct.unpack(">H", cmap[start_off + seg * 2 : start_off + seg * 2 + 2])[0]
        if start_c == 0xFFFF and end_c == 0xFFFF:
            break
        delta = struct.unpack(">h", cmap[delta_off + seg * 2 : delta_off + seg * 2 + 2])[0]
        ro_pos = range_off + seg * 2
        ro = struct.unpack(">H", cmap[ro_pos : ro_pos + 2])[0]
        for cp in range(start_c, end_c + 1):
            if ro == 0:
                gid = (cp + delta) & 0xFFFF
            else:
                gpos = ro_pos + ro + (cp - start_c) * 2
                raw_gid = struct.unpack(">H", cmap[gpos : gpos + 2])[0]
                gid = 0 if raw_gid == 0 else (raw_gid + delta) & 0xFFFF
            if gid != 0:
                mapping[cp] = gid
    return mapping


def parse_loca(loca: bytes, num_glyphs: int, index_to_loc_format: int) -> list[int]:
    if index_to_loc_format == 0:
        return [
            struct.unpack(">H", loca[i * 2 : i * 2 + 2])[0] * 2
            for i in range(num_glyphs + 1)
        ]
    return [
        struct.unpack(">I", loca[i * 4 : i * 4 + 4])[0]
        for i in range(num_glyphs + 1)
    ]


def composite_components(glyph_bytes: bytes) -> list[int]:
    if len(glyph_bytes) < 10:
        return []
    num_contours = struct.unpack(">h", glyph_bytes[:2])[0]
    if num_contours >= 0:
        return []
    pos = 10
    deps: list[int] = []
    while pos + 4 <= len(glyph_bytes):
        flags, child_gid = struct.unpack(">HH", glyph_bytes[pos : pos + 4])
        pos += 4
        deps.append(child_gid)
        pos += 4 if (flags & ARG_1_AND_2_ARE_WORDS) else 2
        if flags & WE_HAVE_A_SCALE:
            pos += 2
        elif flags & WE_HAVE_AN_X_AND_Y_SCALE:
            pos += 4
        elif flags & WE_HAVE_A_TWO_BY_TWO:
            pos += 8
        if not (flags & MORE_COMPONENTS):
            break
    return deps


def rewrite_glyph_bytes(glyph_bytes: bytes, gid_map: dict[int, int]) -> bytes:
    if len(glyph_bytes) < 10:
        return b""
    num_contours = struct.unpack(">h", glyph_bytes[:2])[0]
    if num_contours > 0:
        # Strip hinting bytecode instructions while preserving exact outline points.
        instr_len_pos = 10 + num_contours * 2
        if instr_len_pos + 2 > len(glyph_bytes):
            return glyph_bytes
        instr_len = struct.unpack(">H", glyph_bytes[instr_len_pos : instr_len_pos + 2])[0]
        if instr_len == 0:
            return glyph_bytes
        after_instr = instr_len_pos + 2 + instr_len
        return glyph_bytes[:instr_len_pos] + b"\x00\x00" + glyph_bytes[after_instr:]

    if num_contours < 0:
        out = bytearray(glyph_bytes[:10])
        pos = 10
        while pos + 4 <= len(glyph_bytes):
            flags, child_gid = struct.unpack(">HH", glyph_bytes[pos : pos + 4])
            new_flags = flags & ~WE_HAVE_INSTRUCTIONS
            new_child = gid_map[child_gid]
            out.extend(struct.pack(">HH", new_flags, new_child))
            pos += 4
            arg_bytes = 4 if (flags & ARG_1_AND_2_ARE_WORDS) else 2
            xform_bytes = 0
            if flags & WE_HAVE_A_SCALE:
                xform_bytes = 2
            elif flags & WE_HAVE_AN_X_AND_Y_SCALE:
                xform_bytes = 4
            elif flags & WE_HAVE_A_TWO_BY_TWO:
                xform_bytes = 8
            out.extend(glyph_bytes[pos : pos + arg_bytes + xform_bytes])
            pos += arg_bytes + xform_bytes
            if not (flags & MORE_COMPONENTS):
                break
        return bytes(out)

    return b""


def parse_kern_format0(kern: bytes) -> list[tuple[int, int, int]]:
    if len(kern) < 12:
        return []
    ver, nsub = struct.unpack(">HH", kern[:4])
    if ver != 0:
        return []
    pos = 4
    for _ in range(nsub):
        if pos + 6 > len(kern):
            break
        _sver, slen, cov = struct.unpack(">HHH", kern[pos : pos + 6])
        fmt = cov >> 8
        is_horizontal = (cov & 0x01) != 0
        if fmt == 0 and is_horizontal and pos + 14 <= len(kern):
            npairs = struct.unpack(">H", kern[pos + 6 : pos + 8])[0]
            pairs: list[tuple[int, int, int]] = []
            cur = pos + 14
            for _p in range(npairs):
                if cur + 6 > len(kern):
                    break
                left, right, val = struct.unpack(">HHh", kern[cur : cur + 6])
                pairs.append((left, right, val))
                cur += 6
            return pairs
        pos += slen
    return []


def build_cmap_format4(cp_to_new_gid: dict[int, int]) -> bytes:
    items = sorted(cp_to_new_gid.items())
    # Group into contiguous segments where both cp and gid advance by +1.
    segments: list[tuple[int, int, int]] = []
    for cp, gid in items:
        if segments and cp == segments[-1][1] + 1 and ((cp + segments[-1][2]) & 0xFFFF) == gid:
            start_c, _end_c, delta = segments[-1]
            segments[-1] = (start_c, cp, delta)
        else:
            delta = (gid - cp) & 0xFFFF
            if delta >= 0x8000:
                delta -= 0x10000
            segments.append((cp, cp, delta))
    segments.append((0xFFFF, 0xFFFF, 1))

    seg_count = len(segments)
    seg_count_x2 = seg_count * 2
    max_pow2 = 1
    entry_selector = 0
    while max_pow2 * 2 <= seg_count:
        max_pow2 *= 2
        entry_selector += 1
    search_range = max_pow2 * 2
    range_shift = seg_count_x2 - search_range

    sub_len = 14 + seg_count * 8 + 2
    sub = bytearray()
    sub.extend(
        struct.pack(
            ">HHHHHHH",
            4,
            sub_len,
            0,
            seg_count_x2,
            search_range,
            entry_selector,
            range_shift,
        )
    )
    for _start_c, end_c, _delta in segments:
        sub.extend(struct.pack(">H", end_c))
    sub.extend(struct.pack(">H", 0))  # reservedPad
    for start_c, _end_c, _delta in segments:
        sub.extend(struct.pack(">H", start_c))
    for _start_c, _end_c, delta in segments:
        sub.extend(struct.pack(">h", delta))
    for _ in segments:
        sub.extend(struct.pack(">H", 0))  # idRangeOffset = 0

    cmap = bytearray()
    cmap.extend(struct.pack(">HH", 0, 1))  # version=0, numTables=1
    cmap.extend(struct.pack(">HHI", 3, 1, 12))  # Windows Unicode BMP at offset 12
    cmap.extend(sub)
    return bytes(cmap)


def build_kern_format0(pairs: list[tuple[int, int, int]]) -> bytes | None:
    if not pairs:
        return None
    pairs_sorted = sorted(pairs, key=lambda p: (p[0] << 16) | p[1])
    npairs = len(pairs_sorted)
    max_pow2 = 1
    entry_selector = 0
    while max_pow2 * 2 <= npairs:
        max_pow2 *= 2
        entry_selector += 1
    search_range = max_pow2 * 6
    range_shift = npairs * 6 - search_range
    sub_len = 14 + npairs * 6
    if sub_len > 0xFFFF:
        return None
    out = bytearray()
    out.extend(struct.pack(">HH", 0, 1))  # version=0, nTables=1
    out.extend(struct.pack(">HHH", 0, sub_len, 0x0001))  # format 0 horizontal
    out.extend(struct.pack(">HHHH", npairs, search_range, entry_selector, range_shift))
    for left, right, val in pairs_sorted:
        out.extend(struct.pack(">HHh", left, right, val))
    return bytes(out)


def subset_font(src_path: pathlib.Path, dst_path: pathlib.Path, keep_kern: bool) -> dict[str, int]:
    raw = src_path.read_bytes()
    tables = parse_tables(raw)
    head = bytearray(tables["head"])
    hhea = bytearray(tables["hhea"])
    maxp = tables["maxp"]
    hmtx = tables["hmtx"]
    cmap = tables["cmap"]
    loca = tables["loca"]
    glyf = tables["glyf"]

    num_glyphs = struct.unpack(">H", maxp[4:6])[0]
    num_hmetrics = struct.unpack(">H", hhea[34:36])[0]
    loca_fmt = struct.unpack(">h", head[50:52])[0]
    loca_offs = parse_loca(loca, num_glyphs, loca_fmt)
    cmap_map = parse_cmap_format4(cmap)

    target_cps = default_codepoints()
    kept_old_gids: set[int] = {0}
    cp_to_old_gid: dict[int, int] = {}
    for cp in target_cps:
        gid = cmap_map.get(cp)
        if gid is not None and gid < num_glyphs:
            cp_to_old_gid[cp] = gid
            kept_old_gids.add(gid)

    # Transitively pull in all composite glyph components.
    queue = list(kept_old_gids)
    while queue:
        gid = queue.pop()
        g_bytes = glyf[loca_offs[gid] : loca_offs[gid + 1]]
        for dep in composite_components(g_bytes):
            if dep < num_glyphs and dep not in kept_old_gids:
                kept_old_gids.add(dep)
                queue.append(dep)

    ordered_old_gids = sorted(kept_old_gids)
    old_to_new = {old: new for new, old in enumerate(ordered_old_gids)}
    new_num_glyphs = len(ordered_old_gids)

    # Rebuild glyf + loca (32-bit format 1) + hmtx.
    new_glyf = bytearray()
    new_loca_offs: list[int] = []
    new_hmtx = bytearray()
    composite_count = 0

    for old_gid in ordered_old_gids:
        new_loca_offs.append(len(new_glyf))
        g_bytes = glyf[loca_offs[old_gid] : loca_offs[old_gid + 1]]
        if len(g_bytes) >= 10 and struct.unpack(">h", g_bytes[:2])[0] < 0:
            composite_count += 1
        rewritten = rewrite_glyph_bytes(g_bytes, old_to_new)
        new_glyf.extend(rewritten)
        while len(new_glyf) % 4 != 0:
            new_glyf.append(0)

        # Horizontal metrics
        if old_gid < num_hmetrics:
            adv, lsb = struct.unpack(">Hh", hmtx[old_gid * 4 : old_gid * 4 + 4])
        else:
            adv = struct.unpack(">H", hmtx[(num_hmetrics - 1) * 4 : (num_hmetrics - 1) * 4 + 2])[0]
            lsb_off = num_hmetrics * 4 + (old_gid - num_hmetrics) * 2
            lsb = struct.unpack(">h", hmtx[lsb_off : lsb_off + 2])[0]
        new_hmtx.extend(struct.pack(">Hh", adv, lsb))

    new_loca_offs.append(len(new_glyf))
    new_loca = b"".join(struct.pack(">I", off) for off in new_loca_offs)

    # Update head (indexToLocFormat = 1, checkSumAdjustment = 0), hhea, maxp.
    head[8:12] = b"\x00\x00\x00\x00"
    head[50:52] = struct.pack(">h", 1)
    hhea[34:36] = struct.pack(">H", new_num_glyphs)
    new_maxp = struct.pack(">IH", 0x00005000, new_num_glyphs)

    cp_to_new = {cp: old_to_new[old_gid] for cp, old_gid in cp_to_old_gid.items()}
    new_cmap = build_cmap_format4(cp_to_new)

    out_tables: dict[str, bytes] = {
        "cmap": new_cmap,
        "glyf": bytes(new_glyf),
        "head": bytes(head),
        "hhea": bytes(hhea),
        "hmtx": bytes(new_hmtx),
        "loca": new_loca,
        "maxp": new_maxp,
    }

    kern_count = 0
    if keep_kern and "kern" in tables:
        raw_pairs = parse_kern_format0(tables["kern"])
        filtered = [
            (old_to_new[l], old_to_new[r], v)
            for l, r, v in raw_pairs
            if l in old_to_new and r in old_to_new and v != 0
        ]
        kern_bytes = build_kern_format0(filtered)
        if kern_bytes is not None:
            out_tables["kern"] = kern_bytes
            kern_count = len(filtered)

    sorted_tags = sorted(out_tables.keys())
    nt = len(sorted_tags)
    max_pow2 = 1
    entry_selector = 0
    while max_pow2 * 2 <= nt:
        max_pow2 *= 2
        entry_selector += 1
    search_range = max_pow2 * 16
    range_shift = nt * 16 - search_range

    sfnt = bytearray()
    sfnt.extend(struct.pack(">IHHHH", 0x00010000, nt, search_range, entry_selector, range_shift))

    offset = 12 + nt * 16
    head_offset = 0
    for tag in sorted_tags:
        tbytes = out_tables[tag]
        if tag == "head":
            head_offset = offset
        sfnt.extend(tag.encode("latin1"))
        sfnt.extend(struct.pack(">III", sfnt_checksum(tbytes), offset, len(tbytes)))
        offset += (len(tbytes) + 3) & ~3

    for tag in sorted_tags:
        tbytes = out_tables[tag]
        sfnt.extend(tbytes)
        while len(sfnt) % 4 != 0:
            sfnt.append(0)

    # Compute head.checkSumAdjustment
    adj = (0xB1B0AFBA - sfnt_checksum(bytes(sfnt))) & 0xFFFFFFFF
    sfnt[head_offset + 8 : head_offset + 12] = struct.pack(">I", adj)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(bytes(sfnt))
    return {
        "bytes": len(sfnt),
        "glyphs": new_num_glyphs,
        "codepoints": len(cp_to_new),
        "composites": composite_count,
        "kern_pairs": kern_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Subset SFNT TrueType fonts for RusticOS.")
    parser.add_argument(
        "--sans",
        type=pathlib.Path,
        default=pathlib.Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    )
    parser.add_argument(
        "--mono",
        type=pathlib.Path,
        default=pathlib.Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    )
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path("crates/ui/assets"),
    )
    args = parser.parse_args()

    sans_stats = subset_font(args.sans, args.out_dir / "rustic-sans.ttf", keep_kern=True)
    mono_stats = subset_font(args.mono, args.out_dir / "rustic-mono.ttf", keep_kern=False)
    print(f"rustic-sans.ttf: {sans_stats}")
    print(f"rustic-mono.ttf: {mono_stats}")


if __name__ == "__main__":
    main()
