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


def _value_record_size(vfmt: int) -> int:
    # Each bit 0..7 in OpenType ValueFormat adds one 2-byte field.
    return bin(vfmt & 0x00FF).count("1") * 2


def _read_x_advance(buf: bytes, off: int, vfmt: int) -> int:
    if (vfmt & 0x0004) == 0:
        return 0
    # XPlacement (bit 0) and YPlacement (bit 1) precede XAdvance (bit 2).
    adv_off = off + (2 if (vfmt & 0x0001) else 0) + (2 if (vfmt & 0x0002) else 0)
    if adv_off + 2 > len(buf):
        return 0
    return struct.unpack(">h", buf[adv_off : adv_off + 2])[0]


def _parse_coverage(buf: bytes, off: int) -> list[int]:
    if off + 4 > len(buf):
        return []
    fmt, count = struct.unpack(">HH", buf[off : off + 4])
    if fmt == 1:
        end = off + 4 + count * 2
        if end > len(buf):
            return []
        return list(struct.unpack(f">{count}H", buf[off + 4 : end]))
    if fmt == 2:
        gids: list[int] = []
        pos = off + 4
        for _ in range(count):
            if pos + 6 > len(buf):
                break
            start_g, end_g, _start_cov = struct.unpack(">HHH", buf[pos : pos + 6])
            gids.extend(range(start_g, end_g + 1))
            pos += 6
        return gids
    return []


def _parse_class_def(buf: bytes, off: int, kept_gids: set[int]) -> dict[int, list[int]]:
    # Returns mapping class_id -> [gid, ...] restricted to `kept_gids`.
    by_class: dict[int, list[int]] = {}
    if off + 4 > len(buf):
        return by_class
    fmt = struct.unpack(">H", buf[off : off + 2])[0]
    assigned: set[int] = set()
    if fmt == 1 and off + 6 <= len(buf):
        start_g, count = struct.unpack(">HH", buf[off + 2 : off + 6])
        pos = off + 6
        for i in range(count):
            if pos + 2 > len(buf):
                break
            gid = start_g + i
            cls = struct.unpack(">H", buf[pos : pos + 2])[0]
            if gid in kept_gids:
                by_class.setdefault(cls, []).append(gid)
                assigned.add(gid)
            pos += 2
    elif fmt == 2:
        count = struct.unpack(">H", buf[off + 2 : off + 4])[0]
        pos = off + 4
        for _ in range(count):
            if pos + 6 > len(buf):
                break
            start_g, end_g, cls = struct.unpack(">HHH", buf[pos : pos + 6])
            for gid in kept_gids:
                if start_g <= gid <= end_g:
                    by_class.setdefault(cls, []).append(gid)
                    assigned.add(gid)
            pos += 6
    # Unlisted glyphs belong to class 0 in OpenType ClassDef.
    cls0 = [gid for gid in kept_gids if gid not in assigned]
    if cls0:
        by_class.setdefault(0, []).extend(cls0)
    return by_class


def _extract_pair_pos_subtable(
    gpos: bytes, sub_off: int, kept_gids: set[int], out: dict[tuple[int, int], int]
) -> None:
    if sub_off + 8 > len(gpos):
        return
    pos_fmt, cov_rel, vfmt1, vfmt2 = struct.unpack(">HHHH", gpos[sub_off : sub_off + 8])
    if (vfmt1 & 0x0004) == 0:
        return
    sz1 = _value_record_size(vfmt1)
    sz2 = _value_record_size(vfmt2)
    cov_gids = _parse_coverage(gpos, sub_off + cov_rel)

    if pos_fmt == 1 and sub_off + 10 <= len(gpos):
        pair_set_count = struct.unpack(">H", gpos[sub_off + 8 : sub_off + 10])[0]
        for idx in range(min(pair_set_count, len(cov_gids))):
            left = cov_gids[idx]
            if left not in kept_gids:
                continue
            ps_rel = struct.unpack(
                ">H", gpos[sub_off + 10 + idx * 2 : sub_off + 12 + idx * 2]
            )[0]
            ps_off = sub_off + ps_rel
            if ps_off + 2 > len(gpos):
                continue
            pv_count = struct.unpack(">H", gpos[ps_off : ps_off + 2])[0]
            rec_sz = 2 + sz1 + sz2
            cur = ps_off + 2
            for _ in range(pv_count):
                if cur + rec_sz > len(gpos):
                    break
                right = struct.unpack(">H", gpos[cur : cur + 2])[0]
                if right in kept_gids and (left, right) not in out:
                    val = _read_x_advance(gpos, cur + 2, vfmt1)
                    if val != 0:
                        out[(left, right)] = val
                cur += rec_sz
    elif pos_fmt == 2 and sub_off + 16 <= len(gpos):
        cdef1_rel, cdef2_rel, c1_cnt, c2_cnt = struct.unpack(
            ">HHHH", gpos[sub_off + 8 : sub_off + 16]
        )
        cov_set = set(cov_gids) & kept_gids
        c1_map = _parse_class_def(gpos, sub_off + cdef1_rel, cov_set)
        c2_map = _parse_class_def(gpos, sub_off + cdef2_rel, kept_gids)
        rec_sz = sz1 + sz2
        row_sz = c2_cnt * rec_sz
        base = sub_off + 16
        for c1, lefts in c1_map.items():
            if c1 >= c1_cnt:
                continue
            row_off = base + c1 * row_sz
            for c2, rights in c2_map.items():
                if c2 >= c2_cnt:
                    continue
                cell_off = row_off + c2 * rec_sz
                if cell_off + rec_sz > len(gpos):
                    continue
                val = _read_x_advance(gpos, cell_off, vfmt1)
                if val == 0:
                    continue
                for left in lefts:
                    for right in rights:
                        if (left, right) not in out:
                            out[(left, right)] = val


def parse_gpos_kern_pairs(gpos: bytes, kept_gids: set[int]) -> list[tuple[int, int, int]]:
    """Extracts horizontal kerning pairs from OpenType GPOS LookupType 2 (PairPos)."""
    if len(gpos) < 10:
        return []
    _major, _minor, _script_off, feat_off, lookup_list_off = struct.unpack(">HHHHH", gpos[:10])
    if feat_off + 2 > len(gpos) or lookup_list_off + 2 > len(gpos):
        return []

    # Collect lookup indices referenced by the `kern` feature.
    kern_lookups: set[int] = set()
    feat_count = struct.unpack(">H", gpos[feat_off : feat_off + 2])[0]
    for i in range(feat_count):
        rec = feat_off + 2 + i * 6
        if rec + 6 > len(gpos):
            break
        tag = gpos[rec : rec + 4]
        f_rel = struct.unpack(">H", gpos[rec + 4 : rec + 6])[0]
        if tag == b"kern":
            fo = feat_off + f_rel
            if fo + 4 <= len(gpos):
                lcnt = struct.unpack(">H", gpos[fo + 2 : fo + 4])[0]
                for j in range(lcnt):
                    lo = fo + 4 + j * 2
                    if lo + 2 <= len(gpos):
                        kern_lookups.add(struct.unpack(">H", gpos[lo : lo + 2])[0])

    lookup_count = struct.unpack(">H", gpos[lookup_list_off : lookup_list_off + 2])[0]
    target_lookups = sorted(kern_lookups) if kern_lookups else list(range(lookup_count))
    pairs: dict[tuple[int, int], int] = {}

    for lidx in target_lookups:
        if lidx >= lookup_count:
            continue
        l_rel = struct.unpack(
            ">H", gpos[lookup_list_off + 2 + lidx * 2 : lookup_list_off + 4 + lidx * 2]
        )[0]
        lo = lookup_list_off + l_rel
        if lo + 6 > len(gpos):
            continue
        ltype, _lflag, sub_cnt = struct.unpack(">HHH", gpos[lo : lo + 6])
        for s in range(sub_cnt):
            s_rel = struct.unpack(">H", gpos[lo + 6 + s * 2 : lo + 8 + s * 2])[0]
            sub_off = lo + s_rel
            if ltype == 2:
                _extract_pair_pos_subtable(gpos, sub_off, kept_gids, pairs)
            elif ltype == 9 and sub_off + 8 <= len(gpos):
                ext_fmt, ext_type, ext_rel = struct.unpack(">HHI", gpos[sub_off : sub_off + 8])
                if ext_fmt == 1 and ext_type == 2:
                    _extract_pair_pos_subtable(gpos, sub_off + ext_rel, kept_gids, pairs)

    return [(l, r, v) for (l, r), v in pairs.items() if v != 0]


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
    if keep_kern:
        raw_pairs: list[tuple[int, int, int]] = []
        if "kern" in tables:
            raw_pairs = parse_kern_format0(tables["kern"])
        if not raw_pairs and "GPOS" in tables:
            raw_pairs = parse_gpos_kern_pairs(tables["GPOS"], kept_old_gids)
        upem = struct.unpack(">H", head[18:20])[0]
        min_kern = max(1, upem // 100)  # ignore sub-0.01em adjustments (<0.15px at 14px)
        filtered = [
            (old_to_new[l], old_to_new[r], v)
            for l, r, v in raw_pairs
            if l in old_to_new and r in old_to_new and abs(v) >= min_kern
        ]
        # Cap format-0 kern subtable at 2,048 strongest pairs (~12 KiB/weight).
        if len(filtered) > 2048:
            filtered.sort(key=lambda p: abs(p[2]), reverse=True)
            filtered = filtered[:2048]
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
        default=pathlib.Path(".cache/fonts/inter-4.1/Inter-Regular.ttf"),
    )
    parser.add_argument("--sans-medium", type=pathlib.Path, default=None)
    parser.add_argument("--sans-semibold", type=pathlib.Path, default=None)
    parser.add_argument("--sans-bold", type=pathlib.Path, default=None)
    parser.add_argument(
        "--mono",
        type=pathlib.Path,
        default=pathlib.Path("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMonoNL-Regular.ttf"),
    )
    parser.add_argument("--mono-bold", type=pathlib.Path, default=None)
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path("crates/ui/assets"),
    )
    args = parser.parse_args()

    jobs: list[tuple[pathlib.Path, str, bool]] = [
        (args.sans, "rustic-sans.ttf", True),
        (args.mono, "rustic-mono.ttf", False),
    ]
    if args.sans_medium is not None:
        jobs.append((args.sans_medium, "rustic-sans-medium.ttf", True))
    if args.sans_semibold is not None:
        jobs.append((args.sans_semibold, "rustic-sans-semibold.ttf", True))
    if args.sans_bold is not None:
        jobs.append((args.sans_bold, "rustic-sans-bold.ttf", True))
    if args.mono_bold is not None:
        jobs.append((args.mono_bold, "rustic-mono-bold.ttf", False))

    total_bytes = 0
    for src, out_name, keep_kern in jobs:
        stats = subset_font(src, args.out_dir / out_name, keep_kern=keep_kern)
        total_bytes += stats["bytes"]
        print(f"{out_name}: {stats}")
    print(f"total: {total_bytes} bytes ({total_bytes / 1024.0:.1f} KiB)")


if __name__ == "__main__":
    main()
