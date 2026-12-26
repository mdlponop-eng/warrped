"""Extract the position-independent entry-point bootstrap stub from a COFF .obj.

Usage: extract_stub.py <stub.obj> <out.bin> <out.json>

The stub is compiled with no CRT, no globals and no string literals. The only
relocations left in .text$mn are section-local REL32 calls between the stub's own
functions, which are resolved here; anything else is rejected, because the blob is
copied verbatim into the target process at a different base address.

The output JSON records the offset of the stub() function inside the blob and the
architecture, so the injector can build the tiny initial thunk and call stub().
"""
import json
import struct
import sys
from pathlib import Path

REL32 = {0x8664: 4, 0x014C: 20}
ARCH = {0x8664: 'x64', 0x014C: 'x86'}
STUB_SYMBOLS = ('stub', '_stub@4', '_stub')


def read_coff(path):
    data = Path(path).read_bytes()
    if len(data) < 20:
        raise SystemExit(f'{path}: too small for a COFF header')
    machine, sections, _ts, sym_ptr, num_syms, opt_size, _chars = \
        struct.unpack_from('<HHIIIHH', data, 0)
    if machine not in REL32:
        raise SystemExit(f'{path}: unsupported COFF machine {machine:#x}')
    pos = 20 + opt_size
    table = []
    for _ in range(sections):
        name, _vsize, _vaddr, raw_size, raw_ptr, reloc_ptr, _line_ptr, nrel, _nline, _chars = \
            struct.unpack_from('<8sIIIIIIHHI', data, pos)
        pos += 40
        table.append({
            'name': name.rstrip(b'\0').decode('latin1'),
            'raw_size': raw_size,
            'raw_ptr': raw_ptr,
            'reloc_ptr': reloc_ptr,
            'nrel': nrel,
        })
    str_base = sym_ptr + num_syms * 18
    symbols = []
    spos = sym_ptr
    for _ in range(num_syms):
        raw = data[spos:spos + 18]
        spos += 18
        if raw[:4] == b'\0\0\0\0':
            off = struct.unpack_from('<I', raw, 4)[0]
            end = data.find(b'\0', str_base + off)
            name = data[str_base + off:end].decode('latin1')
        else:
            name = raw[:8].rstrip(b'\0').decode('latin1')
        value, secnum, _typ, sclass, naux = struct.unpack_from('<IhHBB', raw, 8)
        symbols.append({'name': name, 'value': value, 'section': secnum,
                        'storage': sclass, 'aux': naux})
    return data, machine, table, symbols


def extract(obj_path, out_bin, out_json):
    data, machine, table, symbols = read_coff(obj_path)
    text_idx, text = None, None
    for i, sec in enumerate(table, start=1):
        if sec['name'] in ('.text$mn', '.text'):
            text_idx, text = i, sec
            break
    if text is None:
        raise SystemExit(f'{obj_path}: no .text section')
    code = bytearray(data[text['raw_ptr']:text['raw_ptr'] + text['raw_size']])
    rtype_wanted = REL32[machine]
    resolved = 0
    for i in range(text['nrel']):
        va, symidx, rtype = struct.unpack_from('<IIH', data, text['reloc_ptr'] + i * 10)
        sym = symbols[symidx]
        if rtype != rtype_wanted or sym['section'] != text_idx:
            raise SystemExit(f'{obj_path}: relocation {i} at +{va:#x} is not section-local '
                             f'REL32 (type={rtype}, symbol={sym["name"]}, section={sym["section"]})')
        if va < 0 or va + 4 > len(code):
            raise SystemExit(f'{obj_path}: relocation at +{va:#x} outside .text')
        rel = sym['value'] - (va + 4)
        struct.pack_into('<i', code, va, rel)
        resolved += 1
    stub_offset = None
    for sym in symbols:
        if sym['name'] in STUB_SYMBOLS and sym['section'] == text_idx and sym['storage'] == 2:
            stub_offset = sym['value']
            break
    if stub_offset is None or not (0 <= stub_offset < len(code)):
        raise SystemExit(f'{obj_path}: stub entry symbol not found in .text')
    if not any(code):
        raise SystemExit(f'{obj_path}: empty .text section')
    Path(out_bin).write_bytes(bytes(code))
    meta = {
        'arch': ARCH[machine],
        'machine': machine,
        'stub_offset': stub_offset,
        'code_size': len(code),
        'relocs_resolved': resolved,
    }
    Path(out_json).write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    print(f"stub {meta['arch']} -> {out_bin} ({len(code)} bytes, stub@{stub_offset:#x}, "
          f"{resolved} local relocs)")


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: extract_stub.py <stub.obj> <out.bin> <out.json>')
    extract(sys.argv[1], sys.argv[2], sys.argv[3])
