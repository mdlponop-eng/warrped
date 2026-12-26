"""Generate a PyInstaller Windows version resource for an executable.

Usage: python tools/make_version.py <version> <output-file> <internal-name> <original-filename> <description>
"""
import sys
from pathlib import Path


def version_tuple(version):
    parts = []
    for chunk in version.split('.'):
        digits = ''.join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits or 0))
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def main(argv):
    if len(argv) != 6:
        print(__doc__.strip())
        return 2
    version, output, internal, original, description = argv[1:]
    v4 = version_tuple(version)
    four = ', '.join(str(n) for n in v4)
    text = f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=({four}),
    prodvers=({four}),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'Warrped'),
        StringStruct('FileDescription', {description!r}),
        StringStruct('FileVersion', {version!r}),
        StringStruct('InternalName', {internal!r}),
        StringStruct('OriginalFilename', {original!r}),
        StringStruct('ProductName', 'Warrped'),
        StringStruct('ProductVersion', {version!r})
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    Path(output).write_text(text, encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
