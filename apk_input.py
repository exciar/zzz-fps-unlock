"""Validate and stage official game APK inputs without modifying their contents.

normalize_apk_input(source, destination, package, native_lib) accepts an APK folder, a ZIP/XAPK/APKM
bundle, or one APK. destination must not exist. It returns JSON-compatible
metadata, including absolute normalized APK paths, version_code, version_name,
base_apk, and native_apk (the APK holding native_lib). APK signature verification belongs to the caller.

Only APK payloads are copied from bundles; OBB/other auxiliary payloads are not
installed. On failure a newly created staging directory may remain for review.
No existing source file is changed or deleted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import zipfile
from pathlib import Path
from typing import Any

ANDROID_NS = 'http://schemas.android.com/apk/res/android'
MAX_APKS = 1024
MAX_ARCHIVE_ENTRIES = 20000
MAX_APK_BYTES = 8 * 1024**3
MAX_TOTAL_APK_BYTES = 16 * 1024**3
MAX_MANIFEST_BYTES = 16 * 1024**2
SPLIT_PATTERN = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}\Z')


class ApkInputError(ValueError):
    """The supplied package set is unsafe, incomplete, or ambiguous."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from('<H', data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from('<I', data, offset)[0]


def _string_pool(data: bytes, offset: int, header: int, size: int) -> list[str]:
    if header < 28:
        raise ApkInputError('Malformed Android manifest string-pool header.')
    count, styles, flags, start, style_start = struct.unpack_from('<IIIII', data, offset + 8)
    if header + (count + styles) * 4 > size or start < header + (count + styles) * 4:
        raise ApkInputError('Malformed Android manifest string-pool offsets.')
    end = offset + (style_start or size)
    if offset + start > end or end > offset + size:
        raise ApkInputError('Malformed Android manifest string-pool bounds.')
    result = []

    def length8(pos: int) -> tuple[int, int]:
        if pos >= end:
            raise ApkInputError('Truncated UTF-8 manifest string.')
        value = data[pos]
        pos += 1
        if value & 0x80:
            if pos >= end:
                raise ApkInputError('Truncated UTF-8 manifest string length.')
            value = ((value & 0x7f) << 8) | data[pos]
            pos += 1
        return value, pos

    def length16(pos: int) -> tuple[int, int]:
        if pos + 2 > end:
            raise ApkInputError('Truncated UTF-16 manifest string.')
        value = _u16(data, pos)
        pos += 2
        if value & 0x8000:
            if pos + 2 > end:
                raise ApkInputError('Truncated UTF-16 manifest string length.')
            value = ((value & 0x7fff) << 16) | _u16(data, pos)
            pos += 2
        return value, pos

    for index in range(count):
        pos = offset + start + _u32(data, offset + header + index * 4)
        if pos < offset + start or pos >= end:
            raise ApkInputError('Manifest string extends beyond its string pool.')
        if flags & 0x100:
            units, pos = length8(pos)
            length, pos = length8(pos)
            if pos + length + 1 > end or data[pos + length] != 0:
                raise ApkInputError('Invalid UTF-8 manifest string terminator.')
            value = data[pos:pos + length].decode('utf-8', errors='strict')
            if len(value.encode('utf-16-le')) // 2 != units:
                raise ApkInputError('Manifest UTF-8/UTF-16 string lengths disagree.')
        else:
            units, pos = length16(pos)
            length = units * 2
            if pos + length + 2 > end or data[pos + length:pos + length + 2] != b'\0\0':
                raise ApkInputError('Invalid UTF-16 manifest string terminator.')
            value = data[pos:pos + length].decode('utf-16-le', errors='strict')
        result.append(value)
    return result


def parse_manifest(data: bytes) -> dict[str, Any]:
    """Read identity fields from Android binary XML, independent of APK filenames."""
    if len(data) < 8 or len(data) > MAX_MANIFEST_BYTES:
        raise ApkInputError('AndroidManifest.xml has an invalid size.')
    if _u16(data, 0) != 3 or _u16(data, 2) < 8 or _u32(data, 4) != len(data):
        raise ApkInputError('AndroidManifest.xml is not complete Android binary XML.')
    strings: list[str] | None = None
    root = None
    dependencies = []
    stack: list[tuple[str | None, str]] = []
    offset = _u16(data, 2)

    def string(index: int, optional: bool = False) -> str | None:
        if optional and index == 0xffffffff:
            return None
        if strings is None or index >= len(strings):
            raise ApkInputError('Android manifest references a missing string.')
        return strings[index]

    try:
        while offset < len(data):
            if offset + 8 > len(data):
                raise ApkInputError('Truncated Android manifest chunk.')
            kind, header, size = struct.unpack_from('<HHI', data, offset)
            if header < 8 or size < header or offset + size > len(data):
                raise ApkInputError('Android manifest chunk exceeds its bounds.')
            if kind == 1:
                if strings is not None:
                    raise ApkInputError('Android manifest contains multiple string pools.')
                strings = _string_pool(data, offset, header, size)
            elif kind in (0x0102, 0x0103):
                if header < 16 or header + 8 > size:
                    raise ApkInputError('Malformed Android XML element header.')
                ext = offset + header
                namespace = string(_u32(data, ext), optional=True)
                name = string(_u32(data, ext + 4))
                if kind == 0x0103:
                    if not stack or stack.pop() != (namespace, name):
                        raise ApkInputError('Android manifest XML elements are unbalanced.')
                else:
                    if header + 20 > size:
                        raise ApkInputError('Truncated Android manifest attributes.')
                    attr_start, attr_size, attr_count = struct.unpack_from('<HHH', data, ext + 8)
                    if attr_start < 20 or attr_size < 20 or header + attr_start + attr_size * attr_count > size:
                        raise ApkInputError('Android manifest attributes exceed their element.')
                    attrs: dict[tuple[str | None, str], Any] = {}
                    for index in range(attr_count):
                        pos = ext + attr_start + index * attr_size
                        attr_ns = string(_u32(data, pos), optional=True)
                        attr_name = string(_u32(data, pos + 4))
                        value_size, zero, value_type, value = struct.unpack_from('<HBBI', data, pos + 12)
                        if value_size != 8 or zero:
                            raise ApkInputError('Invalid typed Android manifest attribute.')
                        key = (attr_ns, attr_name)
                        if key in attrs:
                            raise ApkInputError('Android manifest has duplicate identity attributes.')
                        if value_type == 3:
                            decoded = string(value)
                        elif value_type in (16, 17):
                            decoded = value
                        elif value_type == 18:
                            decoded = bool(value)
                        else:
                            decoded = None
                        attrs[key] = decoded
                    if not stack:
                        if root is not None or name != 'manifest' or namespace is not None:
                            raise ApkInputError('Expected exactly one Android manifest root.')
                        root = attrs
                    if name == 'uses-split' and len(stack) == 1:
                        dependency = attrs.get((ANDROID_NS, 'name'))
                        if isinstance(dependency, str) and dependency:
                            dependencies.append(dependency)
                    stack.append((namespace, name))
            offset += size
        if stack or root is None:
            raise ApkInputError('Android manifest root is missing or unclosed.')
        version_low = root.get((ANDROID_NS, 'versionCode'))
        version_major = root.get((ANDROID_NS, 'versionCodeMajor'), 0)
        if type(version_low) is not int or type(version_major) is not int:
            raise ApkInputError('APK manifest has no valid numeric versionCode.')
        split = root.get((None, 'split')) or None
        if split is not None and (not isinstance(split, str) or not SPLIT_PATTERN.fullmatch(split)):
            raise ApkInputError('APK manifest contains an unsafe split name.')
        return {
            'package': root.get((None, 'package')),
            'split': split,
            'version_code': (version_major << 32) | version_low,
            'version_name': root.get((ANDROID_NS, 'versionName')),
            'config_for_split': root.get((None, 'configForSplit')) or root.get((ANDROID_NS, 'configForSplit')),
            'dependencies': dependencies,
            'required_split_types': [item.strip() for item in (root.get((ANDROID_NS, 'requiredSplitTypes')) or '').split(',') if item.strip()],
            'split_types': [item.strip() for item in (root.get((ANDROID_NS, 'splitTypes')) or '').split(',') if item.strip()],
        }
    except (struct.error, UnicodeError, IndexError) as exc:
        raise ApkInputError(f'Malformed Android binary manifest: {exc}') from exc


def _apk_metadata(path: Path, source_name: str, native_lib: str) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(path) as archive:
            manifests = [info for info in archive.infolist() if info.filename == 'AndroidManifest.xml']
            if len(manifests) != 1 or manifests[0].file_size > MAX_MANIFEST_BYTES:
                raise ApkInputError('Expected one reasonably sized AndroidManifest.xml.')
            result = parse_manifest(archive.read(manifests[0]))
            native_entries = [info for info in archive.infolist() if info.filename == native_lib]
            if len(native_entries) > 1:
                raise ApkInputError(f'APK contains duplicate {native_lib} entries.')
            result.update({'source': source_name, 'contains_native': bool(native_entries)})
            return result
    except (OSError, zipfile.BadZipFile, RuntimeError, ApkInputError) as exc:
        raise ApkInputError(f'{source_name}: {exc}') from exc


def _archive_path(info: zipfile.ZipInfo) -> str:
    raw = getattr(info, 'orig_filename', info.filename)
    name = raw.replace('\\', '/')
    if '\0' in raw or name.startswith('/') or re.match(r'^[A-Za-z]:', name):
        raise ApkInputError(f'Bundle contains an unsafe absolute/NUL path: {raw!r}')
    parts = name.rstrip('/').split('/')
    reserved = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}
    if not parts or any(not part or part in ('.', '..') or ':' in part or part != part.rstrip(' .') or part.split('.')[0].upper() in reserved for part in parts):
        raise ApkInputError(f'Bundle contains an unsafe relative path: {raw!r}')
    mode = info.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR) or info.external_attr & 0x400:
        raise ApkInputError(f'Bundle contains a symlink or special entry: {raw!r}')
    if info.flag_bits & 1:
        raise ApkInputError(f'Encrypted bundle entries are not supported: {raw!r}')
    return '/'.join(parts)


def _check_sizes(sizes: list[int]) -> None:
    if not sizes:
        raise ApkInputError('No APK payloads found. Supply the complete official APK/split set.')
    if len(sizes) > MAX_APKS or any(size <= 0 or size > MAX_APK_BYTES for size in sizes) or sum(sizes) > MAX_TOTAL_APK_BYTES:
        raise ApkInputError('APK input exceeds the allowed file-count or extraction-size limits.')


def _validate_set(entries: list[dict[str, Any]], package: str, native_lib: str) -> tuple[dict[str, Any], dict[str, Any]]:
    wrong = [entry['source'] for entry in entries if entry['package'] != package]
    if wrong:
        raise ApkInputError(f'Every APK must belong to {package}; unexpected package in: {", ".join(wrong)}')
    versions = sorted({entry['version_code'] for entry in entries})
    if len(versions) != 1:
        raise ApkInputError(f'APK files have mixed version codes {versions}; supply one complete release.')
    bases = [entry for entry in entries if entry['split'] is None]
    if len(bases) != 1:
        raise ApkInputError(f'Expected exactly one base APK by its manifest, found {len(bases)}.')
    seen = set()
    for entry in entries:
        split = entry['split']
        if split is not None and split.casefold() in seen:
            raise ApkInputError(f'Duplicate/ambiguous split name {split!r}; remove duplicate APKs.')
        if split is not None:
            seen.add(split.casefold())
    exact_splits = {entry['split'] for entry in entries if entry['split'] is not None}
    supplied_types = {kind for entry in entries for kind in entry['split_types']}
    for entry in entries:
        required = entry['dependencies'] + ([entry['config_for_split']] if entry['config_for_split'] else [])
        missing = [split for split in required if split not in exact_splits]
        if missing:
            raise ApkInputError(f'{entry["source"]} needs missing split(s): {", ".join(missing)}.')
        missing_types = [kind for kind in entry['required_split_types'] if kind not in supplied_types]
        if missing_types:
            raise ApkInputError(f'{entry["source"]} needs missing split type(s): {", ".join(missing_types)}; supply the full release set.')
    native = [entry for entry in entries if entry['contains_native']]
    if len(native) != 1:
        raise ApkInputError(f'Expected exactly one APK containing {native_lib}, found {len(native)}; use an ARM64 release.')
    return bases[0], native[0]


def normalize_apk_input(source: str | Path, destination: str | Path, package: str, native_lib: str) -> dict[str, Any]:
    source = Path(source).expanduser().resolve(strict=True)
    destination = Path(destination).expanduser().resolve()
    if destination.exists():
        raise ApkInputError('Staging destination already exists; choose a new directory to avoid mixing releases.')
    if source.is_dir() and destination.is_relative_to(source):
        raise ApkInputError('Staging must be outside the read-only input folder.')
    entries = []
    ignored_payloads = []
    is_bundle = False
    if source.is_dir():
        inputs = []
        for directory, subdirs, files in os.walk(source, followlinks=False):
            subdirs[:] = [name for name in subdirs if not Path(directory, name).is_symlink() and Path(directory, name).resolve().is_relative_to(source)]
            for name in files:
                path = Path(directory, name)
                if path.suffix.lower() == '.apk':
                    if path.is_symlink() or not path.resolve(strict=True).is_relative_to(source):
                        raise ApkInputError(f'Input APK escapes its source folder: {path.name}')
                    inputs.append(path)
        inputs.sort(key=lambda path: str(path.relative_to(source)).casefold())
        _check_sizes([path.stat().st_size for path in inputs])
        for path in inputs:
            entry = _apk_metadata(path, str(path.relative_to(source)), native_lib)
            entry['_source_path'] = path
            entries.append(entry)
    elif source.is_file():
        if not zipfile.is_zipfile(source):
            raise ApkInputError('Input is not an APK or ZIP-compatible XAPK/APKM bundle.')
        with zipfile.ZipFile(source) as archive:
            infos = archive.infolist()
            if any(info.filename == 'AndroidManifest.xml' for info in infos):
                _check_sizes([source.stat().st_size])
                entry = _apk_metadata(source, source.name, native_lib)
                entry['_source_path'] = source
                entries.append(entry)
            else:
                is_bundle = True
                if len(infos) > MAX_ARCHIVE_ENTRIES:
                    raise ApkInputError('Bundle contains too many entries.')
                seen_paths = set()
                apks = []
                for info in infos:
                    safe_name = _archive_path(info)
                    if safe_name.casefold() in seen_paths:
                        raise ApkInputError(f'Bundle contains duplicate paths: {safe_name!r}')
                    seen_paths.add(safe_name.casefold())
                    if not info.is_dir() and safe_name.lower().endswith('.apk'):
                        if info.file_size > max(1, info.compress_size) * 1000:
                            raise ApkInputError(f'Bundle APK has an unsafe compression ratio: {safe_name}')
                        apks.append((info, safe_name))
                    elif not info.is_dir():
                        ignored_payloads.append(safe_name)
                _check_sizes([info.file_size for info, _ in apks])
                destination.mkdir(parents=True, exist_ok=False)
                for index, (info, safe_name) in enumerate(apks):
                    staged = destination / f'.source-{index:04d}.apk'
                    try:
                        total = 0
                        with archive.open(info) as reader, staged.open('xb') as writer:
                            while chunk := reader.read(1024 * 1024):
                                total += len(chunk)
                                if total > info.file_size or total > MAX_APK_BYTES:
                                    raise ApkInputError('Bundle payload exceeded its declared size.')
                                writer.write(chunk)
                        if total != info.file_size:
                            raise ApkInputError('Bundle payload is truncated.')
                    except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                        raise ApkInputError(f'Cannot extract {safe_name}: {exc}') from exc
                    entry = _apk_metadata(staged, safe_name, native_lib)
                    entry['_source_path'] = staged
                    entries.append(entry)
    else:
        raise ApkInputError('Input must be a directory or regular package file.')

    base, native = _validate_set(entries, package, native_lib)
    if not is_bundle:
        destination.mkdir(parents=True, exist_ok=False)
    normalized = []
    for entry in sorted(entries, key=lambda item: (item['split'] is not None, item['split'] or '')):
        name = 'base.apk' if entry['split'] is None else f'split_{entry["split"]}.apk'
        target = destination / name
        if target.exists():
            raise ApkInputError(f'Normalized APK name collision: {name}')
        original_path = entry.pop('_source_path')
        if is_bundle:
            original_path.rename(target)
        else:
            # xb prevents an accidental overwrite if another process writes into staging.
            with original_path.open('rb') as reader, target.open('xb') as writer:
                shutil.copyfileobj(reader, writer, length=1024 * 1024)
        entry['path'] = str(target)
        entry['bytes'] = target.stat().st_size
        with target.open('rb') as reader:
            digest = hashlib.sha256()
            for chunk in iter(lambda: reader.read(1024 * 1024), b''):
                digest.update(chunk)
        entry['sha256'] = digest.hexdigest()
        normalized.append(entry)
    warnings = []
    if any(name.lower().endswith('.obb') for name in ignored_payloads):
        warnings.append('Bundle OBB payloads were not extracted or installed; only the APK update set is staged.')
    if base['version_name'] is None:
        warnings.append('Base APK versionName is absent or resource-backed; numeric version_code remains verified.')
    report = {
        'source': str(source), 'staging_directory': str(destination), 'package': package,
        'version_code': base['version_code'], 'version_name': base['version_name'],
        'paths': [entry['path'] for entry in normalized],
        'base_apk': base['path'], 'native_apk': native['path'],
        'apk_details': normalized, 'ignored_bundle_payloads': ignored_payloads, 'warnings': warnings,
        'signature_verification': 'required by caller before patching/installing',
    }
    (destination / 'apk-input.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('package')
    parser.add_argument('native_lib')
    args = parser.parse_args()
    try:
        report = normalize_apk_input(args.source, args.destination, args.package, args.native_lib)
    except (ApkInputError, OSError) as exc:
        parser.exit(2, f'APK input validation failed: {exc}\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
