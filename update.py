#!/usr/bin/env python3
"""One-command update for an already patched game: get the new official APKs, verify, patch, install in place.

  python update.py                      download the latest release, patch it and install it over the game
  python update.py --source FILE|DIR    use an official .xapk/.apkm/.apks bundle, APK or folder you downloaded
  python update.py --check              only check the phone, installed version and signing key
  python update.py --prepare-only       build and verify, but don't touch the phone
  python update.py --download-only      only download the latest bundle

Works next to either zzz_fps_patcher.py or genshin_fps_patcher.py; the game is taken from
whichever patcher is in this folder. Settings live in update-config.json (see the example file).

Safety: every source APK must carry the official certificate; downgrades, a different
installed key and unknown native code are refused; it never uninstalls or clears the game.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_DOWNLOAD = 4 * 1024 ** 3


def log(message):
    print(message, flush=True)


def load_patcher():
    candidates = sorted(p for p in HERE.glob('*_fps_patcher.py') if not p.name.startswith('test_'))
    if len(candidates) != 1:
        raise RuntimeError(f'Expected one *_fps_patcher.py next to update.py, found {len(candidates)}')
    spec = importlib.util.spec_from_file_location(candidates[0].stem, candidates[0])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return candidates[0], module


PATCHER_PATH, PATCHER = load_patcher()
PACKAGE, NATIVE_LIB, OFFICIAL_SIGNER = PATCHER.PACKAGE, PATCHER.LIB, PATCHER.OFFICIAL_SIGNER
GAME = 'Genshin' if 'Genshin' in PACKAGE else 'ZZZ'
LATEST_URL = f'https://d.apkpure.net/b/XAPK/{PACKAGE}?version=latest'


def run(args, *, timeout=180):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Arguments can include signing options; never echo them.
        raise RuntimeError(f'{Path(str(args[0])).name} failed:\n{result.stdout}{result.stderr}')
    return result.stdout


def load_config(path):
    if not path.exists():
        raise RuntimeError(f'Missing {path.name}. Copy update-config.example.json to {path.name} and fill it in.')
    data = json.loads(path.read_text(encoding='utf-8'))
    for name in ('adb', 'java', 'build_tools', 'keystore', 'password_file'):
        value = Path(data[name])
        data[name] = value if value.is_absolute() else (path.parent / value).resolve()
        if not data[name].exists():
            raise RuntimeError(f'Missing {name}: {data[name]}. No phone changes were made.')
    data.setdefault('alias', 'fps-lab')
    data.setdefault('fps', 120)
    data.setdefault('serial', None)
    data.setdefault('pre_install_shell', [])
    return data


def apksigner(cfg):
    return [cfg['java'], '-jar', cfg['build_tools'] / 'lib' / 'apksigner.jar']


def signer(cfg, apk):
    output = run(apksigner(cfg) + ['verify', '--print-certs', apk])
    values = re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$', output, re.MULTILINE)
    if len(values) != 1:
        raise RuntimeError(f'Expected one verified signer in {Path(apk).name}')
    return values[0].lower()


def key_signer(cfg):
    keytool = Path(cfg['java']).with_name('keytool.exe' if sys.platform == 'win32' else 'keytool')
    identity = run([keytool, '-list', '-v', '-keystore', cfg['keystore'], '-storetype', 'PKCS12',
                    '-storepass:file', cfg['password_file'], '-alias', cfg['alias']])
    values = [v.replace(':', '').lower() for v in re.findall(r'SHA256:\s*([0-9A-Fa-f:]{64,95})', identity)]
    if len(values) != 1:
        raise RuntimeError('Cannot read the SHA-256 fingerprint of the saved key.')
    return values[0]


def adb(cfg, *args, timeout=180):
    serial = ['-s', cfg['serial']] if cfg['serial'] else []
    try:
        return run([cfg['adb'], *serial, *args], timeout=timeout)
    except RuntimeError as exc:
        if not re.search(r'not found|no devices|offline|device unauthorized', str(exc)):
            raise
    # USB connections on some phones drop for a few seconds; wait for the phone once, then retry.
    log('The phone disconnected from ADB. Waiting up to 2 minutes; reconnect USB / re-allow USB debugging...')
    try:
        run([cfg['adb'], *serial, 'wait-for-device'], timeout=120)
    except subprocess.TimeoutExpired:
        raise RuntimeError('The phone did not come back on ADB. Reconnect it and run again; nothing was installed '
                           'unless the installer reported Success.') from None
    time.sleep(2)
    return run([cfg['adb'], *serial, *args], timeout=timeout)


def package_info(cfg):
    output = adb(cfg, 'shell', 'dumpsys', 'package', PACKAGE)
    version = re.search(r'\bversionCode=(\d+)', output)
    name = re.search(r'\bversionName=([^\r\n]+)', output)
    first = re.search(r'^\s*firstInstallTime=([^\r\n]+)', output, re.MULTILINE)
    uid = re.search(r'\b(?:userId|appId)=(\d+)', output)
    if not version or not name:
        raise RuntimeError(f'The patched {GAME} is not installed. First install: see the README (`swap`).')
    return {'version_code': int(version.group(1)), 'version_name': name.group(1).strip(),
            'first_install_time': first.group(1).strip() if first else None,
            'uid': int(uid.group(1)) if uid else None}


def check_phone(cfg, cache, local_signer):
    try:
        state = adb(cfg, 'get-state').strip()
    except RuntimeError:
        state = ''
    if state != 'device':
        raise RuntimeError('No phone found. Connect USB, unlock the phone and allow USB debugging.')
    before = package_info(cfg)
    paths = adb(cfg, 'shell', 'pm', 'path', PACKAGE).splitlines()
    remote = next((line.removeprefix('package:').strip() for line in paths
                   if line.startswith('package:') and line.strip().endswith('/base.apk')), None)
    if not remote:
        raise RuntimeError('Cannot find the installed base APK.')
    cache.mkdir(parents=True, exist_ok=True)
    installed = cache / 'installed-base.apk'
    remote_hash = (adb(cfg, 'shell', 'sha256sum', remote).split() or [''])[0]
    if not re.fullmatch(r'[0-9a-f]{64}', remote_hash):
        raise RuntimeError('Cannot hash the installed base APK.')
    if not installed.exists() or hashlib.sha256(installed.read_bytes()).hexdigest() != remote_hash:
        adb(cfg, 'pull', remote, installed)
    if hashlib.sha256(installed.read_bytes()).hexdigest() != remote_hash:
        raise RuntimeError('Reading the installed APK was incomplete. Reconnect USB and try again.')
    if signer(cfg, installed) != local_signer:
        raise RuntimeError(f'The installed {GAME} is not signed with your saved key (official app, or another key). '
                           'Nothing was changed. First install: see the README (`swap`).')
    return before


def download(url, directory):
    if urllib.parse.urlsplit(url).scheme != 'https':
        raise RuntimeError('Download URLs must use HTTPS.')
    directory.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 fps-unlock-updater/1.0'})
    partial = directory / 'latest.partial'
    with urllib.request.urlopen(request, timeout=90) as response:
        if urllib.parse.urlsplit(response.url).scheme != 'https':
            raise RuntimeError('Refused a download redirect without HTTPS.')
        length = int(response.headers.get('Content-Length', '0'))
        if length > MAX_DOWNLOAD:
            raise RuntimeError('Bundle exceeds the 4 GiB limit.')
        if any(kind in response.headers.get('Content-Type', '') for kind in ('html', 'json')):
            raise RuntimeError('The download site returned a web page instead of a bundle. Download the official '
                               'bundle yourself and run: python update.py --source <file>')
        etag = response.headers.get('ETag', '').strip('"')
        cached = directory / ((etag.lower() if re.fullmatch(r'[a-fA-F0-9]{32,64}', etag) else 'latest') + '.xapk')
        if cached.name != 'latest.xapk' and cached.exists() and length and cached.stat().st_size == length:
            log('Using the cached download; signatures are still checked again.')
            return cached
        total, next_progress = 0, 0.0
        with partial.open('wb') as target:
            while chunk := response.read(2 * 1024 * 1024):
                if total == 0 and not chunk.startswith(b'PK\x03\x04'):
                    raise RuntimeError('The download is not an APK/ZIP bundle. No phone changes were made.')
                total += len(chunk)
                if total > MAX_DOWNLOAD:
                    raise RuntimeError('Download exceeded the 4 GiB limit.')
                target.write(chunk)
                if time.monotonic() >= next_progress:
                    log(f'Downloading: {total / 1024**2:.0f}' + (f' / {length / 1024**2:.0f} MiB' if length else ' MiB'))
                    next_progress = time.monotonic() + 5
        if length and total != length:
            raise RuntimeError(f'Incomplete download ({total} of {length} bytes). Run again to retry.')
        partial.replace(cached)
    log(f'Downloaded {cached.name}.')
    return cached


def cached_build(cfg, updates, meta):
    """Reuse a prepared build only if version, sources, native library, FPS and every output hash match."""
    pointer = updates / 'latest-prepared.json'
    try:
        old = json.loads(pointer.read_text(encoding='utf-8'))
        if old['incoming'] != {k: meta[k] for k in ('package', 'version_code', 'version_name')}:
            return None
        if old.get('official_apk_sha256') != {Path(i['path']).name: i['sha256'] for i in meta['apk_details']}:
            return None
        output = Path(old['output']).resolve()
        if not output.is_relative_to((updates / 'builds').resolve()) or output.name != 'patched':
            return None
        manifest = json.loads((output / 'patch-manifest.json').read_text(encoding='utf-8'))
        if manifest['package'] != PACKAGE or manifest['patch']['fps'] != cfg['fps']:
            return None
        with zipfile.ZipFile(meta['native_apk']) as archive:
            if manifest['patch']['source_sha256'] != hashlib.sha256(archive.read(NATIVE_LIB)).hexdigest():
                return None
        expected = {item['file']: item['sha256'] for item in manifest['apks']}
        if set(expected) != {p.name for p in output.glob('*.apk')}:
            return None
        if any(hashlib.sha256((output / n).read_bytes()).hexdigest() != h for n, h in expected.items()):
            return None
        return output
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return None


def launch_game(cfg):
    try:
        resolved = adb(cfg, 'shell', 'cmd', 'package', 'resolve-activity', '--brief', '-a',
                       'android.intent.action.MAIN', '-c', 'android.intent.category.LAUNCHER', PACKAGE)
        components = [l.strip() for l in resolved.splitlines() if re.fullmatch(re.escape(PACKAGE) + r'/[\w.$]+', l.strip())]
        if len(components) != 1:
            raise RuntimeError('cannot resolve the launcher activity')
        log(f'Opening {GAME} so it can download the new game content.')
        adb(cfg, 'shell', 'am', 'start', '-W', '-n', components[0])
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        log(f'Open {GAME} manually; automatic launch failed: {exc}')


def save(path, report):
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', type=Path, default=HERE / 'update-config.json')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--source', type=Path, help='official .xapk/.apkm/.apks bundle, APK or APK folder')
    source.add_argument('--url', help='HTTPS URL of a complete official bundle (default: latest from APKPure)')
    parser.add_argument('--serial', help='ADB serial of the phone (overrides the config)')
    parser.add_argument('--check', action='store_true', help='only check phone, installed version and key')
    parser.add_argument('--prepare-only', action='store_true', help='build and verify without touching the phone')
    parser.add_argument('--download-only', action='store_true', help='only download the latest bundle')
    parser.add_argument('--no-launch', action='store_true', help='do not open the game afterwards')
    args = parser.parse_args()
    cfg = load_config(args.config.resolve())
    if args.serial:
        cfg['serial'] = args.serial
    updates = HERE / 'updates'
    if args.download_only:
        log(str(download(args.url or LATEST_URL, updates / 'downloads')))
        return
    local_signer = key_signer(cfg)
    before = None
    if not args.prepare_only or args.check:
        before = check_phone(cfg, updates / 'checks', local_signer)
        log(f'Installed: {GAME} {before["version_name"]} ({before["version_code"]}), signed with your saved key.')
        if args.check:
            return
    from apk_input import normalize_apk_input
    supplied = args.source.resolve() if args.source else download(args.url or LATEST_URL, updates / 'downloads')
    session = updates / 'builds' / datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    meta = normalize_apk_input(supplied, session / 'official', PACKAGE, NATIVE_LIB)
    for path in meta['paths']:
        if signer(cfg, path) != OFFICIAL_SIGNER:
            raise RuntimeError(f'{Path(path).name} is not signed by the official {GAME} certificate. Nothing was changed.')
    log(f'Official {GAME} {meta["version_name"]} ({meta["version_code"]}): {len(meta["paths"])} APKs, signatures verified.')
    if before and meta['version_code'] <= before['version_code']:
        if meta['version_code'] == before['version_code']:
            log('That version is already installed; nothing to update.')
            if not args.no_launch:
                launch_game(cfg)
            return
        raise RuntimeError('That release is older than the installed game. Downgrades are refused.')
    output = cached_build(cfg, updates, meta)
    if output:
        session = output.parent
        log('Reusing the identical build prepared earlier.')
    else:
        output = session / 'patched'
        process = subprocess.Popen([sys.executable, str(PATCHER_PATH), 'build', '--apks', str(session / 'official'),
                                    '--out', str(output), '--build-tools', str(cfg['build_tools']),
                                    '--java', str(cfg['java']), '--keystore', str(cfg['keystore']),
                                    '--ks-pass', 'file:' + str(cfg['password_file']), '--alias', cfg['alias'],
                                    '--fps', str(cfg['fps'])],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        transcript = []
        for line in process.stdout:
            transcript.append(line)
            if not line.startswith(('Install', 'adb install', 'Next:')):
                log(line.rstrip())
        (session / 'build.log').write_text(''.join(transcript), encoding='utf-8')
        if process.wait():
            raise RuntimeError(f'Patch build stopped; the installed game is unchanged. See {session / "build.log"}')
    apks = sorted(output.glob('*.apk'))
    if len(apks) != len(meta['paths']):
        raise RuntimeError('The patched APK set is incomplete; installation refused.')
    for apk in apks:
        if signer(cfg, apk) != local_signer:
            raise RuntimeError('A built APK has the wrong signer; installation refused.')
    report = {'before': before, 'incoming': {k: meta[k] for k in ('package', 'version_code', 'version_name')},
              'official_apk_sha256': {Path(i['path']).name: i['sha256'] for i in meta['apk_details']},
              'output': str(output), 'installed': False}
    save(session / 'update-report.json', report)
    save(updates / 'latest-prepared.json', report)
    if args.prepare_only:
        log(f'Prepared and verified: {output}\nNo phone changes were made. Run update.py again to install.')
        return
    if package_info(cfg) != before:
        raise RuntimeError('The installed game changed during preparation. Run again; nothing was installed.')
    for command in cfg['pre_install_shell']:
        log(f'Pre-install step: {command}')
        adb(cfg, 'shell', command)
    log('Installing over the existing game. Keep the phone unlocked; on Xiaomi tap Install on the USB prompt.')
    try:
        result = adb(cfg, 'install-multiple' if len(apks) > 1 else 'install', '-r', '--no-streaming', *apks, timeout=900)
    except RuntimeError as exc:
        report['install_error'] = str(exc)
        save(session / 'update-report.json', report)
        hint = (' The USB install prompt was dismissed; run again and tap Install.'
                if 'USER_RESTRICTED' in str(exc) else '')
        raise RuntimeError(f'Install failed; the old version is still installed.{hint}\n{exc}') from None
    after = package_info(cfg)
    report.update(installed=True, installer_output=result.strip(), after=after)
    save(session / 'update-report.json', report)
    save(updates / 'latest-prepared.json', report)
    if after['version_code'] != meta['version_code']:
        raise RuntimeError('The installed version did not change as expected; check the phone.')
    for key in ('first_install_time', 'uid'):
        if before[key] is not None and after[key] != before[key]:
            raise RuntimeError(f'{key} changed unexpectedly; inspect {session / "update-report.json"}.')
    shutil.copy2(output / 'base.apk', updates / 'checks' / 'installed-base.apk')
    log(f'Updated to {GAME} {after["version_name"]}. App data was kept.')
    if not args.no_launch:
        launch_game(cfg)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        log(f'\nSTOPPED: {exc}')
        sys.exit(1)
