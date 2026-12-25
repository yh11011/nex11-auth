"""Verified release metadata from self-hosted downloads or the GitHub release channel."""
import asyncio
import json
import os
from pathlib import Path
import re
import time

import httpx
from fastapi import APIRouter, HTTPException, Query

router = APIRouter()
REPO = 'yh11011/NexAlarm'
SOURCE = f'https://github.com/{REPO}/releases'
OFFICIAL_SITE = 'https://alarm.nex11.me/#download'
DOWNLOAD_BASE = 'https://alarm.nex11.me/downloads'
LOCAL_RELEASES_DIR = Path(os.getenv('NEXALARM_DOWNLOADS_DIR', '/var/www/alarm.nex11.me/downloads'))
_cache = None
_cached_at = 0.0
_cached_local_mtime = None
_lock = asyncio.Lock()


def _validate_common_metadata(metadata):
    if metadata.get('package_name') != 'com.nexalarm.app':
        raise ValueError('Package mismatch')
    for key in ('version_code', 'min_sdk', 'size_bytes'):
        if type(metadata.get(key)) is not int or metadata[key] <= 0:
            raise ValueError('Invalid release metadata')
    if metadata['size_bytes'] > 200 * 1024 * 1024:
        raise ValueError('Invalid size')
    for key in ('sha256', 'signer_sha256'):
        if not re.fullmatch(r'[a-fA-F0-9]{64}', metadata.get(key, '')):
            raise ValueError('Invalid digest')


def validate_local_release(downloads_dir: Path, metadata: dict):
    version_name = metadata.get('version_name', '')
    if not isinstance(version_name, str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:-beta\.\d+)?', version_name):
        raise ValueError('Invalid version name')
    _validate_common_metadata(metadata)
    apk_name = f'NexAlarm-v{version_name}.apk'
    root = downloads_dir.resolve()
    apk_path = (root / apk_name).resolve()
    if apk_path.parent != root or not apk_path.is_file():
        raise ValueError('APK file missing')
    if apk_path.stat().st_size != metadata['size_bytes']:
        raise ValueError('Invalid size')
    return {k: metadata[k] for k in ('package_name', 'version_name', 'version_code', 'min_sdk', 'size_bytes')} | {
        'sha256': metadata['sha256'].lower(),
        'signer_sha256': metadata['signer_sha256'].lower(),
        'available': True,
        'channel': 'beta',
        'apk_url': f'{DOWNLOAD_BASE}/{apk_name}',
        'release_url': OFFICIAL_SITE,
        'source_url': OFFICIAL_SITE,
        'notes': (metadata.get('notes') or '')[:8000],
    }


def validate_release(release, metadata):
    tag = release['tag_name']
    if release.get('draft') or not re.fullmatch(r'v\d+\.\d+\.\d+-beta\.\d+', tag):
        raise ValueError('Not a signed beta release')
    assets = {a['name']: a for a in release.get('assets', [])}
    apk = assets[f'NexAlarm-{tag}.apk']
    expected = f'https://github.com/{REPO}/releases/download/{tag}/{apk["name"]}'
    if apk['browser_download_url'] != expected:
        raise ValueError('Unexpected download source')
    if metadata.get('version_name') != tag[1:]:
        raise ValueError('Package/version mismatch')
    _validate_common_metadata(metadata)
    if metadata['size_bytes'] != apk['size']:
        raise ValueError('Invalid size')
    return {k: metadata[k] for k in ('package_name', 'version_name', 'version_code', 'min_sdk', 'size_bytes', 'sha256', 'signer_sha256')} | {
        'available': True, 'channel': 'beta', 'apk_url': expected, 'release_url': release['html_url'],
        'source_url': SOURCE, 'notes': (release.get('body') or '')[:8000],
    }


def _local_manifest_mtime():
    manifest = LOCAL_RELEASES_DIR / 'latest.json'
    try:
        return manifest.stat().st_mtime_ns
    except OSError:
        return None


def _load_local_release():
    manifest = LOCAL_RELEASES_DIR / 'latest.json'
    if not manifest.is_file():
        return None
    try:
        metadata = json.loads(manifest.read_text(encoding='utf-8'))
        return validate_local_release(LOCAL_RELEASES_DIR, metadata)
    except (OSError, ValueError, KeyError, TypeError):
        return None


async def _fetch_github_latest():
    async with httpx.AsyncClient(timeout=10, follow_redirects=True, headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'NexAlarm-Updates'}) as client:
        releases = await client.get(f'https://api.github.com/repos/{REPO}/releases', params={'per_page': 20})
        releases.raise_for_status()
        for release in releases.json():
            if release.get('draft') or not re.fullmatch(r'v\d+\.\d+\.\d+-beta\.\d+', release.get('tag_name', '')):
                continue
            tag = release['tag_name']
            metadata_asset = next((a for a in release['assets'] if a['name'] == 'update.json'), None)
            if not metadata_asset:
                continue
            expected = f'https://github.com/{REPO}/releases/download/{tag}/update.json'
            if metadata_asset['browser_download_url'] != expected or metadata_asset['size'] > 32768:
                continue
            response = await client.get(expected)
            response.raise_for_status()
            try:
                return validate_release(release, response.json())
            except (ValueError, KeyError, TypeError):
                continue
    return None


async def fetch_latest():
    local = _load_local_release()
    remote = None
    try:
        remote = await _fetch_github_latest()
    except (httpx.HTTPError, TimeoutError):
        if local is not None:
            return local
        raise

    if local is not None and remote is not None:
        return remote if remote['version_code'] > local['version_code'] else local
    if local is not None:
        return local
    if remote is not None:
        return remote
    return {'available': False, 'channel': 'beta', 'source_url': OFFICIAL_SITE, 'reason': 'No verified compatible release metadata has been published.'}


@router.get('/api/v1/app/releases/latest')
async def latest_release(channel: str = Query(default='beta')):
    if channel != 'beta':
        raise HTTPException(400, 'Unsupported update channel')
    global _cache, _cached_at, _cached_local_mtime
    async with _lock:
        current_mtime = _local_manifest_mtime()
        cache_stale = (
            _cache is None
            or current_mtime != _cached_local_mtime
            or (time.monotonic() - _cached_at > 300)
        )
        if cache_stale:
            try:
                _cache = await asyncio.wait_for(fetch_latest(), timeout=20)
                _cached_at = time.monotonic()
                _cached_local_mtime = current_mtime
            except (httpx.HTTPError, ValueError, TimeoutError):
                raise HTTPException(503, 'Unable to check updates; try again later')
        return _cache
