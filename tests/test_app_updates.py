import json
import pytest
import app_updates as updates
from test_ai_mcp import env

TAG='v1.2.0-beta.1'
URL=f'https://github.com/yh11011/NexAlarm/releases/download/{TAG}/NexAlarm-{TAG}.apk'

def release():
    return {'tag_name':TAG,'draft':False,'html_url':f'{updates.SOURCE}/tag/{TAG}','assets':[{'name':f'NexAlarm-{TAG}.apk','browser_download_url':URL,'size':100}],'body':'Changes'}

def metadata():
    return {'package_name':'com.nexalarm.app','version_name':TAG[1:],'version_code':42,'min_sdk':26,'size_bytes':100,'sha256':'a'*64,'signer_sha256':'b'*64}

def test_update_metadata_requires_trusted_release_and_complete_digests():
    assert updates.validate_release(release(),metadata())['apk_url']==URL
    for field,value in [('sha256','bad'),('signer_sha256',''),('package_name','another.app'),('size_bytes',99),('version_code',True)]:
        with pytest.raises(ValueError): updates.validate_release(release(),metadata() | {field:value})
    historical=release() | {'tag_name':'v1.0.0-beta'}
    with pytest.raises(ValueError): updates.validate_release(historical,metadata())
    unsafe=release(); unsafe['assets'][0]['browser_download_url']='https://example.com/app.apk'
    with pytest.raises(ValueError): updates.validate_release(unsafe,metadata())

def test_local_release_metadata_validates_apk_file_and_digests(tmp_path):
    apk = tmp_path / f'NexAlarm-{TAG}.apk'
    apk.write_bytes(b'x' * 100)
    verified = updates.validate_local_release(tmp_path, metadata() | {'notes': 'Self-hosted beta'})
    assert verified['available'] is True
    assert verified['apk_url'] == f'https://alarm.nex11.me/downloads/NexAlarm-{TAG}.apk'
    assert verified['release_url'] == updates.OFFICIAL_SITE
    assert verified['notes'] == 'Self-hosted beta'
    for bad in [
        metadata() | {'size_bytes': 99},
        metadata() | {'version_name': '../evil'},
        metadata() | {'sha256': 'not-hex'},
        metadata() | {'package_name': 'other.app'},
    ]:
        with pytest.raises(ValueError):
            updates.validate_local_release(tmp_path, bad)

@pytest.mark.asyncio
async def test_local_release_serves_from_downloads_dir(env, monkeypatch, tmp_path):
    apk = tmp_path / f'NexAlarm-{TAG}.apk'
    apk.write_bytes(b'x' * 100)
    (tmp_path / 'latest.json').write_text(json.dumps(metadata()), encoding='utf-8')
    monkeypatch.setattr(updates, 'LOCAL_RELEASES_DIR', tmp_path)
    monkeypatch.setattr(updates, '_cache', None)
    monkeypatch.setattr(updates, '_cached_local_mtime', None)
    async def same_remote():
        return updates.validate_release(release(), metadata())
    monkeypatch.setattr(updates, '_fetch_github_latest', same_remote)
    result = await env.get('/api/v1/app/releases/latest')
    assert result.status_code == 200
    body = result.json()
    assert body['available'] is True
    assert body['apk_url'] == f'https://alarm.nex11.me/downloads/NexAlarm-{TAG}.apk'

@pytest.mark.asyncio
async def test_newer_github_release_wins_over_older_local_release(env, monkeypatch, tmp_path):
    apk = tmp_path / f'NexAlarm-{TAG}.apk'
    apk.write_bytes(b'x' * 100)
    (tmp_path / 'latest.json').write_text(json.dumps(metadata()), encoding='utf-8')
    monkeypatch.setattr(updates, 'LOCAL_RELEASES_DIR', tmp_path)
    monkeypatch.setattr(updates, '_cache', None)
    monkeypatch.setattr(updates, '_cached_local_mtime', None)
    newer_tag = 'v1.2.0-beta.3'
    newer_url = f'https://github.com/yh11011/NexAlarm/releases/download/{newer_tag}/NexAlarm-{newer_tag}.apk'
    newer_rel = {'tag_name': newer_tag, 'draft': False, 'html_url': f'{updates.SOURCE}/tag/{newer_tag}', 'assets': [{'name': f'NexAlarm-{newer_tag}.apk', 'browser_download_url': newer_url, 'size': 120}], 'body': 'Newer'}
    newer_meta = metadata() | {'version_name': newer_tag[1:], 'version_code': 74, 'size_bytes': 120}
    async def newer_remote():
        return updates.validate_release(newer_rel, newer_meta)
    monkeypatch.setattr(updates, '_fetch_github_latest', newer_remote)
    result = await env.get('/api/v1/app/releases/latest')
    assert result.status_code == 200
    body = result.json()
    assert body['version_name'] == '1.2.0-beta.3'
    assert body['version_code'] == 74
    assert body['apk_url'] == newer_url

@pytest.mark.asyncio
async def test_local_release_fallback_when_github_unreachable(env, monkeypatch, tmp_path):
    import httpx
    apk = tmp_path / f'NexAlarm-{TAG}.apk'
    apk.write_bytes(b'x' * 100)
    (tmp_path / 'latest.json').write_text(json.dumps(metadata()), encoding='utf-8')
    monkeypatch.setattr(updates, 'LOCAL_RELEASES_DIR', tmp_path)
    monkeypatch.setattr(updates, '_cache', None)
    monkeypatch.setattr(updates, '_cached_local_mtime', None)
    async def fail_remote():
        raise httpx.ConnectError('github down')
    monkeypatch.setattr(updates, '_fetch_github_latest', fail_remote)
    result = await env.get('/api/v1/app/releases/latest')
    assert result.status_code == 200
    assert result.json()['apk_url'] == f'https://alarm.nex11.me/downloads/NexAlarm-{TAG}.apk'

@pytest.mark.asyncio
async def test_update_check_public_without_premium_and_handles_no_release(env,monkeypatch,tmp_path):
    monkeypatch.setattr(updates,'LOCAL_RELEASES_DIR',tmp_path)
    monkeypatch.setattr(updates,'_cache',None)
    monkeypatch.setattr(updates,'_cached_local_mtime',None)
    async def absent(): return {'available':False,'source_url':updates.SOURCE,'channel':'beta'}
    monkeypatch.setattr(updates,'fetch_latest',absent)
    result=await env.get('/api/v1/app/releases/latest')
    assert result.status_code==200 and result.json()['available'] is False
    assert (await env.get('/api/v1/app/releases/latest?channel=unknown')).status_code==400

@pytest.mark.asyncio
async def test_update_network_failure_is_not_no_update(env,monkeypatch,tmp_path):
    import httpx
    monkeypatch.setattr(updates,'LOCAL_RELEASES_DIR',tmp_path)
    monkeypatch.setattr(updates,'_cache',None)
    monkeypatch.setattr(updates,'_cached_local_mtime',None)
    async def fail(): raise httpx.ConnectError('offline')
    monkeypatch.setattr(updates,'fetch_latest',fail)
    assert (await env.get('/api/v1/app/releases/latest')).status_code==503
