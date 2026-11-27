#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""공개키만으로 새 항목을 암호화해 추가한다 (비밀번호 불필요).

    python3 tools/seal_items.py --month 2026-12 --items new.json

- data/public_key.jwk 로 읽은 공개키로 DEK를 감싼다.
- data/<month>.append-<ts>.enc.json 을 만들고 manifest.json 에 part 를 추가한다.
- 기존 데이터는 읽지도 복호화하지도 않는다(서버·에이전트는 내용을 모른다).
그 후 git push 하면 대시보드가 다음 접속 때 새 part 를 복호화해 합쳐 보여준다.
"""
import argparse, base64, json, os, secrets, sys, datetime
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CATS = {'strategy': 'STR', 'ops': 'OPS', 'content': 'CNT', 'science': 'SCI',
        'growth': 'GRW', 'family': 'FAM', 'care': 'CAR', 'daily': 'DLY'}


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def load_pub(path):
    with open(path, encoding='utf-8') as f:
        jwk = json.load(f)
    n = int.from_bytes(b64d(jwk['n']), 'big')
    e = int.from_bytes(b64d(jwk['e']), 'big')
    return rsa.RSAPublicNumbers(e, n).public_key()


def seal(payload, pub, kind, month):
    dek = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    ct = AESGCM(dek).encrypt(iv, json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode(), None)
    wrapped = pub.encrypt(dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                           algorithm=hashes.SHA256(), label=None))
    return {
        'format': 'secretary-hq-shard', 'version': 2, 'stage': 'ready', 'kind': kind, 'month': month,
        'alg': {'kem': 'RSA-OAEP-SHA-256', 'dek': 'AES-GCM-256'},
        'wrappedKey': b64e(wrapped), 'iv': b64e(iv), 'box': b64e(ct),
        'updatedAt': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--month', required=True, help='YYYY-MM')
    ap.add_argument('--items', required=True, help='추가할 항목 JSON 배열 파일')
    ap.add_argument('--repo', default='.', help='레포 루트')
    a = ap.parse_args()

    pub = load_pub(os.path.join(a.repo, 'data', 'public_key.jwk'))
    with open(a.items, encoding='utf-8') as f:
        items = json.load(f)
    if isinstance(items, dict):
        items = items.get('items', [])

    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    for i, it in enumerate(items, 1):
        it.setdefault('date', a.month + '-01')
        it.setdefault('category', 'daily')
        it.setdefault('status', 'pending')
        it.setdefault('source_ai', '오니')
        it.setdefault('action', '')
        it['id'] = it.get('id') or f"{CATS.get(it['category'], 'GEN')}-{ts[-7:-1]}{i:02d}"
    payload = {'schema': 'secretary-hq/month', 'month': a.month, 'items': items}
    env = seal(payload, pub, 'month', a.month)

    name = f"{a.month}.append-{ts}.enc.json"
    with open(os.path.join(a.repo, 'data', name), 'w', encoding='utf-8') as f:
        json.dump(env, f, ensure_ascii=False, indent=1)

    mpath = os.path.join(a.repo, 'data', 'manifest.json')
    with open(mpath, encoding='utf-8') as f:
        man = json.load(f)
    m = next((x for x in man['months'] if x['month'] == a.month), None)
    if not m:
        m = {'month': a.month, 'parts': [], 'counts': {'pending': 0, 'done': 0, 'discarded': 0}}
        man['months'].append(m)
        man['months'].sort(key=lambda x: x['month'], reverse=True)
    m['parts'].append({'file': f'data/{name}', 'count': len(items), 'updatedAt': env['updatedAt']})
    for it in items:
        m['counts'][it['status']] = m['counts'].get(it['status'], 0) + 1
    man['updatedAt'] = now
    with open(mpath, 'w', encoding='utf-8') as f:
        json.dump(man, f, ensure_ascii=False, indent=1)

    print(f'wrote data/{name} ({len(items)} items) · manifest에 part 추가')
    print('다음: git add data && git commit -m "hq: 항목 추가" && git push')


if __name__ == '__main__':
    main()
