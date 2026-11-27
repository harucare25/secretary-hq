# 서현 비서실

김서현 대표의 개인 대시보드. 정적 페이지(GitHub Pages)이고, 데이터는 **브라우저에서만** 복호화되는 암호문으로 저장됩니다.

## 구조

- `index.html` · `style.css` · `app.js` — 단일 페이지 앱 (빌드 없음)
- `data/manifest.json` — 사용 가능한 달 목록과 건수만 담은 공개 메타데이터
- `data/YYYY-MM.enc.json` — 달별 암호문 샤드 (지연 로딩: 최신 달만 먼저 복호화)
- `data/memo.enc.json` — 메모·지시 보드
- `data/keystore.json` — 사용자 비밀번호로 잠긴 RSA 개인키 (최초 설정 후 생성)
- `data/public_key.jwk` — 새 항목을 공개키로 추가할 때 쓰는 공개키

## 암호 방식

1. 데이터는 AES-GCM-256으로 암호화되고, 그 열쇠(DEK)는 RSA-OAEP-2048 공개키로 감싸 저장됩니다.
2. RSA 개인키는 사용자 비밀번호에서 PBKDF2-SHA256(600,000회)로 만든 열쇠로만 풀립니다.
3. 비밀번호는 어디에도 저장·전송되지 않습니다. 잊으면 복구할 수 없습니다.
4. 저장소에는 암호문과 건수 같은 메타데이터만 올라갑니다.

## 쓰기

상태 변경을 레포에 커밋하려면 페이지 설정에서 GitHub fine-grained PAT(해당 레포 Contents: Read and write)를 넣습니다. 토큰은 해당 브라우저의 localStorage에만 남습니다.
