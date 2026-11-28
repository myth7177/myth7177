// 2026-11-28 rev.2 — 관리자 API(/api/admin) 추가: 신청자 목록 보기(GET)·수정(PUT)·삭제(DELETE). 매번 서버에서 비밀번호를 Cloudflare Secret ADMIN_PASSWORD와 비교
// 2026-11-28 rev.1 — 특강 신청 저장 담당 파일 처음 만듦 
// 하는 일
//   /api/apply (POST)  : 신청 팝업에서 보낸 내용을 D1 applicants 표에 저장하고, 저장된 정보를 돌려줌
//   /api/admin         : 관리자 페이지(admin.html)용. 비밀번호가 맞을 때만 목록·수정·삭제
//   나머지 주소        : index.html·admin.html·사진 등 원래 파일을 그대로 보여 줌
// 필요한 설정
//   Cloudflare Pages 설정 → 바인딩에서 D1 데이터베이스를 이름 "DB"로 연결
//   Cloudflare Pages 설정 → 변수와 Secret에서 Secret "ADMIN_PASSWORD"를 추가
// 비밀번호·키 값은 이 파일에 넣지 않음

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });

// 글자 앞뒤 띄어쓰기를 지우고, 너무 긴 글자는 자름
const clean = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// 입력값 정리 + 필수 칸(이름·연락처·이메일) 확인. 틀리면 null
function readApplicant(body) {
  const a = {
    name: clean(body.name, 50),
    phone: clean(body.phone, 30),
    email: clean(body.email, 100),
    org: clean(body.org, 100) || null,
    position: clean(body.position, 50) || null,
  };
  if (!a.name || !a.phone || !a.email || !EMAIL_RE.test(a.email)) return null;
  return a;
}

const isDuplicate = (e) => String(e && e.message).includes('UNIQUE');

// ───────── 신청 저장 (/api/apply) ─────────
async function apply(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: 'bad_request' }, 400);
  }
  const a = readApplicant(body);
  if (!a) return json({ ok: false, error: 'invalid' }, 400);

  try {
    const row = await env.DB.prepare(
      `INSERT INTO applicants (name, org, position, phone, email)
       VALUES (?1, ?2, ?3, ?4, ?5)
       RETURNING id, name, org, position, phone, email, created_at`
    )
      .bind(a.name, a.org, a.position, a.phone, a.email)
      .first();
    return json({ ok: true, applicant: row });
  } catch (e) {
    // 같은 이메일이 이미 있으면 409로 알려 줌
    if (isDuplicate(e)) return json({ ok: false, error: 'duplicate' }, 409);
    return json({ ok: false, error: 'server' }, 500);
  }
}

// ───────── 관리자 비밀번호 확인 ─────────
// 두 글자를 같은 길이의 지문(SHA-256)으로 바꿔 끝까지 비교함 (비교 시간으로 비밀번호를 짐작하지 못하게)
async function samePassword(given, secret) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(given)),
    crypto.subtle.digest('SHA-256', enc.encode(secret)),
  ]);
  const a = new Uint8Array(x), b = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ───────── 관리자 API (/api/admin) ─────────
async function admin(request, env, url) {
  // Secret이 설정되지 않았으면 모든 요청을 막음
  if (!env.ADMIN_PASSWORD) return json({ ok: false, error: 'no_secret' }, 500);
  const given = request.headers.get('X-Admin-Password') || '';
  if (!given || !(await samePassword(given, env.ADMIN_PASSWORD))) {
    return json({ ok: false, error: 'wrong_password' }, 401);
  }

  try {
    // 목록 보기: 최근 신청이 맨 위
    if (request.method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT id, name, org, position, phone, email, created_at
         FROM applicants ORDER BY id DESC`
      ).all();
      return json({ ok: true, count: results.length, applicants: results });
    }

    // 수정·삭제는 ?id=신청번호 가 필요함
    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id < 1) return json({ ok: false, error: 'bad_id' }, 400);

    // 수정
    if (request.method === 'PUT') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: 'bad_request' }, 400);
      }
      const a = readApplicant(body);
      if (!a) return json({ ok: false, error: 'invalid' }, 400);
      try {
        const row = await env.DB.prepare(
          `UPDATE applicants SET name = ?1, org = ?2, position = ?3, phone = ?4, email = ?5
           WHERE id = ?6
           RETURNING id, name, org, position, phone, email, created_at`
        )
          .bind(a.name, a.org, a.position, a.phone, a.email, id)
          .first();
        if (!row) return json({ ok: false, error: 'not_found' }, 404);
        return json({ ok: true, applicant: row });
      } catch (e) {
        if (isDuplicate(e)) return json({ ok: false, error: 'duplicate' }, 409);
        throw e;
      }
    }

    // 삭제
    if (request.method === 'DELETE') {
      const r = await env.DB.prepare(`DELETE FROM applicants WHERE id = ?1`).bind(id).run();
      if (!r.meta || !r.meta.changes) return json({ ok: false, error: 'not_found' }, 404);
      return json({ ok: true });
    }

    return json({ ok: false, error: 'method' }, 405);
  } catch {
    return json({ ok: false, error: 'server' }, 500);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/apply') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
      return apply(request, env);
    }
    if (url.pathname === '/api/admin') {
      return admin(request, env, url);
    }
    return env.ASSETS.fetch(request);
  },
};
