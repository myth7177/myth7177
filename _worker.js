// 2026-11-28 rev.1 — 특강 신청 저장 담당 파일 처음 만듦
// 하는 일: 신청 팝업에서 보낸 내용을 D1 applicants 표에 저장하고, 저장된 정보를 돌려줌
// 주소: /api/apply (POST). 나머지 주소는 index.html·사진 등 원래 파일을 그대로 보여 줌
// 필요한 설정: Cloudflare Pages 설정 → 바인딩에서 D1 데이터베이스를 이름 "DB"로 연결
// 비밀번호·키 값은 이 파일에 넣지 않음

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });

// 글자 앞뒤 띄어쓰기를 지우고, 너무 긴 글자는 자름
const clean = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

async function apply(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: 'bad_request' }, 400);
  }

  const name = clean(body.name, 50);
  const phone = clean(body.phone, 30);
  const email = clean(body.email, 100);
  const org = clean(body.org, 100) || null;
  const position = clean(body.position, 50) || null;

  // 필수 칸(이름·연락처·이메일) 확인
  if (!name || !phone || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json({ ok: false, error: 'invalid' }, 400);
  }

  try {
    const row = await env.DB.prepare(
      `INSERT INTO applicants (name, org, position, phone, email)
       VALUES (?1, ?2, ?3, ?4, ?5)
       RETURNING id, name, org, position, phone, email, created_at`
    )
      .bind(name, org, position, phone, email)
      .first();
    return json({ ok: true, applicant: row });
  } catch (e) {
    // 같은 이메일이 이미 있으면 409로 알려 줌
    if (String(e && e.message).includes('UNIQUE')) {
      return json({ ok: false, error: 'duplicate' }, 409);
    }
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
    return env.ASSETS.fetch(request);
  },
};
