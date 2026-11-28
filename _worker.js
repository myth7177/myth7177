// 2026-11-28 rev.4 — 관리자 회원 목록(/api/admin/members, GET) 추가: 비밀번호가 맞을 때만 members 표를 최근 가입 순으로 돌려줌. 보기만 함
// 2026-11-28 rev.3 — 카카오 가입·로그인 추가: /api/kakao/login(카카오로 보내기), /api/kakao/callback(돌아온 손님 받기), /api/nickname(닉네임 저장). members 표 사용. 카카오 키는 Secret KAKAO_REST_API_KEY, KAKAO_CLIENT_SECRET에서만 읽음
// 2026-11-28 rev.2 — 관리자 API(/api/admin) 추가: 신청자 목록 보기(GET)·수정(PUT)·삭제(DELETE). 매번 서버에서 비밀번호를 Cloudflare Secret ADMIN_PASSWORD와 비교
// 2026-11-28 rev.1 — 특강 신청 저장 담당 파일 처음 만듦
// 하는 일
//   /api/apply (POST)  : 신청 팝업에서 보낸 내용을 D1 applicants 표에 저장하고, 저장된 정보를 돌려줌
//   /api/admin         : 관리자 페이지(admin.html)용. 비밀번호가 맞을 때만 목록·수정·삭제
//   /api/admin/members : 관리자 페이지 [회원] 탭용. 비밀번호가 맞을 때만 회원 목록 (보기만)
//   /api/kakao/login   : [카카오로 가입하기]·[카카오로 로그인]을 누르면 카카오 본인 확인 화면으로 보냄
//   /api/kakao/callback: 카카오에서 돌아온 손님을 받아 가입·로그인 처리 후 알맞은 화면으로 보냄
//   /api/nickname      : 처음 가입한 사람의 닉네임 저장 (일회용 입장권이 맞고 10분 안일 때만)
//   나머지 주소        : index.html·admin.html·사진 등 원래 파일을 그대로 보여 줌
// 필요한 설정
//   Cloudflare Pages 설정 → 바인딩에서 D1 데이터베이스를 이름 "DB"로 연결
//   Cloudflare Pages 설정 → 변수와 Secret에서 Secret "ADMIN_PASSWORD"를 추가
//   Cloudflare Pages 설정 → 변수와 Secret에서 Secret "KAKAO_REST_API_KEY", "KAKAO_CLIENT_SECRET"을 추가
//   카카오 개발자 화면에 돌아올 주소 https://내주소.pages.dev/api/kakao/callback 등록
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

// 관리자 확인: 통과하면 null, 막히면 막는 답을 돌려줌
async function checkAdmin(request, env) {
  // Secret이 설정되지 않았으면 모든 요청을 막음
  if (!env.ADMIN_PASSWORD) return json({ ok: false, error: 'no_secret' }, 500);
  const given = request.headers.get('X-Admin-Password') || '';
  if (!given || !(await samePassword(given, env.ADMIN_PASSWORD))) {
    return json({ ok: false, error: 'wrong_password' }, 401);
  }
  return null;
}

// ───────── 관리자 회원 목록 (/api/admin/members) ─────────
async function adminMembers(request, env) {
  const blocked = await checkAdmin(request, env);
  if (blocked) return blocked;
  if (request.method !== 'GET') return json({ ok: false, error: 'method' }, 405);
  try {
    // 최근 가입한 사람이 맨 위. 입장권 같은 비밀 값은 보내지 않음
    const { results } = await env.DB.prepare(
      `SELECT id, provider, nickname, joined_at, last_login_at
       FROM members ORDER BY id DESC`
    ).all();
    return json({ ok: true, count: results.length, members: results });
  } catch {
    return json({ ok: false, error: 'server' }, 500);
  }
}

// ───────── 관리자 API (/api/admin) ─────────
async function admin(request, env, url) {
  const blocked = await checkAdmin(request, env);
  if (blocked) return blocked;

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

// ───────── 카카오 가입·로그인 ─────────
const KST_NOW = "datetime('now', '+9 hours')";
const randomHex = (bytes) =>
  [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
const redirect = (to, extraHeaders = {}) =>
  new Response(null, { status: 302, headers: { Location: to, 'Cache-Control': 'no-store', ...extraHeaders } });
const readCookie = (request, name) => {
  const all = request.headers.get('Cookie') || '';
  for (const part of all.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
};
// 결과를 화면 주소의 # 뒤에 붙여 보냄 (# 뒤는 서버 기록에 남지 않음)
const toPage = (page, params, extraHeaders) => redirect(`/${page}#` + new URLSearchParams(params).toString(), extraHeaders);
const STATE_COOKIE = 'kakao_state';
const clearState = { 'Set-Cookie': `${STATE_COOKIE}=; Path=/api/kakao; Max-Age=0; HttpOnly; Secure; SameSite=Lax` };

// 새 일회용 입장권을 만들어 저장하고 닉네임 화면으로 보냄
async function sendToNickname(env, memberId) {
  const token = randomHex(32);
  await env.DB.prepare(`UPDATE members SET join_token = ?1, token_created_at = ${KST_NOW} WHERE id = ?2`)
    .bind(token, memberId)
    .run();
  return toPage('nickname.html', { t: token }, clearState);
}

// 가입한 회원: 최근 로그인 날짜만 바꿈
const touchLogin = (env, memberId) =>
  env.DB.prepare(`UPDATE members SET last_login_at = ${KST_NOW} WHERE id = ?1`).bind(memberId).run();

// ① 카카오로 보내기 (?mode=signup 또는 ?mode=login)
function kakaoLogin(env, url) {
  const mode = url.searchParams.get('mode') === 'signup' ? 'signup' : 'login';
  const page = mode === 'signup' ? 'signup.html' : 'login.html';
  if (!env.KAKAO_REST_API_KEY) return toPage(page, { r: 'error' });
  // 다른 사람이 "돌아온 척"하지 못하게 임시 표식을 만들어 브라우저에 10분 동안 남김
  const state = randomHex(16);
  const q = new URLSearchParams({
    response_type: 'code',
    client_id: env.KAKAO_REST_API_KEY,
    redirect_uri: `${url.origin}/api/kakao/callback`,
    state,
  });
  return redirect(`https://kauth.kakao.com/oauth/authorize?${q}`, {
    'Set-Cookie': `${STATE_COOKIE}=${state}.${mode}; Path=/api/kakao; Max-Age=600; HttpOnly; Secure; SameSite=Lax`,
  });
}

// 카카오에서 받은 확인 코드로 카카오 회원번호를 알아냄. 실패하면 ''
async function kakaoUserId(env, url, code) {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: env.KAKAO_REST_API_KEY,
    redirect_uri: `${url.origin}/api/kakao/callback`,
    code,
  });
  if (env.KAKAO_CLIENT_SECRET) form.set('client_secret', env.KAKAO_CLIENT_SECRET);
  const tokenRes = await fetch('https://kauth.kakao.com/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8' },
    body: form.toString(),
  });
  if (!tokenRes.ok) return '';
  const { access_token } = await tokenRes.json();
  if (!access_token) return '';
  const meRes = await fetch('https://kapi.kakao.com/v2/user/me', {
    headers: { Authorization: `Bearer ${access_token}` },
  });
  if (!meRes.ok) return '';
  const me = await meRes.json();
  return me && me.id != null ? String(me.id) : '';
}

// ② 카카오에서 돌아온 손님 받기
async function kakaoCallback(request, env, url) {
  const [savedState, savedMode] = readCookie(request, STATE_COOKIE).split('.');
  const mode = savedMode === 'signup' ? 'signup' : 'login';
  const page = mode === 'signup' ? 'signup.html' : 'login.html';
  const fail = () => toPage(page, { r: 'error' }, clearState);

  const code = url.searchParams.get('code');
  if (!code || !savedState || url.searchParams.get('state') !== savedState || !env.KAKAO_REST_API_KEY) return fail();

  try {
    const uid = await kakaoUserId(env, url, code);
    if (!uid) return fail();

    const find = () =>
      env.DB.prepare(`SELECT id, nickname FROM members WHERE provider = 'kakao' AND provider_user_id = ?1`)
        .bind(uid)
        .first();
    let m = await find();

    if (mode === 'signup') {
      if (!m) {
        // 처음 온 사람: 닉네임 없이 먼저 저장
        try {
          await env.DB.prepare(`INSERT INTO members (provider, provider_user_id) VALUES ('kakao', ?1)`).bind(uid).run();
        } catch (e) {
          if (!isDuplicate(e)) throw e; // 거의 같은 순간 두 번 눌렀을 때는 이미 저장된 것을 씀
        }
        m = await find();
        return sendToNickname(env, m.id);
      }
      if (!m.nickname) return sendToNickname(env, m.id);
      // 이미 가입한 사람: 알려 주고 로그인 처리
      await touchLogin(env, m.id);
      return toPage('signup.html', { r: 'already', nick: m.nickname }, clearState);
    }

    // 로그인
    if (!m) return toPage('login.html', { r: 'notmember' }, clearState);
    if (!m.nickname) return sendToNickname(env, m.id);
    await touchLogin(env, m.id);
    return toPage('login.html', { r: 'ok', nick: m.nickname }, clearState);
  } catch {
    return fail();
  }
}

// ③ 닉네임 저장
async function saveNickname(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: 'bad_request' }, 400);
  }
  const token = typeof body.token === 'string' ? body.token : '';
  const nickname = typeof body.nickname === 'string' ? body.nickname.trim() : '';
  const len = [...nickname].length;
  if (len < 2 || len > 12) return json({ ok: false, error: 'invalid' }, 400);
  if (!/^[0-9a-f]{64}$/.test(token)) return json({ ok: false, error: 'expired' }, 410);

  try {
    // 입장권이 맞고 만든 지 10분이 지나지 않은 회원만
    const m = await env.DB.prepare(
      `SELECT id FROM members
       WHERE join_token = ?1 AND token_created_at >= datetime('now', '+9 hours', '-10 minutes')`
    )
      .bind(token)
      .first();
    if (!m) return json({ ok: false, error: 'expired' }, 410);
    try {
      const row = await env.DB.prepare(
        `UPDATE members
         SET nickname = ?1, join_token = NULL, token_created_at = NULL, last_login_at = ${KST_NOW}
         WHERE id = ?2 AND join_token = ?3
         RETURNING nickname`
      )
        .bind(nickname, m.id, token)
        .first();
      if (!row) return json({ ok: false, error: 'expired' }, 410);
      return json({ ok: true, nickname: row.nickname });
    } catch (e) {
      if (isDuplicate(e)) return json({ ok: false, error: 'duplicate' }, 409);
      throw e;
    }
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
    if (url.pathname === '/api/admin/members') return adminMembers(request, env);
    if (url.pathname === '/api/kakao/login') return kakaoLogin(env, url);
    if (url.pathname === '/api/kakao/callback') return kakaoCallback(request, env, url);
    if (url.pathname === '/api/nickname') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
      return saveNickname(request, env);
    }
    return env.ASSETS.fetch(request);
  },
};
