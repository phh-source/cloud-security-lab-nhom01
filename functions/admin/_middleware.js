async function verifyJWT(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const data = encoder.encode(`${headerB64}.${payloadB64}`);
    const sigStr = atob(sigB64.replace(/-/g, "+").replace(/_/g, "/"));
    const sigBytes = new Uint8Array(sigStr.length);
    for (let i = 0; i < sigStr.length; i++) sigBytes[i] = sigStr.charCodeAt(i);

    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, data);
    if (!valid) return null;

    const payloadJson = atob(payloadB64.replace(/-/g, "+").replace(/_/g, "/"));
    const payload = JSON.parse(payloadJson);

    if (!payload.exp || Date.now() / 1000 > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const match = cookieHeader.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]*)"));
  return match ? decodeURIComponent(match[1]) : null;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const token = getCookie(request.headers.get("Cookie"), "cf_lab_session");

  if (!token || !env.SESSION_SECRET) {
    return Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302);
  }

  const user = await verifyJWT(token, env.SESSION_SECRET);
  if (!user) {
    return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
  }

  const allowedList = (env.ALLOWED_USERS || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedList.includes((user.username || "").toLowerCase())) {
    const html403 = `<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>403 Forbidden - Từ chối truy cập</title>
<style>
  body { font-family: "Segoe UI", sans-serif; background: #fef2f2; color: #7f1d1d; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .box { background: #fff; border: 2px solid #dc2626; border-radius: 10px; padding: 32px; max-width: 520px; box-shadow: 0 4px 12px rgba(0,0,0,0.08); }
  h1 { margin-top: 0; color: #b91c1c; font-size: 1.5rem; }
  code { background: #fee2e2; padding: 2px 6px; border-radius: 4px; }
  .btn { display: inline-block; margin-top: 16px; padding: 10px 18px; background: #b91c1c; color: #fff; text-decoration: none; border-radius: 6px; }
</style></head>
<body>
  <div class="box">
    <h1>403 Forbidden – Không đủ quyền truy cập</h1>
    <p>Bạn đã xác thực danh tính (Authentication) thành công với tài khoản GitHub: <code>${user.username}</code>.</p>
    <p>Tuy nhiên tài khoản này <strong>không nằm trong chính sách cho phép (Authorization Policy / ALLOWED_USERS)</strong> nên lớp kiểm soát Zero Trust đã từ chối truy cập vào khu vực <code>/admin</code>.</p>
    <a class="btn" href="/api/logout">Đăng xuất &amp; quay lại trang chủ</a>
  </div>
</body></html>`;
    return new Response(html403, {
      status: 403,
      headers: { "Content-Type": "text/html; charset=UTF-8" },
    });
  }

  const response = await next();
  const newHeaders = new Headers(response.headers);
  newHeaders.set("Cache-Control", "no-store");
  newHeaders.set("X-Access-User", user.username);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders,
  });
}
