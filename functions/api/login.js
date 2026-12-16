export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  if (!env.GITHUB_CLIENT_ID) {
    return new Response("Chưa cấu hình biến môi trường GITHUB_CLIENT_ID trên Cloudflare Pages.", { status: 500 });
  }

  const redirectUri = `${url.origin}/api/callback`;
  const githubAuthUrl =
    `https://github.com/login/oauth/authorize` +
    `?client_id=${encodeURIComponent(env.GITHUB_CLIENT_ID)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&scope=read:user`;

  return Response.redirect(githubAuthUrl, 302);
}
