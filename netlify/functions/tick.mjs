export default async (req) => {
  const secret = process.env.TICK_SECRET;
  if (!secret) return new Response('tick not configured', { status: 503 });
  const res = await fetch('https://handsoff-oauth.netlify.app/internal/tick', {
    method: 'POST',
    headers: { 'X-Tick-Secret': secret },
  });
  return new Response(`tick ${res.status}`, { status: 200 });
};

export const config = { schedule: '*/10 * * * *' };
