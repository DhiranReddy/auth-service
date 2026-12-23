// Cloudflare Worker with a cron trigger (every 10 min) that keeps the Render free instance awake.
// Render spins free services down after 15 min without inbound traffic.
export default {
  async scheduled(_event, env) {
    const res = await fetch(env.TARGET_URL ?? 'https://auth-service.onrender.com/health');
    console.log(`keepalive ${res.status}`);
  },
};
