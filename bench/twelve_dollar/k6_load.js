import http from 'k6/http';
import { check } from 'k6';

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:18090';
const JWT = __ENV.JWT_TOKEN || '';
const N_USERS = parseInt(__ENV.N_USERS || '50000', 10);
const N_POSTS = parseInt(__ENV.N_POSTS || '500000', 10);
const VUS = parseInt(__ENV.VUS || '200', 10);
const DURATION = __ENV.DURATION || '10s';

export const options = {
  vus: VUS,
  duration: DURATION,
  thresholds: {
    http_req_failed: ['rate<0.001'],
    http_req_duration: ['p(99)<150'],
  },
};

export default function () {
  const r = Math.random();
  if (r < 0.40) {
    const res = http.get(`${BASE}/api/posts`, { tags: { name: 'GET /api/posts' } });
    check(res, { 'posts 200': (x) => x.status === 200 && x.body.length > 2 });
  } else if (r < 0.65) {
    const pid = 1 + Math.floor(Math.random() * N_POSTS);
    const res = http.get(`${BASE}/api/posts/${pid}`, { tags: { name: 'GET /api/posts/:id' } });
    check(res, { 'post 200': (x) => x.status === 200 });
  } else if (r < 0.85) {
    const uid = 1 + Math.floor(Math.random() * N_USERS);
    const res = http.get(`${BASE}/api/users/${uid}`, { tags: { name: 'GET /api/users/:id' } });
    check(res, { 'user 200': (x) => x.status === 200 });
  } else if (r < 0.90) {
    const res = http.get(`${BASE}/health`, { tags: { name: 'GET /health' } });
    check(res, { 'health 200': (x) => x.status === 200 });
  } else if (r < 0.96) {
    const pid = 1 + Math.floor(Math.random() * N_POSTS);
    const res = http.post(`${BASE}/api/posts/${pid}/like`, null, {
      headers: { Authorization: `Bearer ${JWT}` },
      tags: { name: 'POST /api/posts/:id/like' },
    });
    check(res, { 'like 200': (x) => x.status === 200 });
  } else {
    const res = http.post(
      `${BASE}/api/posts`,
      JSON.stringify({ title: 'k6 post', body: 'group commit verified' }),
      {
        headers: { Authorization: `Bearer ${JWT}`, 'Content-Type': 'application/json' },
        tags: { name: 'POST /api/posts' },
      }
    );
    check(res, { 'create 201': (x) => x.status === 201 });
  }
}
