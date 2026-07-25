/* global __ENV, __ITER, __VU */
import http from 'k6/http';
import { check } from 'k6';
export const options = {
  vus: 5,
  duration: '5s',
  thresholds: { http_req_failed: ['rate<0.01'], http_req_duration: ['p(95)<100'] },
};
export default function () {
  const id = `${__VU}-${__ITER}-${Date.now()}`;
  const response = http.post(
    `${__ENV.BASE_URL}/v1/risk/evaluate`,
    JSON.stringify({
      tenantId: 'acme',
      eventType: 'login_attempt',
      requestId: id,
      ip: `203.0.113.${__ITER % 250}`,
      accountId: `account-${id}`,
    }),
    { headers: { 'content-type': 'application/json', 'x-api-key': 'demo-api-key' } },
  );
  check(response, { 'decision returned': (value) => value.status === 200 });
}
