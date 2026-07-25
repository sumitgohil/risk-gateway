import http from 'k6/http';
import { check } from 'k6';

/* global __ENV, __VU, __ITER */

export const options = {
  vus: 2,
  duration: '3s',
  thresholds: { http_req_failed: ['rate<0.01'], http_req_duration: ['p(95)<200'] },
};

export default function () {
  const response = http.post(
    `${__ENV.BASE_URL}/v1/risk/evaluate`,
    JSON.stringify({
      tenantId: 'acme',
      eventType: 'api_call',
      requestId: `${__VU}-${__ITER}`,
      ip: '203.0.113.99',
    }),
    { headers: { 'content-type': 'application/json', 'x-api-key': 'demo-api-key' } },
  );
  check(response, {
    'decision returned': (result) => result.status === 200 || result.status === 403,
  });
}
