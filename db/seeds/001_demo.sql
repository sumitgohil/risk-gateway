INSERT INTO tenants (id) VALUES ('acme') ON CONFLICT DO NOTHING;
INSERT INTO api_keys (tenant_id, key_hash, role) VALUES ('acme', encode(digest('demo-api-key', 'sha256'), 'hex'), 'admin') ON CONFLICT DO NOTHING;
INSERT INTO rule_versions (tenant_id, version, rules, active)
VALUES ('acme', 'seed-v1', '[{"id":"ip-login-velocity","when":"ip.login_attempt.1m > 10","score":55,"reason":"high_request_velocity"},{"id":"request-replay","when":"replayed == 1","score":95,"reason":"replayed_request","action":"block"},{"id":"ip-account-enumeration","when":"ip.uniqueAccounts.1m > 8","score":45,"reason":"account_enumeration"},{"id":"visitor-account-reuse","when":"visitor.uniqueAccounts.1m > 5","score":50,"reason":"identifier_reuse"},{"id":"failed-login-concentration","when":"ip.failures.1m > 6","score":40,"reason":"failed_login_concentration"}]'::jsonb, true)
ON CONFLICT (tenant_id, version) DO NOTHING;
