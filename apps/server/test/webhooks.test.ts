import { describe, expect, it } from 'vitest';
import { deriveWebhookSecret, isPublicIpAddress, signWebhookPayload } from '../src/webhooks.js';

describe('webhook delivery safety', () => {
  it('rejects private, loopback, and mapped private destinations', () => {
    expect(isPublicIpAddress('127.0.0.1')).toBe(false);
    expect(isPublicIpAddress('10.0.0.1')).toBe(false);
    expect(isPublicIpAddress('169.254.169.254')).toBe(false);
    expect(isPublicIpAddress('::1')).toBe(false);
    expect(isPublicIpAddress('fc00::1')).toBe(false);
    expect(isPublicIpAddress('::ffff:127.0.0.1')).toBe(false);
    expect(isPublicIpAddress('203.0.113.10')).toBe(true);
  });

  it('derives stable endpoint secrets and signs the exact delivery envelope', () => {
    const secret = deriveWebhookSecret('b9f5f9d3-5ddf-40b5-99f4-59cc4ddcdf38', 'server-secret');
    expect(secret).toBe(
      deriveWebhookSecret('b9f5f9d3-5ddf-40b5-99f4-59cc4ddcdf38', 'server-secret'),
    );
    expect(
      signWebhookPayload('{"id":"event"}', 'event', '2026-01-01T00:00:00.000Z', secret),
    ).not.toBe(
      signWebhookPayload('{"id":"different"}', 'event', '2026-01-01T00:00:00.000Z', secret),
    );
  });
});
