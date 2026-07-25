import fp from 'fastify-plugin';
import type { FastifyPluginAsync, FastifyRequest } from 'fastify';
import type { RiskDecision, RiskEngineOptions } from '@risk-gateway/core';
import { createRiskEngine, riskEventSchema } from '@risk-gateway/core';

declare module 'fastify' {
  interface FastifyRequest {
    riskDecision?: RiskDecision;
  }
}

export interface RiskGatewayPluginOptions extends RiskEngineOptions {
  eventFromRequest(request: FastifyRequest): unknown;
  onDecision?(decision: RiskDecision, request: FastifyRequest): void | Promise<void>;
}

const plugin: FastifyPluginAsync<RiskGatewayPluginOptions> = async (app, options) => {
  const engine = createRiskEngine(options);
  app.addHook('preHandler', async (request, reply) => {
    const event = riskEventSchema.safeParse(options.eventFromRequest(request));
    if (!event.success) return reply.code(400).send({ error: 'invalid_risk_event' });
    const decision = await engine.evaluate(event.data);
    request.riskDecision = decision;
    await options.onDecision?.(decision, request);
    if (decision.decision === 'block')
      return reply.code(403).send({ error: 'risk_blocked', decision });
  });
};

export const riskGatewayPlugin = fp(plugin, { name: '@risk-gateway/fastify' });
