import { getNodeAutoInstrumentations } from '@opentelemetry/auto-instrumentations-node';
import { NodeSDK } from '@opentelemetry/sdk-node';

let telemetry: NodeSDK | undefined;

export async function initializeTelemetry(
  endpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT,
): Promise<void> {
  if (!endpoint) return;
  telemetry = new NodeSDK({ instrumentations: [getNodeAutoInstrumentations()] });
  await telemetry.start();
}

export async function shutdownTelemetry(): Promise<void> {
  await telemetry?.shutdown();
}
