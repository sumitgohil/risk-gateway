import { defineConfig } from 'astro/config';
import mdx from '@astrojs/mdx';
import starlight from '@astrojs/starlight';
import react from '@astrojs/react';

const base = process.env.DOCS_BASE ?? '/';

export default defineConfig({
  site: process.env.DOCS_SITE ?? 'http://localhost:4321',
  base,
  integrations: [
    starlight({
      title: 'Risk Gateway',
      description: 'Developer documentation for Risk Gateway.',
      defaultLocale: 'root',
      customCss: ['./src/styles/labs.css'],
      sidebar: [
        {
          label: 'Introduction',
          items: [
            { label: 'Overview', slug: 'index' },
            { label: 'Architecture', slug: 'architecture' },
          ],
        },
        {
          label: 'Get started',
          items: [
            { label: 'Quickstart', slug: 'getting-started/quickstart' },
            { label: 'Configuration', slug: 'getting-started/configuration' },
          ],
        },
        {
          label: 'Risk decisions',
          items: [
            { label: 'Rule language', slug: 'rules' },
            { label: 'Signals and Redis', slug: 'signals' },
            { label: 'Lists and policies', slug: 'governance' },
            { label: 'Interactive Playground', slug: 'playground' },
            { label: 'Scenario Tester', slug: 'scenario-tester' },
          ],
        },
        {
          label: 'Control plane',
          items: [
            { label: 'Rule versions and rollouts', slug: 'rule-lifecycle' },
            { label: 'Investigations and reviews', slug: 'investigations' },
            { label: 'API keys and security', slug: 'security' },
            { label: 'Webhooks', slug: 'webhooks' },
          ],
        },
        {
          label: 'Integrate and operate',
          items: [
            { label: 'SDK integrations', slug: 'integrations' },
            { label: 'Operations', slug: 'operations' },
            { label: 'REST API', slug: 'api' },
          ],
        },
      ],
    }),
    mdx(),
    react(),
  ],
});
