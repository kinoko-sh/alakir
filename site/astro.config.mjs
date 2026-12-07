import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://alakir.dev',
  integrations: [
    starlight({
      title: 'ALAKIR',
      description: 'Self-hosted cloud runtime in a single Rust binary.',
      logo: {
        light: './src/assets/logo-light.svg',
        dark: './src/assets/logo-dark.svg',
      },
      favicon: '/favicon.svg',
      customCss: ['./src/styles/alakir.css'],
      editLink: {
        baseUrl: 'https://github.com/kinoko-sh/alakir/edit/main/site/',
      },
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/kinoko-sh/alakir' },
        { icon: 'discord', label: 'Discord', href: 'https://discord.gg/gJEMdSBjfS' },
      ],
      sidebar: [
        {
          label: 'Start Here',
          items: [
            { label: 'Introduction', slug: 'docs' },
            { label: 'Quickstart', slug: 'docs/getting-started/quickstart' },
            { label: 'Architecture', slug: 'docs/getting-started/architecture' },
          ],
        },
        {
          label: 'Workloads',
          items: [
            { label: 'Apps & Nix Packaging', slug: 'docs/workloads/apps' },
            { label: 'Services', slug: 'docs/workloads/services' },
            { label: 'Jobs & Crons', slug: 'docs/workloads/jobs-and-crons' },
            { label: 'Sandboxes', slug: 'docs/workloads/sandboxes' },
            { label: 'Workers', slug: 'docs/workloads/workers' },
          ],
        },
        {
          label: 'State & Primitives',
          items: [
            { label: 'Postgres (Mini-Neon)', slug: 'docs/primitives/postgres' },
            { label: 'Durable Objects', slug: 'docs/primitives/durable-objects' },
            { label: 'Workflows & Temporal', slug: 'docs/primitives/workflows' },
            { label: 'Streams', slug: 'docs/primitives/streams' },
            { label: 'Leases, KV & CAS', slug: 'docs/primitives/coordination' },
          ],
        },
        {
          label: 'Alchemy (TypeScript)',
          items: [
            { label: 'Overview & Setup', slug: 'docs/alchemy/overview' },
            { label: 'Resources & Bindings', slug: 'docs/alchemy/resources' },
            { label: 'JS Durable Objects & Domain', slug: 'docs/alchemy/durable-objects' },
          ],
        },
        {
          label: 'First-Party Apps',
          items: [
            { label: 'Djinn (Agent Sessions)', slug: 'docs/apps/djinn' },
            { label: 'Conclave (Source Control)', slug: 'docs/apps/conclave' },
          ],
        },
        {
          label: 'Security & Operations',
          items: [
            { label: 'Capabilities & Secrets', slug: 'docs/operations/capabilities-and-secrets' },
            { label: 'Identity & Edge Auth', slug: 'docs/operations/auth' },
            { label: 'Observability', slug: 'docs/operations/observability' },
            { label: 'Cluster & Infrastructure', slug: 'docs/operations/cluster' },
            { label: 'Upgrades & Changelog', slug: 'docs/operations/upgrades' },
            { label: 'Built-in CI & Nix Cache', slug: 'docs/operations/ci' },
            { label: 'Model Fuzzing', slug: 'docs/operations/fuzzing' },
            { label: 'Testing & Kinoko DST', slug: 'docs/operations/testing' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'CLI Reference', slug: 'docs/reference/cli' },
            { label: 'Nix API (lib.alakir)', slug: 'docs/reference/nix-api' },
            { label: 'Temporal Compatibility', slug: 'docs/reference/temporal' },
            { label: 'Wasm ABI & SDKs', slug: 'docs/reference/wasm-abi' },
          ],
        },
      ],
    }),
  ],
});
