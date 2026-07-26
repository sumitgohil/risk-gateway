import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const playground = await readFile(
  new URL('../dist/playground/index.html', import.meta.url),
  'utf8',
);
const rules = await readFile(new URL('../dist/rules/index.html', import.meta.url), 'utf8');
const index = await readFile(new URL('../dist/index.html', import.meta.url), 'utf8');
const scenarioTester = await readFile(
  new URL('../dist/scenario-tester/index.html', import.meta.url),
  'utf8',
);

assert.match(playground, /<astro-island[^>]+component-export="Playground"/);
assert.match(playground, /component-url="\/_astro\/Playground\.[^"]+\.js"/);
assert.doesNotMatch(playground, /import \{ Playground \}/);
assert.doesNotMatch(playground, /<Playground client:only/);
assert.doesNotMatch(playground, /data-has-sidebar/);
assert.match(rules, /href="\.\.\/playground\//);
assert.match(scenarioTester, /<astro-island[^>]+component-export="ScenarioTester"/);
assert.match(scenarioTester, /component-url="\/_astro\/ScenarioTester\.[^"]+\.js"/);
assert.doesNotMatch(scenarioTester, /data-has-sidebar/);
assert.match(index, /href="\.\/scenario-tester\//);
