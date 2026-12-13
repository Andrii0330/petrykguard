const test = require('node:test');
const assert = require('node:assert/strict');
const { buildContainmentMarkdown } = require('/tmp/kness-ticket-export/ticketExport.js');

test('renders containment steps as unchecked and checked markdown items', () => {
  const markdown = buildContainmentMarkdown(
    ['Isolate host', 'Reset account'],
    new Set([1]),
  );
  assert.equal(markdown, '- [ ] Isolate host\n- [x] Reset account');
});
