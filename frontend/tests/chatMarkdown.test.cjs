const test = require('node:test');
const assert = require('node:assert/strict');
const { parseChatBlocks } = require('/tmp/kness-chat-markdown/chatMarkdown.js');

test('parses bold, lists, inline code, and keeps HTML-like text as plain text', () => {
  const blocks = parseChatBlocks(
    '**Важно**\n- один\n- два\n1. перший\n2. другий\n`T1078`\n<script>alert(1)</script>',
  );
  assert.equal(blocks.length, 5);
  assert.deepEqual(blocks[0], { type: 'paragraph', text: '**Важно**' });
  assert.deepEqual(blocks[1], { type: 'unordered', items: ['один', 'два'] });
  assert.deepEqual(blocks[2], { type: 'ordered', items: ['перший', 'другий'] });
  assert.deepEqual(blocks[3], { type: 'paragraph', text: '`T1078`' });
  assert.deepEqual(blocks[4], { type: 'paragraph', text: '<script>alert(1)</script>' });
});
