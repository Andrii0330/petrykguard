const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateUploadFile,
  validateTimeRange,
  formatPresetRange,
} = require('/tmp/kness-log-ingest/logIngest.js');

test('accepts supported log uploads and rejects CSV explicitly', () => {
  assert.equal(validateUploadFile('events.log').allowed, true);
  assert.equal(validateUploadFile('events.txt').allowed, true);
  assert.equal(validateUploadFile('events.json').allowed, true);
  assert.equal(validateUploadFile('events.xml').allowed, true);
  assert.deepEqual(validateUploadFile('events.csv'), {
    allowed: false,
    reason: 'CSV parsing is pending backend support.',
  });
  assert.equal(validateUploadFile('events.exe').allowed, false);
});

test('rejects reversed time range and accepts valid UTC boundaries', () => {
  assert.equal(
    validateTimeRange('2026-12-12T10:00', '2026-12-12T09:00'),
    'Start time must be before end time.',
  );
  assert.equal(validateTimeRange('2026-12-12T09:00', '2026-12-12T10:00'), null);
  assert.equal(validateTimeRange('', ''), null);
});

test('builds UTC ISO preset boundaries from a fixed local date', () => {
  const now = new Date('2026-12-12T12:00:00.000Z');
  assert.deepEqual(formatPresetRange('1h', now), {
    startTime: '2026-12-12T11:00:00.000Z',
    endTime: '2026-12-12T12:00:00.000Z',
  });
  assert.equal(formatPresetRange('clear', now), null);
});
