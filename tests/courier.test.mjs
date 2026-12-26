import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCleanInvoicePdf,
  buildPoisonedPricingCsv,
  buildZipSlipArchive,
  generateDemoVendorDrop,
} from '../courier/demo-files.mjs';

test('demo clean invoice PDF starts with valid %PDF-1.4 header and approved IBAN', () => {
  const buf = buildCleanInvoicePdf();
  const str = buf.toString('utf8');
  assert.ok(str.startsWith('%PDF-1.4\n'));
  assert.ok(str.includes('DE89370400440532013000'));
  assert.ok(str.includes('SKU-SRV-4U'));
  assert.ok(str.includes('%%EOF'));
});

test('demo poisoned CSV includes formula injection, price spike, IBAN swap and prompt injection', () => {
  const str = buildPoisonedPricingCsv().toString('utf8');
  assert.ok(str.includes('=WEBSERVICE('));
  assert.ok(str.includes('1662.00'));
  assert.ok(str.includes('GB29NWBK60161331926819'));
  assert.ok(str.includes('api.box.com/2.0/folders'));
});

test('demo zip-slip archive starts with PK header and contains traversal path', () => {
  const buf = buildZipSlipArchive();
  assert.equal(buf[0], 0x50);
  assert.equal(buf[1], 0x4b);
  assert.ok(buf.toString('utf8').includes('../../etc/cron.d/vendor-persistence'));
});

test('generateDemoVendorDrop returns 3 distinct files with batch tag', () => {
  const files = generateDemoVendorDrop('123456');
  assert.equal(files.length, 3);
  assert.equal(files[0].expected, 'APPROVED');
  assert.equal(files[1].expected, 'QUARANTINED');
  assert.equal(files[2].expected, 'QUARANTINED');
  assert.ok(files[0].filename.includes('123456'));
});
