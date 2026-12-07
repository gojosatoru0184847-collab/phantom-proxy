'use strict';
const crypto = require('node:crypto');
function authorized(request, secret) {
  if (!secret) return true;
  const supplied = Buffer.from(request.headers['x-api-key'] || '', 'utf8');
  const expected = Buffer.from(secret, 'utf8');
  // timingSafeEqual memerlukan panjang buffer yang sama.
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}
module.exports = { authorized };
