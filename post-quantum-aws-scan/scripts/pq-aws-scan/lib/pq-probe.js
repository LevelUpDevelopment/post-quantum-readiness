// Asks one server whether it accepts one TLS 1.3 key exchange group.
// Usage: node pq-probe.js HOST PORT GROUP [TIMEOUT_SECONDS]
// Prints one word: yes, no, or client-unsupported (this Node cannot offer the group).
//
// The probe completes a handshake and closes. It sends no application data.
// Certificate checking is off on purpose: only the key exchange is being tested,
// and internal hosts often use a private certificate authority.
'use strict';
const tls = require('tls');

const [host, port, group, timeoutArg] = process.argv.slice(2);
if (!host || !port || !group) {
  console.error('Usage: node pq-probe.js HOST PORT GROUP [TIMEOUT_SECONDS]');
  process.exit(2);
}
const timeoutMs = (Number(timeoutArg) > 0 ? Number(timeoutArg) : 10) * 1000;

let finished = false;
function finish(word, why) {
  if (finished) return;
  finished = true;
  if (why) console.error(why);
  console.log(word);
  process.exit(0);
}

let context;
try {
  context = tls.createSecureContext({ ecdhCurve: group, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' });
} catch (e) {
  finish('client-unsupported', String(e && e.message));
}

const socket = tls.connect({
  host,
  port: Number(port),
  servername: /^[0-9.]+$/.test(host) || host.includes(':') ? undefined : host,
  secureContext: context,
  rejectUnauthorized: false,
}, () => {
  socket.destroy();
  finish('yes');
});
socket.setTimeout(timeoutMs, () => {
  socket.destroy();
  finish('no', 'timed out');
});
socket.on('error', (e) => finish('no', String(e && (e.code || e.message))));
