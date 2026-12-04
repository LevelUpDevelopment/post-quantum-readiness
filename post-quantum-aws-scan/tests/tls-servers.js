// Local TLS servers for testing tls-handshake-test.sh. Started by scripts/run-tests.sh.
// Usage: node tls-servers.js CERT_DIR BASE_PORT
// Prints READY once every server is listening, or UNSUPPORTED if this Node cannot offer hybrid groups.
'use strict';
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');

const [dir, baseArg] = process.argv.slice(2);
const base = Number(baseArg) || 19443;
const kc = (n) => ({
  key: fs.readFileSync(path.join(dir, n + '.key.pem')),
  cert: fs.readFileSync(path.join(dir, n + '.crt.pem')),
});

try {
  tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768' });
} catch (e) {
  console.log('UNSUPPORTED');
  process.exit(3);
}

let pending = 0;
const ready = () => { pending -= 1; if (pending === 0) console.log('READY'); };
const mk = (offset, opts) => {
  pending += 1;
  tls.createServer(opts, (s) => { s.on('error', () => {}); s.end(); })
    .on('tlsClientError', () => {})
    .listen(base + offset, '127.0.0.1', ready);
};

mk(0, { ...kc('rsa2048'), ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-384' }); // every hybrid group
mk(1, { ...kc('ec256'), ecdhCurve: 'X25519:P-256' });                                                        // classical only
mk(2, { ...kc('rsa3072'), maxVersion: 'TLSv1.2' });                                                          // TLS 1.2 only
mk(4, { ...kc('rsa2048'), ecdhCurve: 'X25519MLKEM768:X25519' });                                             // one hybrid group
mk(5, { ...kc('rsa2048'), minVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0', ecdhCurve: 'X25519:P-256' }); // TLS 1.0 and 1.1 on

pending += 1;                                                                                               // answers, but is not TLS
net.createServer((s) => { s.on('error', () => {}); s.write('220 hello, not tls\r\n'); setTimeout(() => s.destroy(), 300); })
  .listen(base + 3, '127.0.0.1', ready);
