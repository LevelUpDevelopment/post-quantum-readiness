// Syntax and name check for the Resource Graph queries, using Microsoft's Kusto language service.
// Usage: node check-kql.js PATH_TO/node_modules/@kusto/language-service-next QUERIES_DIR
// (install the module first: npm install @kusto/language-service-next)
//
// This checks full Kusto syntax against the standard Resource Graph columns. Resource Graph supports
// a subset of Kusto, so a clean result here does not prove a query runs. It does catch typos,
// reserved words used as column names, and wrong function arguments.
'use strict';
const fs = require('fs');
const vm = require('vm');
const path = require('path');

const [moduleDir, queriesDir] = process.argv.slice(2);
if (!moduleDir || !queriesDir) {
  console.error('Usage: node check-kql.js MODULE_DIR QUERIES_DIR');
  process.exit(2);
}

const ctx = { console, setTimeout, clearTimeout, setImmediate };
vm.createContext(ctx);
for (const f of ['bridge.min.js', 'Kusto.Language.Bridge.min.js']) {
  try {
    vm.runInContext(fs.readFileSync(path.join(moduleDir, f), 'utf8'), ctx, { filename: f });
  } catch (e) {
    console.error('Could not load ' + f + ': ' + String(e.message).slice(0, 200));
    process.exit(2);
  }
}
const K = ctx.Kusto.Language;
const S = K.Symbols;

const columns = [
  ['id', 'string'], ['name', 'string'], ['type', 'string'], ['tenantId', 'string'], ['kind', 'string'],
  ['location', 'string'], ['resourceGroup', 'string'], ['subscriptionId', 'string'], ['managedBy', 'string'],
  ['sku', 'dynamic'], ['plan', 'dynamic'], ['properties', 'dynamic'], ['tags', 'dynamic'],
  ['identity', 'dynamic'], ['zones', 'dynamic'], ['extendedLocation', 'dynamic'],
];
const schema = '(' + columns.map(([n, t]) => "['" + n + "']:" + t).join(', ') + ')';
const tables = ['resources', 'resourcecontainers', 'securityresources', 'appserviceresources', 'advisorresources']
  .map((n) => S.TableSymbol.From(schema).WithName(n));

let globals = null;
for (const c of Object.keys(S.DatabaseSymbol).filter((k) => k.startsWith('$ctor') || k === 'ctor')) {
  try {
    const db = new S.DatabaseSymbol[c]('db', tables);
    const n = db.Tables ? (db.Tables.Count !== undefined ? db.Tables.Count : db.Tables.length) : -1;
    if (n === tables.length) { globals = K.GlobalState.Default.WithDatabase(db); break; }
  } catch (e) { /* try the next constructor */ }
}
if (!globals) console.log('note: table schemas could not be loaded, so this is a syntax check only');

const count = (d) => (d.Count !== undefined ? d.Count : d.length);
const item = (d, i) => (d.getItem ? d.getItem(i) : d[i]);

let problems = 0;
let checked = 0;
for (const f of fs.readdirSync(queriesDir).filter((x) => x.endsWith('.kql')).sort()) {
  const q = fs.readFileSync(path.join(queriesDir, f), 'utf8').split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  const code = globals ? K.KustoCode.ParseAndAnalyze(q, globals) : K.KustoCode.Parse(q);
  const d = code.GetDiagnostics();
  checked += 1;
  for (let i = 0; i < count(d); i++) {
    const x = item(d, i);
    problems += 1;
    console.log(f + ': ' + x.Message + ' near [' + q.substr(x.Start, Math.max(x.Length, 1) + 25).replace(/\n/g, ' ') + ']');
  }
  if ((q.match(/mv-expand/g) || []).length > 3) {
    problems += 1;
    console.log(f + ': more than three mv-expand operators, which Resource Graph does not allow');
  }
}

// Control: a deliberately broken query has to be caught, or the checker itself is not working.
if (count(K.KustoCode.Parse('resources | where type =~ | project id').GetDiagnostics()) === 0) {
  console.log('checker self-test failed: a broken query was not reported');
  process.exit(2);
}
console.log(checked + ' queries checked, ' + problems + ' problems');
process.exit(problems === 0 ? 0 : 1);
