'use strict';
/**
 * FILE: rules/runDetectors.js  (the main program)
 * WHAT IT DOES: PCAP (or CSV) -> table -> four rules -> alerts in the shared format
 * -> output/network_alerts.jsonl  (one JSON alert per line, same style as Member 2's file).
 *
 * HOW TO RUN (from the member1-network-detection folder):
 *   node rules/runDetectors.js --input pcaps/portscan.pcap
 *   node rules/runDetectors.js --input pcaps/portscan.pcap --input pcaps/dos.pcap --evidence
 *   node rules/runDetectors.js --csv some_file.csv          (skips TShark, useful for testing)
 * OPTIONS: --out <file>   --config <file>   --evidence (also cut an evidence PCAP per alert)
 */
const fs = require('fs');
const path = require('path');
const { loadCsv } = require('../extraction/parseCsv');
const { pcapToCsv } = require('../extraction/pcapToCsv');
const { detectPortScan } = require('./portScan');
const { detectBruteForce } = require('./bruteForce');
const { detectHighVolume } = require('./highVolume');
const { detectSuspicious } = require('./suspicious');
const { extractEvidence } = require('./evidence');

const ROOT = path.join(__dirname, '..');

/** Runs all four rules on a list of rows and returns raw detections, oldest first. */
function runDetectors(rows, config) {
  const first3 = [...detectPortScan(rows, config), ...detectBruteForce(rows, config), ...detectHighVolume(rows, config)];
  const alreadyFlagged = new Set(first3.map((a) => a.src));
  const fourth = detectSuspicious(rows, config, alreadyFlagged);
  return [...first3, ...fourth].sort((a, b) => a.startTime - b.startTime);
}

const isoUtc = (epoch) => new Date(epoch * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

/** Turns one raw detection into the SHARED ALERT FORMAT agreed with the team (same shape as Member 2's). */
function toSharedFormat(d, id, pcapFile) {
  return {
    alert_id: id,
    source: 'network',
    source_ip: d.src,
    target: d.dst,
    rule_id: d.ruleId,
    raw_type: d.rawType,
    evidence: { ...d.evidence, pcap_file: pcapFile },
    timestamp: isoUtc(d.startTime),
  };
}

function main() {
  const argv = process.argv.slice(2);
  const all = (name) => argv.flatMap((a, i) => (a === name ? [argv[i + 1]] : []));
  const one = (name, def) => all(name)[0] || def;
  const inputs = all('--input').map((f) => ({ kind: 'pcap', file: path.resolve(f) }))
    .concat(all('--csv').map((f) => ({ kind: 'csv', file: path.resolve(f) })));
  if (!inputs.length) { console.error('Give at least one --input file.pcap or --csv file.csv'); process.exit(1); }

  const config = JSON.parse(fs.readFileSync(one('--config', path.join(ROOT, 'config', 'config.json')), 'utf8'));
  const outFile = path.resolve(one('--out', path.join(ROOT, 'output', 'network_alerts.jsonl')));
  const evidenceDir = path.join(ROOT, 'pcaps', 'evidence');

  const lines = [];
  let n = 0;
  for (const inp of inputs) {
    let csv = inp.file;
    if (inp.kind === 'pcap') {
      csv = path.join(ROOT, 'output', 'csv', path.basename(inp.file, path.extname(inp.file)) + '.csv');
      pcapToCsv(inp.file, csv);
    }
    for (const d of runDetectors(loadCsv(csv), config)) {
      const id = 'NET-' + String(++n).padStart(4, '0');
      const pcapFile = argv.includes('--evidence') && inp.kind === 'pcap'
        ? extractEvidence(inp.file, d, id, evidenceDir, ROOT) : null;
      const alert = toSharedFormat(d, id, pcapFile);
      lines.push(JSON.stringify(alert));
      console.log(id + ' ' + alert.raw_type + ' from ' + alert.source_ip + ' -> ' + alert.target + ' (' + path.basename(inp.file) + ')');
    }
  }
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, lines.length ? lines.join('\n') + '\n' : '');
  console.log(lines.length + ' alert(s) written to ' + outFile);
}

module.exports = { runDetectors, toSharedFormat };
if (require.main === module) main();
