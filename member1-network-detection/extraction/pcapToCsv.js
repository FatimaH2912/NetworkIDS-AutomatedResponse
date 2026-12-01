'use strict';
/**
 * FILE: extraction/pcapToCsv.js
 * WHAT IT DOES: runs TShark on a PCAP file and saves one CSV line per packet.
 * HOW TO RUN (from the member1-network-detection folder):
 *   node extraction/pcapToCsv.js pcaps/portscan.pcap            -> output/csv/portscan.csv
 *   node extraction/pcapToCsv.js pcaps/portscan.pcap my.csv     -> my.csv
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

// These columns are the "table layout" the rules depend on. Do not rename them.
const FIELDS = [
  'frame.time_epoch', 'ip.src', 'ip.dst', 'tcp.srcport', 'tcp.dstport',
  'udp.srcport', 'udp.dstport', 'ip.proto', 'frame.len', 'tcp.flags.syn', 'tcp.flags.ack',
];

/** Finds TShark: first on PATH, then in the default Windows install folder. */
function findTshark() {
  const candidates = ['tshark', 'C:\\Program Files\\Wireshark\\tshark.exe'];
  for (const c of candidates) {
    const r = spawnSync(c, ['-v'], { encoding: 'utf8' });
    if (!r.error && r.status === 0) return c;
  }
  throw new Error('TShark not found. Install Wireshark or add its folder to PATH.');
}

function pcapToCsv(pcapFile, csvFile) {
  const tshark = findTshark();
  const args = [
    '-r', pcapFile, '-Y', 'ip', '-T', 'fields',
    '-E', 'header=y', '-E', 'separator=,', '-E', 'occurrence=f', // occurrence=f: first value only, keeps one column per field
    ...FIELDS.flatMap((f) => ['-e', f]),
  ];
  const r = spawnSync(tshark, args, { encoding: 'utf8', maxBuffer: 1024 * 1024 * 1024 });
  if (r.error || r.status !== 0) throw new Error('TShark failed: ' + (r.error ? r.error.message : r.stderr));
  fs.mkdirSync(path.dirname(csvFile), { recursive: true });
  fs.writeFileSync(csvFile, r.stdout);
  return csvFile;
}

module.exports = { pcapToCsv, findTshark, FIELDS };

if (require.main === module) {
  const input = process.argv[2];
  if (!input) { console.error('Usage: node extraction/pcapToCsv.js <file.pcap> [out.csv]'); process.exit(1); }
  const out = process.argv[3] ||
    path.join(__dirname, '..', 'output', 'csv', path.basename(input, path.extname(input)) + '.csv');
  console.log('Wrote ' + pcapToCsv(input, out));
}
