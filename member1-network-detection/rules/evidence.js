'use strict';
/**
 * FILE: rules/evidence.js
 * WHAT IT DOES: for one alert, cuts the packets involved out of the original PCAP into a small
 * evidence PCAP (the "proof" an analyst can open in Wireshark).
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { findTshark } = require('../extraction/pcapToCsv');

/** Returns the evidence file's path (relative to the member1 folder), or null if it could not be made. */
function extractEvidence(inputPcap, alert, id, evidenceDir, rootDir) {
  const file = path.join(evidenceDir, 'evidence_' + id + '.pcap');
  const filter = 'ip.src==' + alert.src + ' && ip.dst==' + alert.dst +
    ' && frame.time_epoch>=' + (alert.startTime - 0.001).toFixed(6) +
    ' && frame.time_epoch<=' + (alert.endTime + 0.001).toFixed(6);
  fs.mkdirSync(evidenceDir, { recursive: true });
  const r = spawnSync(findTshark(), ['-r', inputPcap, '-Y', filter, '-w', file], { encoding: 'utf8' });
  if (r.error || r.status !== 0) { console.error('WARN: evidence failed for ' + id + ': ' + (r.stderr || r.error)); return null; }
  return path.relative(rootDir, file).split(path.sep).join('/');
}

module.exports = { extractEvidence };
