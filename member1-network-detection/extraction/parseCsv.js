'use strict';
/**
 * FILE: extraction/parseCsv.js
 * WHAT IT DOES: reads the CSV that TShark produced and turns every line into a simple "row" object
 * that the detection rules can use.
 *
 * A row looks like:
 *   { time, src, dst, srcPort, dstPort, proto, len, isSyn }
 *   time    = seconds since 1970 (frame.time_epoch)
 *   src/dst = sender / receiver IP
 *   dstPort = destination port (TCP or UDP), or null for ping etc.
 *   isSyn   = true only for a "new connection attempt" (SYN flag on, ACK flag off).
 *             Counting only these stops us from counting replies as if they were attacks.
 */
const fs = require('fs');

// TShark prints a true flag as 1 or True depending on version, so accept both.
const truthy = (v) => v === '1' || /^true$/i.test(v || '');
const num = (v) => (v === undefined || v === '' ? null : Number(v));

function parseCsv(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length < 2) return [];
  const header = lines[0].split(',');
  const at = (name) => header.indexOf(name);
  const col = {
    time: at('frame.time_epoch'), src: at('ip.src'), dst: at('ip.dst'),
    tsp: at('tcp.srcport'), tdp: at('tcp.dstport'), usp: at('udp.srcport'), udp: at('udp.dstport'),
    proto: at('ip.proto'), len: at('frame.len'), syn: at('tcp.flags.syn'), ack: at('tcp.flags.ack'),
  };
  if (col.time < 0 || col.src < 0 || col.dst < 0) {
    throw new Error('CSV is missing frame.time_epoch, ip.src or ip.dst. Was it made by extraction/pcapToCsv.js?');
  }
  const get = (f, i) => (i >= 0 ? f[i] : '');
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const f = lines[i].split(',');
    const time = Number(f[col.time]);
    const src = f[col.src];
    const dst = f[col.dst];
    if (!src || !dst || Number.isNaN(time)) continue; // not an IP packet -> skip
    const dstPort = num(get(f, col.tdp)) ?? num(get(f, col.udp));
    const srcPort = num(get(f, col.tsp)) ?? num(get(f, col.usp));
    rows.push({
      time, src, dst, srcPort, dstPort,
      proto: num(get(f, col.proto)),
      len: num(get(f, col.len)),
      isSyn: truthy(get(f, col.syn)) && !truthy(get(f, col.ack)),
    });
  }
  rows.sort((a, b) => a.time - b.time);
  return rows;
}

function loadCsv(file) {
  return parseCsv(fs.readFileSync(file, 'utf8'));
}

module.exports = { parseCsv, loadCsv };
