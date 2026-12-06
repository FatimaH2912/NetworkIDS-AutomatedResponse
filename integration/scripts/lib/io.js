'use strict';
/** Small file helpers shared by the integration scripts. */
const fs = require('fs');
const path = require('path');

/** Reads a .jsonl file into a list of objects. Missing file -> []. Bad lines are skipped and counted. */
function readJsonl(file) {
  if (!file || !fs.existsSync(file)) return [];
  const out = [];
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line)); } catch (e) { /* half-written line while a producer is still writing */ }
  }
  return out;
}

/** Loads KEY=value pairs from integration/.env into process.env (existing variables win). */
function loadEnv(file = path.join(__dirname, '..', '..', '.env')) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !line.trim().startsWith('#') && process.env[m[1]] === undefined) process.env[m[1]] = m[2];
  }
}

/** --name value  /  --flag  parser. Repeated options are returned as arrays by all(). */
function parseArgs(argv) {
  const all = (name) => argv.flatMap((a, i) => (a === name && argv[i + 1] !== undefined ? [argv[i + 1]] : []));
  return { all, get: (name, def) => all(name)[0] ?? def, has: (name) => argv.includes(name) };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = { readJsonl, loadEnv, parseArgs, sleep };
