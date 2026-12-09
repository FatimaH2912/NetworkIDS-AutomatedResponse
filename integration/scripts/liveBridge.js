#!/usr/bin/env node
'use strict';

/**
 * Live Wazuh Bridge
 * Wazuh Docker -> Member 3 Analytics -> Member 4 Backend
 *
 * The frontend is NOT started by this file.
 * Start the dashboard separately.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');

const { PATHS, URLS, http, say } = require('./common');
const { convert } = require('../../member2-wazuh-response/ingestion/wazuhIngest');
const { bridge } = require('./bridgeToBackend');

// Command-line options
const argv = process.argv.slice(2);

const opt = (name, fallback) => {
    const i = argv.indexOf(name);
    return i >= 0 && argv[i + 1] !== undefined
        ? argv[i + 1]
        : fallback;
};

const has = (name) => argv.includes(name);

const POLL_MS = Math.max(1, Number(opt('--poll', 3))) * 1000;
const LOOKBACK_MS = Math.max(0, Number(opt('--lookback-min', 10))) * 60 * 1000;
const TAIL_LINES = Math.max(100, Number(opt('--tail', 4000)));

const ALERTS_FILE = opt('--alerts-file', null);
const ONCE = has('--once');

const ALERTS_PATH_IN_CONTAINER =
    '/var/ossec/logs/alerts/alerts.json';

const M3_HEADERS = process.env.API_KEY
    ? { 'x-api-key': process.env.API_KEY }
    : {};

const stamp = () => new Date().toTimeString().slice(0, 8);

const log = (message) => {
    console.log('[' + stamp() + '] ' + message);
};

const sleep = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Run a system command.
 */
function run(cmd, args, timeoutMs) {
    return new Promise((resolve, reject) => {
        execFile(
            cmd,
            args,
            {
                maxBuffer: 256 * 1024 * 1024,
                timeout: timeoutMs || 20000,
                windowsHide: true
            },
            (err, stdout, stderr) => {
                if (err) {
                    return reject(
                        new Error(
                            (stderr || err.message || '')
                                .toString()
                                .trim()
                                .split('\n')
                                .slice(-2)
                                .join(' ')
                        )
                    );
                }

                resolve(stdout);
            }
        );
    });
}

/**
 * Find the running Wazuh manager container.
 */
async function findContainer() {
    const wanted = opt('--container', process.env.WAZUH_CONTAINER);

    if (wanted) {
        return wanted;
    }

    try {
        const names = (
            await run('docker', [
                'ps',
                '--format',
                '{{.Names}}'
            ])
        )
            .split(/\r?\n/)
            .map((name) => name.trim())
            .filter(Boolean);

        const match = names.find((name) =>
            /wazuh[._-]?manager/i.test(name)
        );

        if (match) {
            return match;
        }
    } catch (error) {
        // Use the default container name below.
    }

    return 'single-node-wazuh.manager-1';
}

/**
 * Read Wazuh alert records.
 */
async function readAlertLines(container) {
    if (ALERTS_FILE) {
        return fs.readFileSync(ALERTS_FILE, 'utf8');
    }

    return run('docker', [
        'exec',
        container,
        'tail',
        '-n',
        String(TAIL_LINES),
        ALERTS_PATH_IN_CONTAINER
    ]);
}

/**
 * Only forward relevant project/Wazuh rule IDs.
 * Convert IDs to strings because Wazuh may store them
 * as either JSON strings or numbers.
 */
const PROJECT_RULE_IDS = new Set([
    '100110',
    '100120',
    '100130',
    '100140',
    '5712',
    '5763'
]);

// Track alerts already forwarded during this session.
const seen = new Set();

const startedAt = Date.now();

let totalForwarded = 0;

/**
 * Save converted alerts to Member 2's real output file.
 */
function appendSharedAlerts(alerts) {
    fs.mkdirSync(
        path.dirname(PATHS.m2Real),
        { recursive: true }
    );

    const already = new Set();

    if (fs.existsSync(PATHS.m2Real)) {
        const lines = fs.readFileSync(
            PATHS.m2Real,
            'utf8'
        ).split('\n');

        for (const line of lines) {
            if (!line.trim()) continue;

            try {
                already.add(JSON.parse(line).alert_id);
            } catch (error) {
                // Ignore invalid lines.
            }
        }
    }

    const fresh = alerts.filter(
        (alert) => !already.has(alert.alert_id)
    );

    if (fresh.length) {
        fs.appendFileSync(
            PATHS.m2Real,
            fresh.map((alert) => JSON.stringify(alert)).join('\n') + '\n'
        );
    }
}

/**
 * One complete processing cycle:
 * Wazuh -> Member 2 -> Member 3 -> Member 4
 */
async function cycle(container) {
    const text = await readAlertLines(container);

    const candidates = [];

    let tooOld = 0;
    let parsedLines = 0;
    let matchingRules = 0;

    for (const line of text.split('\n')) {
        if (!line.trim()) continue;

        let raw;

        try {
            raw = JSON.parse(line);
        } catch (error) {
            // Ignore incomplete JSON lines.
            continue;
        }

        parsedLines++;

        const ruleId = String(raw.rule?.id ?? '');

        if (!PROJECT_RULE_IDS.has(ruleId)) {
            continue;
        }

        matchingRules++;

        const alert = convert(raw);

        if (!alert || seen.has(alert.alert_id)) {
            continue;
        }

        const alertTime = Date.parse(alert.timestamp);

        if (
            Number.isFinite(alertTime) &&
            alertTime < startedAt - LOOKBACK_MS
        ) {
            seen.add(alert.alert_id);
            tooOld++;
            continue;
        }

        candidates.push(alert);
    }

    if (!candidates.length) {
        if (matchingRules) {
            log(
                'Found ' + matchingRules +
                ' project-rule alert(s), but none converted. ' +
                'Check that Wazuh alert data contains srcip.'
            );
        } else {
            log(
                'No project-rule alerts found in the latest ' +
                parsedLines +
                ' JSON records. Expected rule IDs: ' +
                [...PROJECT_RULE_IDS].join(', ')
            );
        }

        return {
            forwarded: 0,
            tooOld,
            parsedLines,
            matchingRules
        };
    }

    candidates.sort((a, b) =>
        String(a.timestamp).localeCompare(String(b.timestamp))
    );

    for (const alert of candidates) {
        log(
            'Wazuh alert | Rule ' +
            alert.rule_id +
            ' | ' +
            alert.raw_type +
            ' | Source: ' +
            alert.source_ip +
            ' | Target: ' +
            alert.target
        );
    }

    // --------------------------------------------------
    // STEP 1: Send alerts to Member 3 Analytics
    // --------------------------------------------------

    appendSharedAlerts(candidates);

    const r3 = await http(
        'POST',
        URLS.analytics + '/alerts?format=auto',
        {
            body: candidates,
            headers: M3_HEADERS
        }
    );

    if (
        !r3.json ||
        (r3.status >= 400 && !r3.json.accepted)
    ) {
        throw new Error(
            'Member 3 refused the alerts. HTTP ' +
            r3.status +
            ': ' +
            r3.text.slice(0, 200)
        );
    }

    const rejected = r3.json.rejected || [];

    log(
        'Member 3 accepted ' +
        r3.json.accepted +
        '/' +
        candidates.length
    );

    if (rejected.length) {
        log(
            'Member 3 rejected: ' +
            JSON.stringify(rejected).slice(0, 200)
        );
    }

    if (
        r3.json.accepted !== candidates.length ||
        rejected.length
    ) {
        throw new Error(
            'Member 3 accepted only ' +
            r3.json.accepted +
            '/' +
            candidates.length +
            ' alerts. The bridge will retry.'
        );
    }

    // --------------------------------------------------
    // STEP 2: Send scored incidents to Member 4 Backend
    // --------------------------------------------------

    const out = await bridge({
        wazuh: PATHS.m2Real,
        responses: PATHS.m2RealResponses,
        ingestKey: URLS.ingestKey
    });

    const sourceIPs = new Set(
        candidates.map((alert) => alert.source_ip)
    );

    const matchingIncidents = out.incidents.filter(
        (incident) => sourceIPs.has(incident.src)
    );

    for (const incident of matchingIncidents) {
        log(
            'Member 4 ' +
            (incident.created ? 'created ' : 'updated ') +
            incident.code +
            ' | ' +
            incident.type +
            ' | Source: ' +
            incident.src +
            ' | Risk: ' +
            incident.score
        );

        if (incident.auto_response) {
            log(
                'Auto-response: ' +
                JSON.stringify(incident.auto_response)
            );
        }
    }

    for (const error of out.errors) {
        log(
            'Member 4 rejected incident ' +
            error.incident +
            ' | HTTP ' +
            error.status +
            ' | ' +
            JSON.stringify(error.detail).slice(0, 300)
        );
    }

    if (out.agents) {
        log(
            'Wazuh agent record: ' +
            JSON.stringify(out.agents)
        );
    }

    if (out.errors.length) {
        throw new Error(
            'Member 4 rejected ' +
            out.errors.length +
            ' item(s). The bridge will retry.'
        );
    }

    // Mark alerts delivered only after both services accept them.
    candidates.forEach((alert) => {
        seen.add(alert.alert_id);
    });

    totalForwarded += candidates.length;

    log(
        'Forwarded ' +
        candidates.length +
        ' alert(s). Total this session: ' +
        totalForwarded
    );

    log(
        'Check the dashboard Incidents and Wazuh pages.'
    );

    return {
        forwarded: candidates.length,
        tooOld
    };
}

/**
 * Check that Member 3 and Member 4 are running.
 * The dashboard is not checked or started here.
 */
async function preflight() {
    const problems = [];

    try {
        const response = await http(
            'GET',
            URLS.analytics + '/health',
            {
                timeoutMs: 4000,
                headers: M3_HEADERS
            }
        );

        if (!response.ok) {
            problems.push(
                'Member 3 returned HTTP ' +
                response.status
            );
        }
    } catch (error) {
        problems.push(
            'Member 3 is not reachable at ' +
            URLS.analytics +
            '. Start Member 3 manually.'
        );
    }

    try {
        const response = await http(
            'GET',
            URLS.backend + '/health',
            { timeoutMs: 4000 }
        );

        if (!response.ok) {
            problems.push(
                'Member 4 returned HTTP ' +
                response.status
            );
        }
    } catch (error) {
        problems.push(
            'Member 4 is not reachable at ' +
            URLS.backend +
            '. Start Member 4 manually.'
        );
    }

    return problems;
}

/**
 * Main bridge process.
 */
async function main() {
    console.log(
        '=== Live Wazuh Bridge: Wazuh -> Member 3 -> Member 4 ==='
    );

    console.log(
        'Frontend startup is disabled. Start the dashboard separately.'
    );

    const problems = await preflight();

    if (problems.length) {
        problems.forEach((problem) => say.bad(problem));
        process.exit(1);
    }

    say.ok('Member 3 and Member 4 are reachable');

    const container = ALERTS_FILE
        ? null
        : await findContainer();

    if (ALERTS_FILE) {
        say.info('Reading alerts from: ' + ALERTS_FILE);
    } else {
        say.info('Wazuh manager container: ' + container);
        say.info('Alerts file: ' + ALERTS_PATH_IN_CONTAINER);
    }

    say.info(
        'Looking back ' +
        LOOKBACK_MS / 60000 +
        ' minutes.'
    );

    say.info(
        'Polling every ' +
        POLL_MS / 1000 +
        ' seconds. Press Ctrl+C to stop.'
    );

    let warned = false;

    for (;;) {
        try {
            const result = await cycle(container);

            if (result.tooOld && !warned) {
                log(
                    'Ignored ' +
                    result.tooOld +
                    ' older project alert(s).'
                );

                warned = true;
            }
        } catch (error) {
            log('Will retry: ' + error.message);
        }

        if (ONCE) {
            break;
        }

        await sleep(POLL_MS);
    }

    if (ONCE) {
        log('Done (--once).');
    }
}

main().catch((error) => {
    say.bad(error.message);
    process.exit(1);
});