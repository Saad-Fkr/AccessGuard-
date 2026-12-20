const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const project = path.resolve(__dirname, '../AccessGuard');
const dataRoot = path.join(__dirname, '.data');
fs.mkdirSync(dataRoot, { recursive: true });
const data = fs.mkdtempSync(path.join(dataRoot, 'external-sensor-'));
const port = process.env.ACCESSGUARD_SENSOR_TEST_PORT || '5419';
const ipv4 = `http://127.0.0.1:${port}`;
const ipv6 = `http://[::1]:${port}`;
const account = { email: 'admin@accessguard.test', password: 'Test-Only!Identity2026' };
const sensorKey = 'test-darktrace-key-2026';
let server;
let logs = '';

function client(base) {
  const cookies = new Map();
  let token;
  return async (route, body, extraHeaders = {}) => {
    const headers = new Headers({
      Cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join('; '),
      ...extraHeaders
    });
    if (body !== undefined) {
      headers.set('Content-Type', 'application/json');
      if (token && !extraHeaders['X-Sensor-Key']) headers.set('X-CSRF-TOKEN', token);
    }
    const response = await fetch(base + route, {
      method: body !== undefined ? 'POST' : 'GET',
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(';', 1)[0];
      const separator = pair.indexOf('=');
      cookies.set(pair.slice(0, separator), pair.slice(separator + 1));
    }
    if (route === '/api/auth/session') token = (await response.clone().json()).token;
    return response;
  };
}

async function start(apiKey, darktraceLabPath = 'C:\\Users\\SAAD FAKIR\\Desktop\\DARKTRACE-LAB') {
  server = spawn(process.env.DOTNET_EXE || 'dotnet', [
    path.join(project, 'bin/Debug/net10.0/AccessGuard.dll'), '--urls', `${ipv4};${ipv6}`
  ], {
    cwd: project,
    windowsHide: true,
    env: {
      ...process.env,
      ASPNETCORE_ENVIRONMENT: 'Development',
      AccessGuard__DataPath: data,
      AccessGuard__ExternalSensors__ApiKey: apiKey,
      AccessGuard__ExternalSensors__DarktraceLabPath: darktraceLabPath,
      AccessGuard__BruteForce__MaxFailures: '3',
      AccessGuard__BruteForce__WindowSeconds: '60',
      AccessGuard__BruteForce__BlockSeconds: '30'
    }
  });
  server.on('error', error => { logs += error.message; });
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { logs += chunk; });
  let lastError;
  for (let step = 0; step < 60; step++) {
    await delay(200);
    try {
      const response = await fetch(ipv4 + '/api/auth/session');
      if (response.ok) return;
      lastError = new Error(`Readiness endpoint returned HTTP ${response.status}.`);
    } catch (error) {
      lastError = error.cause || error;
    }
    if (server.exitCode !== null) break;
  }
  throw new Error('AccessGuard failed to start.', { cause: lastError });
}

async function stop() {
  if (!server || server.exitCode !== null || server.signalCode !== null || !server.pid) return;
  await new Promise(resolve => { server.once('exit', resolve); server.kill(); });
}

(async () => {
  try {
    // 1. Fail-closed when API key is empty
    await start('');
    const disabledResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    assert.equal(disabledResp.status, 503, 'Should return 503 when sensor API key is not configured');
    await stop();

    // 2. Restart with API key configured
    await start(sensorKey);
    const admin = client(ipv6);
    const attacker = client(ipv4);
    await admin('/api/auth/session');
    assert.equal((await admin('/api/auth/bootstrap', { ...account, name: 'Admin SOC' })).status, 200);
    assert.equal((await admin('/api/auth/login', account)).status, 200);
    await admin('/api/auth/session');

    // Summary requires auth
    assert.equal((await fetch(ipv4 + '/api/soc/external-alerts/summary')).status, 401);

    // Missing/wrong sensor key returns 401 and audits refusal
    const noKeyResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    assert.equal(noKeyResp.status, 401);
    const wrongKeyResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sensor-Key': 'wrong-key' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    assert.equal(wrongKeyResp.status, 401);
    const refusedAudit = await (await admin('/api/audit?query=Ingestion+capteur')).json();
    assert.equal(refusedAudit.total, 2, 'Refused ingestions should be audited');

    // 3. Raw DARKTRACE-LAB incidents.json array format
    const rawBatch = [
      {
        incident_id: 'INC-0001',
        detector: 'PORT_SCAN',
        severity: 'HIGH',
        source_ip: '172.16.0.1',
        destination_ip: '192.168.10.50',
        first_seen: '2017-07-07T17:51:45.453880+00:00',
        last_seen: '2017-07-07T17:51:45.453880+00:00',
        alert_count: 1,
        max_requests_per_window: null,
        max_distinct_ports_per_window: 20
      },
      {
        incident_id: 'INC-0002',
        detector: 'HTTP_FLOOD',
        severity: 'HIGH',
        source_ip: '172.16.0.1',
        destination_ip: '192.168.10.50',
        first_seen: '2017-07-07T18:57:20.508096+00:00',
        last_seen: '2017-07-07T19:15:26.517967+00:00',
        alert_count: 19,
        max_requests_per_window: 5041,
        max_distinct_ports_per_window: null
      },
      {
        incident_id: 'INC-ML-001',
        detector: 'ML_ISOLATION_FOREST',
        severity: 'HIGH',
        source_ip: '198.51.100.42',
        destination_ip: '192.168.10.50',
        first_seen: '2026-12-20T12:00:00+00:00',
        last_seen: '2026-12-20T12:02:00+00:00',
        alert_count: 3,
        confidence: 0.96
      }
    ];
    const ingest1Resp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sensor-Key': sensorKey },
      body: JSON.stringify(rawBatch)
    });
    assert.equal(ingest1Resp.status, 200);
    const ingest1 = await ingest1Resp.json();
    assert.equal(ingest1.ingested, 3);
    assert.equal(ingest1.skippedDuplicates, 0);
    assert.equal(ingest1.invalid, 0);

    // 4. Re-posting the exact same array skips all duplicates
    const ingest2 = await (await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sensor-Key': sensorKey },
      body: JSON.stringify(rawBatch)
    })).json();
    assert.equal(ingest2.ingested, 0);
    assert.equal(ingest2.skippedDuplicates, 3);

    // 5. Failed login from 127.0.0.1 followed by wrapped DARKTRACE-LAB PORT_SCAN -> correlation & escalation
    await attacker('/api/auth/session');
    assert.equal((await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' })).status, 401);

    const corrResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sensor-Key': sensorKey },
      body: JSON.stringify({
        source: 'DARKTRACE-LAB',
        incidents: [{
          incident_id: 'INC-CORR-1',
          detector: 'PORT_SCAN',
          severity: 'HIGH',
          source_ip: '127.0.0.1',
          destination_ip: '127.0.0.1',
          max_distinct_ports_per_window: 25
        }]
      })
    });
    assert.equal(corrResp.status, 200);
    const corr = await corrResp.json();
    assert.equal(corr.ingested, 1);
    assert.equal(corr.correlated, 1);
    assert.equal(corr.alerts[0].severity, 'critique');
    const corrAuditId = corr.alerts[0].auditEventId;

    // Queue shows source DARKTRACE-LAB and escalated severity critique
    const queue = await (await admin('/api/audit/queue?query=INC-CORR-1')).json();
    const corrItem = (await (await admin('/api/audit/queue?query=DARKTRACE-LAB')).json()).items
      .find(i => i.id === corrAuditId);
    assert(corrItem, 'Correlated external alert should appear in incident queue');
    assert.equal(corrItem.source, 'DARKTRACE-LAB');
    assert.equal(corrItem.severity, 'critique');

    // Incident detail contains external telemetry AND correlated AccessGuard attempts
    const detail = await (await admin(`/api/audit/incidents/${corrAuditId}`)).json();
    assert(detail.external, 'Detail should contain external telemetry');
    assert.equal(detail.external.externalIncidentId, 'INC-CORR-1');
    assert.equal(detail.external.maxDistinctPortsPerWindow, 25);
    assert(detail.total >= 1, 'Detail should contain correlated AccessGuard auth attempts');

    // Admin triage review works on external alerts
    const reviewResp = await admin(`/api/audit/incidents/${corrAuditId}/review`, {
      version: detail.review.version,
      status: 'en-cours',
      severity: 'critique',
      assignment: 'claim',
      note: 'Investigation multi-couches en cours.'
    });
    assert.equal(reviewResp.status, 200);

    // Summary endpoint reports accurate counts and DARKTRACE-LAB read-only status
    const summary = await (await admin('/api/soc/external-alerts/summary')).json();
    assert.equal(summary.enabled, true);
    assert.equal(summary.totalAlerts, 4);
    assert.equal(summary.correlatedCount, 1);
    assert(summary.darktraceLab, 'Summary should expose darktraceLab status');
    assert.equal(summary.darktraceLab.configured, true);
    assert.equal(summary.darktraceLab.available, true);
    assert.equal(summary.darktraceLab.incidentsFileFound, true);
    assert.equal(summary.darktraceLab.mlReady, true);
    assert(summary.darktraceLab.modelsDetected.includes('random_forest_multiclass.pkl'));

    // Manual JSON import requires admin auth (anonymous -> 401)
    assert.equal((await fetch(ipv4 + '/api/soc/external-alerts/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '203.0.113.10' }])
    })).status, 401);
    const importResp = await admin('/api/soc/external-alerts/import', [{
      incident_id: 'INC-IMPORT-1',
      detector: 'PORT_SCAN',
      severity: 'MEDIUM',
      source_ip: '203.0.113.10',
      destination_ip: '192.168.10.50',
      max_distinct_ports_per_window: 22
    }]);
    assert.equal(importResp.status, 200);
    const importJson = await importResp.json();
    assert.equal(importJson.result.ingested, 1);

    // Read-only sync from DARKTRACE-LAB/alerts/incidents.json (deduplicates INC-0001 & INC-0002)
    assert.equal((await fetch(ipv4 + '/api/soc/external-alerts/sync', { method: 'POST' })).status, 401);
    const syncResp = await admin('/api/soc/external-alerts/sync', {});
    assert.equal(syncResp.status, 200);
    const syncJson = await syncResp.json();
    assert(syncJson.result.ingested + syncJson.result.skippedDuplicates >= 2,
      'Sync should read DARKTRACE-LAB incidents.json');

    // Read-only ML bridge execution (RandomForest + IsolationForest)
    assert.equal((await fetch(ipv4 + '/api/soc/external-alerts/run-ml', { method: 'POST' })).status, 401);
    const mlResp = await admin('/api/soc/external-alerts/run-ml?sampleSize=1200', {});
    assert.equal(mlResp.status, 200);
    const mlJson = await mlResp.json();
    assert(mlJson.models.includes('random_forest_multiclass.pkl'), 'ML run should include RandomForest');
    assert(mlJson.models.includes('isolation_forest_v2.pkl'), 'ML run should include IsolationForest');
    assert(mlJson.analyzedFlows > 0, 'ML run should analyze flows');
    assert(mlJson.result.ingested >= 1, 'ML run should ingest decision-tree alerts');
    assert(mlJson.result.alerts.some(a => a.detector.startsWith('ML_RF_') || a.detector === 'ML_ISOLATION_FOREST'));

    // 6. Trigger native brute-force block from 127.0.0.1 -> bidirectional correlation & native alert count isolation
    assert.equal((await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' })).status, 401);
    const bfResp = await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' });
    assert.equal(bfResp.status, 429);

    const workspace = await (await admin('/api/workspace')).json();
    assert.equal(workspace.meta.bruteForceAlerts, 1, 'External alerts must not inflate meta.bruteForceAlerts');

    const overview = await (await admin('/api/audit/incidents')).json();
    const nativeId = overview.blocks[0].incidentId;
    assert(nativeId, 'Native brute-force block should have an incidentId');
    const nativeDetail = await (await admin(`/api/audit/incidents/${nativeId}`)).json();
    assert(Array.isArray(nativeDetail.correlatedExternal) && nativeDetail.correlatedExternal.length >= 1,
      'Native incident should list correlated external alerts');
    assert(nativeDetail.correlatedExternal.some(x => x.externalIncidentId === 'INC-CORR-1'));

    console.log('PASS: fail-closed 503, API key auth, raw/wrapped ingestion, dedup, cross-layer escalation, triage, summary, read-only DARKTRACE-LAB sync, ML bridge, manual import, bidirectional correlation.');
  } finally {
    await stop();
    fs.rmSync(data, { recursive: true, force: true });
  }
})().catch(error => { console.error(error, '\n', logs.slice(-5000)); process.exitCode = 1; });
