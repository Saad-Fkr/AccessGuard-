const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const project = path.resolve(__dirname, '../AccessGuard');
const dataRoot = path.join(__dirname, '.data');
fs.mkdirSync(dataRoot, { recursive: true });
const data = fs.mkdtempSync(path.join(dataRoot, 'demo-darktrace-'));
const port = process.env.ACCESSGUARD_DEMO_PORT || '5421';
const ipv4 = `http://127.0.0.1:${port}`;
const ipv6 = `http://[::1]:${port}`;
const account = { email: 'admin@accessguard.test', password: 'Test-Only!Identity2026' };
const sensorKey = 'demo-darktrace-key-2026';
const darktracePath = 'C:\\Users\\SAAD FAKIR\\Desktop\\DARKTRACE-LAB';
let server;
let logs = '';

function section(title) {
  console.log(`\n==================================================================`);
  console.log(`  ${title}`);
  console.log(`==================================================================`);
}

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

async function start(apiKey) {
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
      AccessGuard__ExternalSensors__DarktraceLabPath: darktracePath,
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
      lastError = new Error(`HTTP ${response.status}`);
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
    // SCÉNARIO 1 : Sécurité de l'API (Fail-Closed & Clé API)
    section('1. SÉCURITÉ DE L’API (FAIL-CLOSED & CLÉ API)');
    await start('');
    const disabledResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    const disabledBody = await disabledResp.json();
    assert.equal(disabledResp.status, 503);
    console.log(`Sans clé configurée -> HTTP ${disabledResp.status} : "${disabledBody.message}"`);
    await stop();

    await start(sensorKey);
    const admin = client(ipv6);
    const attacker = client(ipv4);
    await admin('/api/auth/session');
    assert.equal((await admin('/api/auth/bootstrap', { ...account, name: 'Saad Admin SOC' })).status, 200);
    assert.equal((await admin('/api/auth/login', account)).status, 200);
    await admin('/api/auth/session');

    const noKeyResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    assert.equal(noKeyResp.status, 401);
    const wrongKeyResp = await fetch(ipv4 + '/api/soc/external-alerts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sensor-Key': 'mauvaise-cle' },
      body: JSON.stringify([{ detector: 'PORT_SCAN', source_ip: '172.16.0.1' }])
    });
    assert.equal(wrongKeyResp.status, 401);
    const refusedAudit = await (await admin('/api/audit?query=Ingestion+capteur')).json();
    console.log(`Sans en-tête X-Sensor-Key -> HTTP ${noKeyResp.status}`);
    console.log(`Mauvaise clé X-Sensor-Key -> HTTP ${wrongKeyResp.status}`);
    console.log(`Traces d’audit enregistrées : ${refusedAudit.total} ("${refusedAudit.logs[0].action}" · ${refusedAudit.logs[0].result})`);

    // SCÉNARIO 2 : Synchronisation lecture seule de DARKTRACE-LAB/alerts/incidents.json
    section('2. SYNCHRONISATION LECTURE SEULE (DARKTRACE-LAB/alerts/incidents.json)');
    const initialSummary = await (await admin('/api/soc/external-alerts/summary')).json();
    const lab = initialSummary.darktraceLab;
    assert.equal(lab.available, true);
    assert.equal(lab.incidentsFileFound, true);
    assert.equal(lab.mlReady, true);
    console.log(`État DARKTRACE-LAB détecté :`);
    console.log(`  - available           : ${lab.available}`);
    console.log(`  - incidentsFileFound  : ${lab.incidentsFileFound}`);
    console.log(`  - mlReady             : ${lab.mlReady}`);
    console.log(`  - modèles .pkl        : ${lab.modelsDetected.join(', ')}`);

    const sync1Resp = await admin('/api/soc/external-alerts/sync', {});
    assert.equal(sync1Resp.status, 200);
    const sync1 = await sync1Resp.json();
    console.log(`\n1re sync -> HTTP ${sync1Resp.status} : "${sync1.message}"`);
    for (const a of sync1.result.alerts) {
      console.log(`  + [${a.externalIncidentId}] ${a.detector} | IP=${a.sourceIp} | gravité=${a.severity} | idAudit=${a.auditEventId}`);
    }

    const sync2Resp = await admin('/api/soc/external-alerts/sync', {});
    assert.equal(sync2Resp.status, 200);
    const sync2 = await sync2Resp.json();
    assert.equal(sync2.result.ingested, 0);
    assert.equal(sync2.result.skippedDuplicates, 2);
    console.log(`2e sync (déduplication) -> HTTP ${sync2Resp.status} : "${sync2.message}"`);

    // SCÉNARIO 3 : Exécution des arbres de décision ML (RandomForest + IsolationForest)
    section('3. EXÉCUTION DES ARBRES DE DÉCISION ML (LECTURE SEULE)');
    const mlResp = await admin('/api/soc/external-alerts/run-ml?sampleSize=1200', {});
    assert.equal(mlResp.status, 200);
    const ml = await mlResp.json();
    assert.ok(ml.result.ingested >= 1);
    console.log(`HTTP ${mlResp.status} : "${ml.message}"`);
    console.log(`Modèles exécutés : ${ml.models.join(', ')} (${ml.analyzedFlows} flux analysés)`);

    const postMlSummary = await (await admin('/api/soc/external-alerts/summary')).json();
    const mlAlerts = postMlSummary.recent.filter(a => a.detector.startsWith('ML_'));
    for (const a of mlAlerts) {
      const conf = a.confidence !== null ? `${(a.confidence * 100).toFixed(1)}%` : 'n/a';
      console.log(`  * [${a.externalIncidentId}] ${a.detector} | flux=${a.alertCount} | confiance=${conf} | gravité=${a.severity}`);
      console.log(`    ${a.summary}`);
    }

    // SCÉNARIO 4 : Corrélation multi-couches & escalade automatique en critique
    section('4. CORRÉLATION MULTI-COUCHES & ESCALADE AUTOMATIQUE EN CRITIQUE');
    await attacker('/api/auth/session');
    const fail1 = await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' });
    assert.equal(fail1.status, 401);
    console.log(`Échec de connexion simulé depuis 127.0.0.1 -> HTTP ${fail1.status}`);

    const importResp = await admin('/api/soc/external-alerts/import', [{
      incident_id: 'INC-DEMO-SCAN',
      detector: 'PORT_SCAN',
      severity: 'HIGH',
      source_ip: '127.0.0.1',
      destination_ip: '127.0.0.1',
      max_distinct_ports_per_window: 25
    }]);
    assert.equal(importResp.status, 200);
    const imported = await importResp.json();
    const corrAlert = imported.result.alerts[0];
    assert.equal(imported.result.correlated, 1);
    assert.equal(corrAlert.severity, 'critique');
    console.log(`Import PORT_SCAN (sévérité initiale HIGH, 25 ports) pour 127.0.0.1 -> HTTP ${importResp.status}`);
    console.log(`  -> correlated : ${imported.result.correlated}`);
    console.log(`  -> gravité finale (escaladée) : ${corrAlert.severity}`);

    const corrDetail = await (await admin(`/api/audit/incidents/${corrAlert.auditEventId}`)).json();
    console.log(`  -> note automatique de triage : "${corrDetail.review.history[0].note}"`);
    console.log(`  -> tentatives d’auth AccessGuard corrélées : ${corrDetail.total} (${corrDetail.attempts[0].action} · ${corrDetail.attempts[0].result})`);

    // Corrélation inverse (incident brute-force natif -> alertes DARKTRACE-LAB)
    const fail2 = await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' });
    const bfBlock = await attacker('/api/auth/login', { email: 'victim@accessguard.test', password: 'Wrong-Password!123' });
    assert.equal(fail2.status, 401);
    assert.equal(bfBlock.status, 429);
    const overview = await (await admin('/api/audit/incidents')).json();
    const nativeId = overview.blocks[0].incidentId;
    const nativeDetail = await (await admin(`/api/audit/incidents/${nativeId}`)).json();
    const workspace = await (await admin('/api/workspace')).json();
    assert.equal(workspace.meta.bruteForceAlerts, 1);
    assert.ok(nativeDetail.correlatedExternal.some(x => x.externalIncidentId === 'INC-DEMO-SCAN'));
    console.log(`\nBlocage brute-force natif déclenché (HTTP ${bfBlock.status}, incident #${nativeId})`);
    console.log(`  -> corrélation inverse : ${nativeDetail.correlatedExternal.length} alerte(s) NDR associée(s) (${nativeDetail.correlatedExternal.map(x => `${x.externalIncidentId}:${x.detector}`).join(', ')})`);
    console.log(`  -> meta.bruteForceAlerts (natif isolé) : ${workspace.meta.bruteForceAlerts} (sur ${postMlSummary.totalAlerts + 1} alertes NDR au total)`);

    // SCÉNARIO 5 : Triage SOC par l'Administrateur
    section('5. TRIAGE SOC PAR L’ADMINISTRATEUR');
    const reviewResp = await admin(`/api/audit/incidents/${corrAlert.auditEventId}/review`, {
      version: corrDetail.review.version,
      status: 'en-cours',
      severity: 'critique',
      assignment: 'claim',
      note: 'Scan réseau + tentative de connexion depuis 127.0.0.1 : investigation en cours.'
    });
    assert.equal(reviewResp.status, 200);
    const reviewBody = await reviewResp.json();
    const queue = await (await admin('/api/audit/queue?query=DARKTRACE-LAB')).json();
    const updatedItem = queue.items.find(i => i.id === corrAlert.auditEventId);
    assert.ok(updatedItem);
    assert.equal(updatedItem.status, 'en-cours');
    console.log(`Triage enregistré -> HTTP ${reviewResp.status} : "${reviewBody.message}"`);
    console.log(`Ligne dans la file d’incidents (/api/audit/queue) :`);
    console.log(`  - #${updatedItem.id} | source=${updatedItem.source} | ${updatedItem.reason}`);
    console.log(`  - cible=${updatedItem.target} | gravité=${updatedItem.severity} | statut=${updatedItem.status} | responsable=${updatedItem.owner}`);

    console.log(`\n==================================================================`);
    console.log(`  RÉSULTAT GLOBAL : TOUS LES 5 SCÉNARIOS ONT RÉUSSI`);
    console.log(`==================================================================`);
  } finally {
    await stop();
    fs.rmSync(data, { recursive: true, force: true });
  }
})().catch(error => {
  console.error('\nÉCHEC:', error, '\n', logs.slice(-4000));
  process.exitCode = 1;
});
