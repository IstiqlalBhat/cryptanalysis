// BANDIT WAR-DRIVE — real SSH intrusion across levels (sanctioned infrastructure).
// Reads commands from a JSON plan, executes remotely, harvests trophies.
'use strict';
const { Client } = require('ssh2');
const fs = require('fs');

const HOST = 'bandit.labs.overthewire.org';
const PORT = 2220;

function connect(user, password) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    conn.on('ready', () => resolve(conn))
      .on('error', reject)
      .connect({ host: HOST, port: PORT, username: user, password,
                 readyTimeout: 25000, tryKeyboard: false });
  });
}
function exec(conn, cmd) {
  return new Promise((resolve, reject) => {
    conn.exec(cmd, (err, stream) => {
      if (err) return reject(err);
      let out = '', errs = '';
      stream.on('close', (code) => resolve({ code, out, errs }))
        .on('data', (d) => { out += d; })
        .on('stderr', (d) => { errs += d; });
    });
  });
}

(async () => {
  const lvl = parseInt(process.argv[2], 10);
  const pwd = process.argv[3];
  const cmds = JSON.parse(process.argv[4] || '[]');
  try {
    const conn = await connect('bandit' + lvl, pwd);
    const results = [];
    for (const c of cmds) {
      const t0 = Date.now();
      const r = await exec(conn, c);
      results.push({ cmd: c, code: r.code, out: r.out.trim().slice(0, 8000), err: r.errs.trim().slice(0, 400), ms: Date.now() - t0 });
    }
    conn.end();
    console.log(JSON.stringify(results, null, 1));
  } catch (ex) {
    console.error('INTRUSION-ERROR:', ex.message || ex);
    process.exit(1);
  }
})();
