// BANDIT WAR-DRIVER — full state-machine escalation over real SSH.
// Trophies (per-level passwords) persist in bandit_scroll.json.
'use strict';
const { Client } = require('ssh2');
const fs = require('fs');

const HOST = 'bandit.labs.overthewire.org';
const PORT = 2220;
const SCROLL = __dirname + '/bandit_scroll.json';

function loadScroll(){ try{ return JSON.parse(fs.readFileSync(SCROLL,'utf8')); }catch(e){ return {}; } }
function saveScroll(s){ fs.writeFileSync(SCROLL, JSON.stringify(s,null,1)); }

function connect(user,password){return new Promise((res,rej)=>{
  const c=new Client();
  c.on('ready',()=>res(c)).on('error',rej)
   .connect({host:HOST,port:PORT,username:user,password,readyTimeout:25000});
});}
function run(conn,cmd){return new Promise((res,rej)=>{
  conn.exec(cmd,(e,st)=>{ if(e)return rej(e); let o='',er='';
    st.on('close',(code)=>res({code,out:o,err:er}))
      .on('data',d=>o+=d).on('stderr',d=>er+=d);});});}

// Each level: list of commands; LAST command must PRINT the next level's password (last line).
const LEVELS = {
  0: ()=>['cat ~/readme'],
  1: ()=>['cat ./-'],
  2: ()=>['cat ./--*'],
  3: ()=>['cat ~/inhere/.* 2>/dev/null || cat ~/inhere/* '],
  4: ()=>['for f in ~/inhere/*; do c=$(head -c 40 "$f" | LC_ALL=C grep -cE "^[!-~]+$"); [ "$c" -ge 1 ] && cat "$f" && break; done'],
  5: ()=>['cat $(find ~/inhere -type f -size 1033c ! -executable)'],
  6: ()=>['PW=$(find / -type f -user bandit7 -group bandit6 -size 33c 2>/dev/null | head -1); cat "$PW"'],
  7: ()=>['grep millionth ~/data.txt | awk \'{print $2}\''],
  8: ()=>['sort ~/data.txt | uniq -u'],
  9: ()=>['strings ~/data.txt | grep -E "=" | grep -E "[A-Za-z0-9]{20,}" | tail -1'],
 10: ()=>['base64 -d ~/data.txt'],
 11: ()=>['cat ~/data.txt | tr \'A-Za-z\' \'N-ZA-Mn-za-m\''],
};

async function escalate(from, to) {
  const scroll = loadScroll();
  let pwd = scroll[from];
  if (!pwd) { console.error(`no stored password for bandit${from}`); process.exit(1); }
  for (let lvl = from; lvl <= to; lvl++) {
    const mk = LEVELS[lvl];
    if (!mk) { console.log(`no scripted solution for level ${lvl}; stopping`); break; }
    try {
      const conn = await connect('bandit'+lvl, pwd);
      const cmdline = mk().join(' && echo ----- && ');
      const parts = mk();
      let got = null; const transcript=[];
      for (const c of parts) {
        const r = await run(conn, c);
        transcript.push({cmd:c, code:r.code, out:r.out.trim()});
        const lines = r.out.trim().split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
        const tail = lines.pop();
        if (tail) {
          const m = tail.match(/[A-Za-z0-9]{20,40}/);
          if (m) got = m[0];
        }
      }
      conn.end();
      console.log(`LEVEL ${lvl} -> ${got ? 'PASSWORD CAPTURED: '+got : 'no pw pattern in output'}`);
      if (got) {
        scroll[lvl] = pwd;                    // current level entry password (self-check record)
        scroll[lvl+1] = got;                  // next level credential
        saveScroll(scroll);
        pwd = got;                            // proceed
      } else {
        console.log('TRANSCRIPT:', JSON.stringify(transcript,null,1).slice(0,1200));
        break;
      }
    } catch (ex) {
      console.error(`LEVEL ${lvl} connection failed:`, ex.message || ex);
      break;
    }
  }
  console.log('SCROLL:', JSON.stringify(loadScroll(),null,1).slice(0,1500));
}

escalate(parseInt(process.argv[2]||'0',10), parseInt(process.argv[3]||'3',10));
