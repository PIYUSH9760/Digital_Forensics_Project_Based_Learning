#!/usr/bin/env node
// Read-only IoT evidence triage with SHA-256 before/after checks.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// CHUNK 1 — Project folders and evidence menu.
// DATA maps each supplied file to a type so the program can select its parser.
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(ROOT, 'forensic_reports');
const DATA = [
  { name: 'Network PCAP capture', file: '2018-10-25-14-06-32-192.168.1.132.pcap', kind: 'pcap' },
  { name: 'Preprocessed network flow CSV', file: 'Preprocessed_data.csv', kind: 'csv' },
  ...['Weather','Thermostat','Motion_Light','Modbus','GPS_Tracker','Garage_Door','Fridge'].map(n => ({ name: `IoT ${n.replace('_',' ')} CSV`, file: `Train_Test_IoT_dataset/Train_Test_IoT_${n}.csv`, kind: 'csv' }))
];

// CHUNK 2 — Hash and CSV reading helpers.
// The hash is calculated from the file's raw bytes. CSV parsing respects quotes.
const sha256 = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const parseCsvLine = line => { const a=[]; let s='', q=false; for(let i=0;i<line.length;i++){const c=line[i]; if(c==='"'&&q&&line[i+1]==='"'){s+='"';i++;}else if(c==='"')q=!q;else if(c===','&&!q){a.push(s);s='';}else s+=c;}a.push(s);return a; };

// CHUNK 3 — CSV analyzer.
// Counts records and available labels, categories, IP addresses, and times.
function csvAnalysis(file) {
  const text=fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''); const lines=text.split(/\r?\n/).filter(Boolean);
  if(!lines.length) throw Error('Empty CSV'); const headers=parseCsvLine(lines[0]).map(x=>x.trim());
  const indexes=Object.fromEntries(headers.map((h,i)=>[h.toLowerCase(),i])); const counts={}; const types={};
  const labels=headers.findIndex(h=>/^(label|normality|class)$/i.test(h)); const typeIdx=headers.findIndex(h=>/^(type|attack|category)$/i.test(h));
  const times=headers.findIndex(h=>/^(frame\.time|timestamp|time|date)$/i.test(h)); const ips=headers.map((h,i)=>({h,i})).filter(x=>/^(ip\.(src|dst)|src_ip|dst_ip)$/i.test(x.h));
  const ipSet=new Set(); let rows=0, firstTime=null,lastTime=null;
  for(let li=1;li<lines.length;li++){const cols=parseCsvLine(lines[li]); if(cols.length===1&&cols[0]==='')continue; rows++;
    if(labels>=0){const k=(cols[labels]??'').trim()||'(blank)';counts[k]=(counts[k]||0)+1;}
    if(typeIdx>=0){const k=(cols[typeIdx]??'').trim()||'(blank)';types[k]=(types[k]||0)+1;}
    for(const {i} of ips) if(cols[i])ipSet.add(cols[i].trim());
    if(times>=0){const t=(cols[times]??'').trim();if(t){firstTime??=t;lastTime=t;}}
  }
  return { parser:'Built-in CSV parser (independent dataset analyzer)', rows, columns:headers.length, headers, labelCounts:counts, categoryCounts:types, uniqueIpCount:ipSet.size, firstTime,lastTime,
    note: labels>=0 ? 'Existing label/normality fields are reported as supplied; they are dataset reference labels, not independently verified ground truth.' : 'No explicit ground-truth label column found.' };
}

// CHUNK 4 — PCAP analyzer.
// Reads classic PCAP packet headers and summarizes network metadata.
function pcapAnalysis(file) {
  const b=fs.readFileSync(file); if(b.length<24)throw Error('File too short for classic PCAP');
  const magic=b.subarray(0,4).toString('hex'); const formats={'d4c3b2a1':['LE',1e6],'a1b2c3d4':['BE',1e6],'4d3cb2a1':['LE',1e9],'a1b23c4d':['BE',1e9]};
  if(!formats[magic])throw Error(`Unsupported PCAP magic ${magic}; PCAPNG is not supported by built-in parser`);
  const [endian,div]=formats[magic],le=endian==='LE'; const u32=o=>le?b.readUInt32LE(o):b.readUInt32BE(o); const link=u32(20); let off=24,count=0,invalid=0,bytes=0; const prot={},ips={},ports={},flows=new Set(),samples=[];let start=null,end=null;
  // Each classic PCAP record has a 16-byte header followed by the captured packet.
  while(off+16<=b.length){const sec=u32(off),frac=u32(off+4),incl=u32(off+8),orig=u32(off+12);off+=16;if(incl>b.length-off||incl>16*1024*1024){invalid++;break;}const p=b.subarray(off,off+incl);off+=incl;count++;bytes+=incl;const ts=sec+frac/div;start??=ts;end=ts;
    let et=null,pos=0;if(link===1&&p.length>=14){et=p.readUInt16BE(12);pos=14;if(et===0x8100&&p.length>=18){et=p.readUInt16BE(16);pos=18;}}
    let src='',dst='',proto='Other',sport='',dport='';
    if(et===0x0800&&p.length>=pos+20){const ihl=(p[pos]&15)*4;if(p.length<pos+ihl)continue;const n=p[pos+9];src=[...p.subarray(pos+12,pos+16)].join('.');dst=[...p.subarray(pos+16,pos+20)].join('.');proto=n===6?'TCP':n===17?'UDP':n===1?'ICMP':`IP-${n}`;const l4=pos+ihl;if((n===6||n===17)&&p.length>=l4+4){sport=p.readUInt16BE(l4);dport=p.readUInt16BE(l4+2);}}
    else if(et===0x86dd&&p.length>=pos+40){src=p.subarray(pos+8,pos+24).toString('hex');dst=p.subarray(pos+24,pos+40).toString('hex');const n=p[pos+6];proto=n===6?'TCP':n===17?'UDP':`IPv6-${n}`;const l4=pos+40;if((n===6||n===17)&&p.length>=l4+4){sport=p.readUInt16BE(l4);dport=p.readUInt16BE(l4+2);}}
    else if(link!==1)proto=`LinkType-${link}`;
    prot[proto]=(prot[proto]||0)+1;if(src)ips[src]=(ips[src]||0)+1;if(dst)ips[dst]=(ips[dst]||0)+1;if(sport!==''&&dport!==''){ports[sport]=(ports[sport]||0)+1;ports[dport]=(ports[dport]||0)+1;flows.add([src,sport,dst,dport,proto].join(':'));}
    if(samples.length<8)samples.push({packet:count,src,dst,protocol:proto,srcPort:sport,dstPort:dport,bytes:incl});
  }
  return {parser:'Built-in classic PCAP parser',captureBytes:b.length,linkType:link,packets:count,invalidRecords:invalid,capturedPacketBytes:bytes,protocolCounts:prot,uniqueIpAddresses:Object.keys(ips).length,topIpAddresses:Object.entries(ips).sort((a,b)=>b[1]-a[1]).slice(0,10).map(([ip,packets])=>({ip,packets})),uniquePorts:Object.keys(ports).length,transportFlows:flows.size,firstEpochSeconds:start,lastEpochSeconds:end,samplePackets:samples,
    comparison:{tshark: tsharkAvailable()?'available':'not installed; install Wireshark/TShark to compare this capture with an independent forensic tool'} };
}

// CHUNK 5 — Optional Wireshark/TShark cross-check.
// Runs only if TShark is installed; otherwise reports it as unavailable.
function tsharkAvailable(){return !!(spawnSync('tshark',['--version'],{encoding:'utf8',windowsHide:true}).status===0);}
function runTshark(file){const r=spawnSync('tshark',['-r',file,'-q','-z','io,phs'],{encoding:'utf8',windowsHide:true,maxBuffer:10*1024*1024});if(r.error||r.status!==0) return {available:false,error:r.error?.message||r.stderr||'TShark failed'};return {available:true,summary:r.stdout.trim()};}

// CHUNK 6 — Human-readable findings and report generation.
// Creates a simple HTML graph, a plain-text report, and detailed JSON data.
const humanBytes = n => n<1024?`${n} bytes`:n<1024**2?`${(n/1024).toFixed(1)} KB`:n<1024**3?`${(n/1024**2).toFixed(2)} MB`:`${(n/1024**3).toFixed(2)} GB`;
const esc = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function findingsFor(d,r){
  if(d.kind==='pcap')return [`Counted ${r.packets.toLocaleString()} packets in a ${humanBytes(r.captureBytes)} capture.`,`Observed ${r.uniqueIpAddresses} unique IP addresses and ${r.transportFlows} transport flows.`,`Protocols: ${Object.entries(r.protocolCounts).sort((a,b)=>b[1]-a[1]).map(([k,v])=>`${k} (${v.toLocaleString()})`).join(', ')}.`,`Top IP address: ${r.topIpAddresses[0]?.ip??'not found'} (${r.topIpAddresses[0]?.packets.toLocaleString()??0} packet appearances).`,r.independentTool?.available?'TShark cross-check ran.':'TShark cross-check was not run because TShark is not installed.'];
  const cats=Object.entries(r.categoryCounts||{});const counts=cats.length?cats:Object.entries(r.labelCounts||{});return [`Read ${r.rows.toLocaleString()} data rows and ${r.columns} columns.`,`Available fields: ${r.headers.join(', ')}.`,counts.length?`Most frequent ${cats.length?'category':'label'} values: ${counts.sort((a,b)=>b[1]-a[1]).slice(0,3).map(([k,v])=>`${k} (${v.toLocaleString()})`).join(', ')}.`:'No label/category count was available.',r.uniqueIpCount?`Found ${r.uniqueIpCount} unique IP addresses.`:'No IP address fields were available.',r.firstTime?`Time values span ${r.firstTime} through ${r.lastTime}.`:'No recognized time field was found.',r.note];
}
function saveReports(d,r){
  fs.mkdirSync(OUT,{recursive:true});const base=path.join(OUT,`${path.basename(d.file)}.report`);const title=`Forensic Analysis Report — ${d.name}`;const findings=findingsFor(d,r);
  const stats=d.kind==='pcap'?[['Packets',r.packets.toLocaleString()],['Capture size',humanBytes(r.captureBytes)],['Unique IPs',r.uniqueIpAddresses],['Transport flows',r.transportFlows]]:[['Rows',r.rows.toLocaleString()],['Columns',r.columns],['Unique IPs',r.uniqueIpCount],['First time',r.firstTime||'Unavailable'],['Last time',r.lastTime||'Unavailable']];
  const counts=Object.entries(r.protocolCounts||{}).length?Object.entries(r.protocolCounts):Object.entries(r.categoryCounts||{}).length?Object.entries(r.categoryCounts):Object.entries(r.labelCounts||{});const chart=counts.sort((a,b)=>b[1]-a[1]).slice(0,12);const max=Math.max(1,...chart.map(x=>x[1]));
  const bars=chart.length?chart.map(([k,v])=>`<div class="row"><span>${esc(k)}</span><div class="track"><div class="bar" style="width:${(v/max*100).toFixed(1)}%"></div></div><b>${Number(v).toLocaleString()}</b></div>`).join(''):'<p>No count data available for graph.</p>';
  const integrity=r.integrity;const html=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${esc(title)}</title><style>body{font:16px/1.5 system-ui,Segoe UI,Arial;max-width:880px;margin:32px auto;padding:0 20px;color:#172033}h1{font-size:1.6rem}.muted{color:#58677b}.stats{display:flex;flex-wrap:wrap;gap:10px}.card{background:#f1f5f9;padding:12px 16px;border-radius:9px;min-width:120px}.card b{display:block;font-size:1.2rem}.row{display:grid;grid-template-columns:minmax(100px,180px) 1fr 75px;gap:10px;align-items:center;margin:9px 0}.track{height:17px;background:#e5eaf1;border-radius:8px;overflow:hidden}.bar{height:100%;background:#2775c7}.ok{padding:12px;background:#e9f8ef;border-left:4px solid #19934a}li{margin:7px 0}code{overflow-wrap:anywhere}@media(max-width:560px){.row{grid-template-columns:90px 1fr 55px;font-size:13px}}</style><body><h1>${esc(title)}</h1><p class="muted">Generated ${esc(r.analyzedAt)} · Read-only analysis</p><h2>What was analysed</h2><p><b>Evidence:</b> ${esc(d.file)}<br><b>Type:</b> ${d.kind==='pcap'?'Network traffic (PCAP)':'IoT/network records (CSV)'}<br><b>Analyzer:</b> ${esc(r.parser)}</p><h2>What the code did</h2><p>${d.kind==='pcap'?'Read packet headers and counted protocols, IPs, ports and flows.':'Read CSV rows and summarized fields, labels/categories, IPs and timestamps where present.'} It calculated SHA-256 before and after.</p><h2>Key statistics</h2><div class="stats">${stats.map(([k,v])=>`<div class="card">${esc(k)}<b>${esc(v)}</b></div>`).join('')}</div><h2>Findings</h2><ul>${findings.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><h2>${d.kind==='pcap'?'Packets by protocol':Object.keys(r.categoryCounts||{}).length?'Rows by category':'Rows by label'}</h2>${bars}<h2>Evidence integrity: SHA-256</h2><div class="ok"><b>${integrity.match?'MATCH — file unchanged during analysis':'MISMATCH — file changed during analysis'}</b><br>Before: <code>${integrity.before}</code><br>After: <code>${integrity.after}</code></div><p class="muted">Matching hashes show the file bytes stayed unchanged during this run; they do not alone prove original authenticity or chain of custody.</p></body></html>`;
  const txt=[title,'='.repeat(title.length),`Generated: ${r.analyzedAt}`,`Evidence: ${d.file}`,`Type: ${d.kind==='pcap'?'Network traffic (PCAP)':'IoT/network records (CSV)'}`,`Analyzer: ${r.parser}`,'','WHAT THE CODE DID',d.kind==='pcap'?'Read packet headers and counted protocols, IPs, ports and flows.':'Read CSV rows and summarized fields, labels/categories, IPs and timestamps.','', 'KEY STATISTICS',...stats.map(([k,v])=>`${k}: ${v}`),'','FINDINGS',...findings.map(x=>`- ${x}`),'','SIMPLE GRAPH',...(chart.length?chart.map(([k,v])=>`${String(k).padEnd(16)} ${'█'.repeat(Math.max(1,Math.round(v/max*28)))} ${Number(v).toLocaleString()}`):['No counts available.']),'','EVIDENCE INTEGRITY — SHA-256',`Before: ${integrity.before}`,`After:  ${integrity.after}`,`Result: ${integrity.match?'MATCH — unchanged during analysis':'MISMATCH — changed during analysis'}`].join('\n');
  fs.writeFileSync(`${base}.html`,html,'utf8');fs.writeFileSync(`${base}.txt`,txt,'utf8');fs.writeFileSync(`${base}.json`,JSON.stringify({evidence:d.file,...r},null,2),'utf8');return{html:`${path.basename(base)}.html`,txt:`${path.basename(base)}.txt`,json:`${path.basename(base)}.json`,findings};
}
function printSummary(d,r,report){console.log('\n'+'─'.repeat(62));console.log(`EVIDENCE ANALYSED: ${d.name}\nFILE: ${d.file}\nTYPE: ${d.kind==='pcap'?'Network traffic (PCAP)':'IoT/network records (CSV)'}\nANALYZER: ${r.parser}`);console.log('\nWHAT THE CODE DID');console.log(d.kind==='pcap'?'Read packet headers; counted protocols, IPs, ports and flows.':'Read CSV rows; summarized columns, labels/categories, IPs and timestamps.');console.log('\nKEY FINDINGS');report.findings.forEach(x=>console.log(` • ${x}`));console.log('\nINTEGRITY — SHA-256');console.log(` • Before: ${r.integrity.before}\n • After:  ${r.integrity.after}\n • Result: ${r.integrity.match?'MATCH — evidence unchanged during analysis':'MISMATCH — evidence changed during analysis'}`);console.log('\nREPORTS SAVED');console.log(` • Readable report + graph: forensic_reports\\${report.html}\n • Plain text:              forensic_reports\\${report.txt}\n • Full data:               forensic_reports\\${report.json}`);}

// CHUNK 7 — Interactive terminal flow.
// Shows the menu, runs the matching analyzer, checks the hash again, then saves reports.
async function main(){const rl=readline.createInterface({input,output});console.log('\nIoT FORENSIC EVIDENCE LAB | read-only | SHA-256 verified');
  try{while(true){console.log('\nAvailable evidence:');DATA.forEach((d,i)=>console.log(` ${i+1}. ${d.name} [${d.file}]`));console.log(' 0. Exit');const ans=(await rl.question('\nDataset number (or A to analyze all): ')).trim().toLowerCase();if(ans==='0'||ans==='q')break;const selected=ans==='a'?DATA:[DATA[Number(ans)-1]];if(!selected||selected.some(x=>!x)){console.log('Invalid selection.');continue;}
    for(const d of selected){const file=path.join(ROOT,d.file);if(!fs.existsSync(file)){console.log(`\nMISSING: ${d.file}`);continue;}console.log(`\nStarting analysis: ${d.name}\nStep 1/4: Evidence selected — ${d.file}\nStep 2/4: Calculating SHA-256 before analysis...`);const before=sha256(file);console.log(`          ${before}\nStep 3/4: Reading evidence and extracting summary artifacts...`);let result;try{result=d.kind==='pcap'?pcapAnalysis(file):csvAnalysis(file);}catch(e){console.log(`Analysis error: ${e.message}`);continue;}
      if(d.kind==='pcap'){const external=runTshark(file);result.independentTool=external;}
      console.log('Step 4/4: Recalculating SHA-256 and preparing readable report...');const after=sha256(file);result.integrity={algorithm:'SHA-256',before,after,match:before===after,claim:'Hash match confirms the file bytes did not change during this run; it does not prove who created the evidence or its original authenticity.'};result.analyzedAt=new Date().toISOString();const report=saveReports(d,result);printSummary(d,result,report);
    }
  }}finally{rl.close();}console.log('\nSession ended. Original evidence files were opened read-only.');}
main().catch(e=>{console.error(e);process.exitCode=1;});
