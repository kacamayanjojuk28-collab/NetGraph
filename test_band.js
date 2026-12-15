const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict');
class Element {
 constructor(){this.children=[];this.style={};this.value=0}
 append(x){this.children.push(x)}
 add(x){this.append(x)}
 insertRow(){let r=new Element();this.append(r);return r}
 setAttribute(k,v){this[k]=v}
 replaceChildren(){this.children=[]}
}
const ids={},document={createElement:()=>new Element(),createElementNS:()=>new Element(),getElementById:id=>ids[id]??=new Element()};
const html=fs.readFileSync("NetGraph.html","utf8");
const ctx=vm.createContext({document,Option:class{}});
vm.runInContext(html.split("<script>")[1].split("</script>")[0],ctx);
// Synthetic unit fixture, independent of previously run experiments.
const names=['İdari','Tesis','Üretim','BT'];
const mapValues=fn=>Object.fromEntries(names.map(d=>[d,fn(d)]));
const rates=mapValues(d=>d==='Üretim'?2:8);
const points=()=>mapValues(d=>Array.from({length:3},()=>({mbps:rates[d]})));
const sample={source:'TCP loopback / application pacing',scenario:'security',result:'ROLLBACK_VERIFIED',
 before:points(),restored:points(),rates,minimum:mapValues(()=>6),events:[],acl_error:{failures:1},
 paths:{'İdari':['CORE/N31'],Tesis:['CORE/N32'],'Üretim':['CORE/N31'],BT:['CORE/N31','CORE/N33']},
 allocation:{final:{pool:{limit_mbps:40,allocated_mbps:26,available_mbps:14,utilization_pct:65},shared:{'CORE/N31':{limit_mbps:26,allocated_mbps:18,available_mbps:8,utilization_pct:69.23}}}}};
assert.throws(()=>ctx.showBandwidth({}));
ctx.showBandwidth(sample);
assert.equal(ids.bwTable.children.length,5);
assert.equal(ids.bwBudget.children.length,3);
assert.equal(ids.bwBudget.children[2].children[4].textContent,8);
for(const label of ['N31 · ERP','N33 · BT'])assert.ok(ids.net.children.some(n=>n.textContent===label));
assert.match(ids.bwState.textContent,/Geri alma/);
assert.match(ids.bwSteps.textContent,/ACL ihlali/);
for(const x of [730,940])assert.equal(ids.net.children.find(n=>n.x2===x).stroke,x===730?'#c65b16':'#008471');
sample.restored.BT.forEach(p=>p.mbps=1);
ctx.showBandwidth(sample);
assert.equal(ids.net.children.find(n=>n.x2===940).stroke,'#c65b16');
assert.equal(ids.bwTable.children.length,5);
console.log("showBandwidth OK");
