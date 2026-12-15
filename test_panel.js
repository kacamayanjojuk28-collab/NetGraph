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
vm.runInNewContext(html.split("<script>")[1].split("</script>")[0],{document,Option:class{}});
assert.equal(ids.choice.children.length,66);assert.equal(ids.flows.children.length,9);
assert.equal(ids.mean.textContent,'2,20 → 1,59');assert.equal(ids.gain.textContent,'%27,78');
for(let i=0;i<66;i++){ids.choice.value=i;ids.choice.onchange();assert.equal(ids.net.children.length,39)}
ids.net.children.find(x=>x.role==='button').onclick();assert.ok(ids.note.textContent.includes('CORE'));
console.log('Panel logic OK | 66 choices, 13 switches, 8 flows. Mock DOM.');
