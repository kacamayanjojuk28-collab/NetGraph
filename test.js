const assert=require("node:assert/strict"),{plan,build,LAB}=require("./build.js");
let devices={},links=[],ips=[],gw=[];
const w={addDevice(type,model,x,y){let name="PT"+Object.keys(devices).length;devices[name]={setName(v){this.id=v},getName(){return this.id},getPort(){return {setIpSubnetMask(a,m){ips.push(a)},setDefaultGateway(g){gw.push(g)}}}};return name},createLink(...args){links.push(args);return true}};
const pt={network:()=>({getDeviceCount:()=>Object.keys(devices).length,getDevice:id=>devices[id]}),appWindow:()=>({getActiveWorkspace:()=>({getLogicalWorkspace:()=>w})})};
let p=build(pt,LAB);
assert.equal(Object.keys(devices).length,8);assert.equal(links.length,7);
assert.equal(new Set(ips).size,6);assert.equal(new Set(gw).size,5);
assert.throws(()=>build(pt,LAB),/empty/);
assert.equal(p.router.filter(x=>x.startsWith("deny ")).length,3);
for(const patch of [{id:"N4"},{port:1},{ip:1},{ip:4,vlan:10},{port:25}]){
 let l=structuredClone(LAB);l.hosts[1]={...l.hosts[1],...patch};assert.throws(()=>plan(l));
}
let ext=structuredClone(LAB);ext.hosts.push({id:"N77",port:7,vlan:60,ip:77,role:"Test"});
assert.equal(plan(ext).devices.length,9);assert.ok(plan(ext).sw.includes("switchport trunk allowed vlan 10,20,30,40,50,60"));
console.log("JS mock OK | topology, IP, VLAN, ACL, non-empty guard, extension");
