// NetGraph | YBS401 | Packet Tracer File Script Module — ES5
// Edit this section. Each host uses a distinct physical access port.
var LAB = {
  router:"2911", sw:"2960-24TT", pc:"PC-PT", server:"Server-PT",
  hosts:[
    {id:"N4",role:"Idari",vlan:10,ip:4,port:1},
    {id:"N35",role:"Tesis",vlan:20,ip:35,port:2},
    {id:"N50",role:"Uretim",vlan:30,ip:50,port:3},
    {id:"N31",role:"ERP",vlan:40,ip:31,port:4,server:true},
    {id:"N32",role:"Kayit",vlan:40,ip:32,port:5,server:true},
    {id:"N33",role:"Veri",vlan:50,ip:33,port:6,server:true}
  ],
  // Only explicitly denied business flows are changed. Preserve other traffic.
  deny:[["N4","N33",5432],["N50","N33",5432],["N35","N31",443],["N50","N32",443]]
};
function valid(n,max){return typeof n==="number" && n>0 && n<=max && n===Math.floor(n);}
function plan(lab){
  var devices=[["NG-R1",0,lab.router,540,85],["NG-SW",1,lab.sw,540,240]];
  var links=[["NG-R1","GigabitEthernet0/0","NG-SW","GigabitEthernet0/1"]];
  var hosts={},ports={},vlans=[],blocks={},i,h,v,j,b,r,acl;
  var sw=["enable","configure terminal","hostname NG-SW"];
  var rt=["enable","configure terminal","hostname NG-R1","interface GigabitEthernet0/0","no shutdown","exit"];
  var back=["enable","configure terminal"];
  for(i=0;i<lab.hosts.length;i++){
    h=lab.hosts[i];v=h.vlan;
    if(!/^N[0-9]+$/.test(h.id)||hosts[h.id]||ports[h.port]||!valid(h.port,24)||!valid(v,254)||!valid(h.ip,254)||h.ip===1)throw Error("Invalid host: "+h.id);
    var prefix="10.45."+v+".";
    for(j in hosts)if(hosts[j].ip===prefix+h.ip)throw Error("Duplicate IP");
    hosts[h.id]={ip:prefix+h.ip,gw:prefix+"1",vlan:v,role:h.role};
    ports[h.port]=true;
    if(!blocks[v]){vlans.push(v);blocks[v]=[];}
    devices.push([h.id,h.server?9:8,h.server?lab.server:lab.pc,100+(i%6)*176,430+Math.floor(i/6)*155]);
    links.push([h.id,"FastEthernet0","NG-SW","FastEthernet0/"+h.port]);
  }
  for(i=0;i<lab.deny.length;i++){
    r=lab.deny[i];h=hosts[r[0]];b=hosts[r[1]];
    if(!h||!b||h.vlan===b.vlan||!valid(r[2],65535))throw Error("Invalid routed flow: "+r);
    blocks[h.vlan].push("deny tcp host "+h.ip+" host "+b.ip+" eq "+r[2]);
  }
  for(i=0;i<vlans.length;i++){
    v=vlans[i];var sub="interface GigabitEthernet0/0."+v;
    sw.push("vlan "+v,"exit");
    rt.push(sub,"encapsulation dot1Q "+v,"ip address 10.45."+v+".1 255.255.255.0","exit");
    if(blocks[v].length){
      acl="NG"+v;rt.push("ip access-list extended "+acl);
      rt=rt.concat(blocks[v]);rt.push("permit ip any any","exit",sub,"ip access-group "+acl+" in","exit");
      back.push(sub,"no ip access-group "+acl+" in","exit","no ip access-list extended "+acl);
    }
  }
  sw.push("interface GigabitEthernet0/1","switchport mode trunk","switchport trunk allowed vlan "+vlans.join(","),"exit");
  for(i=0;i<lab.hosts.length;i++){
    h=lab.hosts[i];sw.push("interface FastEthernet0/"+h.port,"description "+h.id,"switchport mode access","switchport access vlan "+h.vlan,"exit");
  }
  sw.push("end");rt.push("end");back.push("end");
  return {devices:devices,links:links,hosts:hosts,router:rt,sw:sw,rollback:back};
}
function build(pt,lab){
  var p=plan(lab),net=pt.network(),w=pt.appWindow().getActiveWorkspace().getLogicalWorkspace();
  if(net.getDeviceCount()!==0)throw Error("Use an empty Packet Tracer file. No changes made.");
  var i,d,id,obj,h,port,l;
  for(i=0;i<p.devices.length;i++){
    d=p.devices[i];id=w.addDevice(d[1],d[2],d[3],d[4]);
    if(!id)throw Error("Model unavailable: "+d[2]);
    obj=net.getDevice(id);obj.setName(d[0]);
    if(obj.getName()!==d[0])throw Error("Rename failed: "+d[0]);
    h=p.hosts[d[0]];
    if(h){port=obj.getPort("FastEthernet0");port.setIpSubnetMask(h.ip,"255.255.255.0");port.setDefaultGateway(h.gw);}
  }
  for(i=0;i<p.links.length;i++){
    l=p.links[i];if(!w.createLink(l[0],l[1],l[2],l[3],8100))throw Error("Cable failed: "+l.join(" "));
  }
  return p;
}
// Explicit call after boot only. CLI files are also generated for manual use.
function configureNetGraph(){
  var p=plan(LAB),net=ipc.network(),pair,i,j,dev,result;
  if(net.getDeviceCount()!==p.devices.length)throw Error("Unexpected lab size");
  for(i=0;i<p.devices.length;i++)if(!net.getDevice(p.devices[i][0]))throw Error("Wrong lab");
  for(i=0;i<2;i++){
    pair=i===0?["NG-SW",p.sw]:["NG-R1",p.router];dev=net.getDevice(pair[0]);
    for(j=0;j<pair[1].length;j++){
      result=dev.enterCommand(pair[1][j],j===0?"user":"");
      if(!result||Number(typeof result.first==="undefined"?result[0]:result.first)!==0)throw Error(pair[0]+" check CLI: "+pair[1][j]);
    }
  }
}
function main(){if(ipc.network().getDeviceCount()===0)build(ipc,LAB);}
function cleanUp(){}
if(typeof module!=="undefined" && module.exports){
  module.exports={plan:plan,build:build,LAB:LAB};
  if(require.main===module){
    var fs=require("fs"),path=require("path"),out=plan(LAB);
    function save(name,data){fs.writeFileSync(path.join(__dirname,name),data);}
    save("topoloji.json",JSON.stringify(out,null,2));
    save("SW2960.txt",out.sw.join("\n")+"\n");save("R2911.txt",out.router.join("\n")+"\n");save("GeriAl.txt",out.rollback.join("\n")+"\n");
    console.log(out.devices.length+" devices, "+out.links.length+" links");
  }
}
