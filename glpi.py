"""Read one local GLPI computer with an existing bearer token. No API writes."""
import json,os,sys,urllib.request,urllib.error,getpass
from pathlib import Path
class LocalOnly(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args):return None
def check(asset,wanted):
 if type(asset.get('id'))!=int or asset['id']!=wanted or asset.get('name')!='NG-TEST-001':raise ValueError('Expected NG-TEST-001 and matching numeric ID')
 return {'source':'GLPI-local','type':'Computer','id':wanted,'name':asset['name']}
def read(i):
 url='http://127.0.0.1:18081/api.php/v2/Assets/Computer/'+str(i)
 token=getpass.getpass('Local GLPI bearer token (hidden): ')
 req=urllib.request.Request(url,headers={'Authorization':'Bearer '+token,'Accept':'application/json'})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),LocalOnly)
 with opener.open(req,timeout=8) as res:return check(json.load(res),i)
if __name__=='__main__':
 if len(sys.argv)!=3 or sys.argv[1] not in ['before','after'] or not sys.argv[2].isdigit():sys.exit('python glpi.py before|after ID')
 try:
  obj=read(int(sys.argv[2]))
  if sys.argv[1]=='after' and obj!=json.loads(Path('before.json').read_text()):sys.exit('Identity mismatch')
  with open(sys.argv[1]+'.json','x') as out:json.dump(obj,out)
  print('Identity verified',obj)
 except (OSError,ValueError,AttributeError) as e:sys.exit('Check localhost/API schema, token, ID and output path: '+type(e).__name__)
