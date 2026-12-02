"""Relay ownership regression with two real local synthetic WebSocket clients."""
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RelayOwnershipTests(unittest.TestCase):
    def test_tab_owner_excludes_concurrent_and_disconnected_clients(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node unavailable")
        script = ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
        driver = r"""
const assert = require('node:assert/strict');
const {createRelayServer} = require(process.argv[1]);
const srv = createRelayServer({extensionId:'a'.repeat(32),bridgeToken:'b'.repeat(43),workerToken:'w'.repeat(43)});
const connections = [];
const delay = ms => new Promise(r=>setTimeout(r,ms));
let port;
const pending = [];
async function socket(path,token,origin) {
  const ws = new WebSocket('ws://127.0.0.1:'+port+path,{
    protocols:['orchestra-cdp-v2','auth.'+token],headers:origin?{Origin:origin}:{}
  });
  connections.push(ws);
  await new Promise((resolve,reject)=>{
    ws.addEventListener('open',resolve,{once:true});
    ws.addEventListener('error',reject,{once:true});
  });
  return ws;
}
async function take() {
  for(let i=0;i<200;i++){if(pending.length)return pending.shift();await delay(5);}
  throw Error('Missing synthetic bridge request');
}
function call(ws,id) {
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{ws.removeEventListener('message',listener);reject(Error('fixture timeout'));},2000);
    function listener(ev) {
      const msg=JSON.parse(ev.data);
      if(msg.id===id){clearTimeout(timer);ws.removeEventListener('message',listener);resolve(msg);}
    }
    ws.addEventListener('message',listener);
    ws.send(JSON.stringify({id,method:'Orchestra.action',expectedUrl:'https://chatgpt.com/c/synthetic',
      params:{name:'snapshot',args:{}}}));
  });
}
function close(ws) {
  return new Promise(resolve=>{
    if(ws.readyState===WebSocket.CLOSED) return resolve();
    ws.addEventListener('close',resolve,{once:true});ws.close();
  });
}
(async()=>{
  await new Promise(resolve=>srv.listen(0,'127.0.0.1',resolve));
  port=srv.address().port;
  const bridge=await socket('/__extension_bridge','b'.repeat(43),'chrome-extension://'+'a'.repeat(32));
  bridge.addEventListener('message',ev=>pending.push(JSON.parse(ev.data)));
  const a=await socket('/devtools/page/17','w'.repeat(43));
  const b=await socket('/devtools/page/17','w'.repeat(43));
  const first=call(a,1);
  const req=await take();
  assert.match(req.payload.bindingId,/^[a-f0-9]{48}$/);
  assert.match((await call(b,2)).error.message,/active owner/);
  assert.match((await call(a,3)).error.message,/active owner/);
  assert.equal(pending.length,0);
  bridge.send(JSON.stringify({reqId:req.reqId,ok:true,data:{result:{ok:true}}}));
  assert.equal((await first).result.ok,true);
  // Same tab remains exclusively owned for the connection lifetime.
  assert.match((await call(b,4)).error.message,/active owner/);
  const inflight=call(a,5).catch(()=>null);
  const req2=await take();
  assert.equal(req2.payload.bindingId,req.payload.bindingId);
  await close(a);
  assert.match((await call(b,6)).error.message,/active owner/);
  bridge.send(JSON.stringify({reqId:req2.reqId,ok:true,data:{result:{ok:true}}}));
  await delay(50);
  const next=call(b,7);
  const req3=await take();
  assert.notEqual(req3.payload.bindingId,req.payload.bindingId);
  bridge.send(JSON.stringify({reqId:req3.reqId,ok:true,data:{result:{ok:true}}}));
  assert.equal((await next).result.ok,true);
  await inflight;
  await close(bridge);
  const bridge2=await socket('/__extension_bridge','b'.repeat(43),'chrome-extension://'+'a'.repeat(32));
  bridge2.addEventListener('message',ev=>pending.push(JSON.parse(ev.data)));
  assert.match((await call(b,8)).error.message,/invalidated by extension reconnect/);
  assert.equal(pending.length,0);
  await close(b);await close(bridge2);
  srv.close();
  console.log('RELAY_OWNERSHIP_OK');
})().catch(e=>{console.error(e);for(const ws of connections)ws.close();srv.close();process.exit(1);});
"""
        result = subprocess.run([node, "-e", driver, str(script)], capture_output=True,
                                text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RELAY_OWNERSHIP_OK", result.stdout)
