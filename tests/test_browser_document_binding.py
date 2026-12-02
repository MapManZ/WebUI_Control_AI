"""Synthetic Chrome debugger tests: same-URL reload, detachment and context races."""
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BrowserDocumentBindingTests(unittest.TestCase):
    def test_main_document_context_is_pinned_for_relay_owner(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node unavailable")
        extension = ROOT / "src" / "webui" / "cdp_extension"
        driver = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ext = process.argv[1];
const url = 'https://chatgpt.com/c/synthetic';
const noop = {addListener(){}};
const ev = () => {
  let fn;
  return {addListener(f){fn=f;},emit(...args){fn(...args);}};
};
const events=ev(), detach=ev(), removed=ev();
let loader='loader-1', unique='unique-context-1', attached=false;
let reloadAtDispatch=false, evaluations=0, lastParams=null;
const source={tabId:17};
function context() {
  events.emit(source,'Runtime.executionContextCreated',
    {context:{id:1,uniqueId:unique,auxData:{isDefault:true,frameId:'main'}}});
}
function reload() {
  events.emit(source,'Runtime.executionContextsCleared',{});
  loader='loader-2';unique='unique-context-2';context();
}
const chrome={
  debugger:{
    onEvent:events,onDetach:detach,
    async attach(){assert.equal(attached,false);attached=true;},
    async detach(){attached=false;detach.emit(source);},
    async sendCommand(s,method,params){
      assert.equal(s.tabId,17);
      if(method==='Runtime.enable'){context();return {};}
      if(method==='Page.getFrameTree')return {frameTree:{frame:{id:'main',url,loaderId:loader}}};
      if(method==='Runtime.evaluate'){
        lastParams=params;
        if(reloadAtDispatch){reloadAtDispatch=false;reload();}
        if(params.uniqueContextId!==unique)throw Error('stale context rejected by browser');
        evaluations++;
        return {result:{value:true}};
      }
      throw Error('Unexpected command '+method);
    }
  },
  tabs:{onRemoved:removed,async get(){return {url,status:'complete'};}},
  alarms:{create(){},onAlarm:noop},
  runtime:{onInstalled:noop,onStartup:noop}
};
const ctx=vm.createContext({chrome,URL,setTimeout,clearTimeout,
  OrchestraBrowserActions:require(path.join(ext,'browser_actions.js'))});
vm.runInContext(fs.readFileSync(path.join(ext,'background.js'),'utf8'),ctx);
const a='a'.repeat(48), b='b'.repeat(48), c='c'.repeat(48);
const call=(bindingId)=>ctx.handleAction('cdp_command',{
  tabId:17,expectedUrl:url,bindingId,method:'Orchestra.action',params:{name:'snapshot',args:{}}
});
(async()=>{
  await assert.rejects(call(undefined),/Missing trusted relay/);
  await call(a);
  assert.equal(lastParams.uniqueContextId,'unique-context-1');
  assert.equal(evaluations,1);
  // Renderer can reuse numeric id 1 on the same URL.
  reload();
  await assert.rejects(call(a),/document changed/);
  assert.equal(evaluations,1);
  await call(b);
  assert.equal(lastParams.uniqueContextId,'unique-context-2');
  assert.equal(evaluations,2);
  // No numeric context reuse even if navigation occurs after the last check.
  loader='loader-1';unique='unique-context-1';context();
  await assert.rejects(call(b),/document changed/);
  await call(c);
  assert.equal(evaluations,3);
  reloadAtDispatch=true;
  await assert.rejects(call(c),/stale context/);
  assert.equal(evaluations,3);
  await assert.rejects(call(c),/document changed/);
  attached=false;detach.emit(source);
  await assert.rejects(call(c),/binding invalidated/);
  assert.equal(evaluations,3);
  console.log('DOCUMENT_BINDING_OK');
})().catch(e=>{console.error(e);process.exit(1);});
"""
        result = subprocess.run([node, "-e", driver, str(extension)], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DOCUMENT_BINDING_OK", result.stdout)
