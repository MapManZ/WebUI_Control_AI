"""Execute fixed action expressions in a synthetic DOM; no browser account."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RestrictedBrowserActionTests(unittest.TestCase):
    def test_fixed_actions_and_data_only_prompt(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node unavailable")
        module = ROOT / "src" / "webui" / "cdp_extension" / "browser_actions.js"
        driver = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const api = require(process.argv[1]);
const url = 'https://chatgpt.com/c/synthetic';
let clicks = 0;
class Textarea {
  constructor() { this.tagName='TEXTAREA'; this._v=''; this.form=null; }
  get value() {return this._v;}
  set value(v) {this._v=v;}
  focus() {doc.activeElement=this;}
  dispatchEvent() {}
}
const inp = new Textarea();
const btn = {click(){clicks++;},getAttribute(){return null;}};
const doc = {
  activeElement:null,
  querySelector(s) {
    if(s==='#prompt-textarea') return inp;
    if(s==="button[data-testid='send-button']") return btn;
    return null;
  },
  querySelectorAll(){return [];}
};
const ctx = vm.createContext({document:doc,location:{href:url},HTMLTextAreaElement:Textarea,
  Event:class{},InputEvent:class{}, marker:0});
function run(name,args) {
  const cmd=api.build(name,args,url);
  assert.equal(cmd.method,'Runtime.evaluate');
  return vm.runInContext(cmd.params.expression,ctx,{timeout:1000});
}
assert.throws(()=>api.build('snapshot',{selector:'input'},url));
assert.throws(()=>api.build('poll_reply',{count:'0',userCount:0,lastMsgId:'',lastUserText:'',sentLongEnough:true},url));
assert.throws(()=>api.build('write_prompt',{prompt:'x',expression:'marker=1'},url));
assert.throws(()=>api.build('glm_select',{modelId:'glm-5.2'},url));
assert.equal(run('snapshot',{}).ready,true);
assert.equal(run('prepare_composer',{}),true);
const prompt='Synthetic data: " ; marker = 1; //';
assert.equal(run('write_prompt',{prompt}),true);
assert.equal(inp.value,prompt);
assert.equal(ctx.marker,0);
assert.equal(run('write_prompt',{prompt:'other draft'}),false);
assert.equal(run('submit_prompt',{prompt:'wrong'}),false);
assert.equal(clicks,0);
assert.equal(run('submit_prompt',{prompt}),true);
assert.equal(clicks,1);
ctx.location.href='https://chatgpt.com/c/other';
assert.throws(()=>run('submit_prompt',{prompt}),/target changed/);
assert.equal(clicks,1);
const all = [
 ['glm_select',{modelId:'glm-5.2'},'https://chat.z.ai/'],
 ['glm_verify',{modelId:'glm-5.2'},'https://chat.z.ai/'],
 ['deepseek_inspect',{want:true},'https://chat.deepseek.com/'],
 ['deepseek_verify',{},'https://chat.deepseek.com/'],
 ['read_thinking',{},'https://chat.deepseek.com/'],
 ['poll_reply',{count:0,userCount:0,lastMsgId:'',lastUserText:'',sentLongEnough:true},url]
];
for(const [name,args,target] of all) new vm.Script(api.build(name,args,target).params.expression);
console.log('RESTRICTED_ACTIONS_OK');
"""
        proc = subprocess.run([node, "-e", driver, str(module)], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("RESTRICTED_ACTIONS_OK", proc.stdout)
