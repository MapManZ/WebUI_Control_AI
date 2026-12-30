/* Fixed browser actions for the authenticated extension. No caller-supplied source or selectors. */
"use strict";
(() => {
const PROFILES = {
  "chatgpt": {
    "selectors": {
      "input": "#prompt-textarea, div.ProseMirror[contenteditable='true'], div[role='textbox'][contenteditable='true'], textarea[name='prompt-textarea'], textarea[placeholder*='ChatGPT'], [contenteditable='true'][data-placeholder], [contenteditable='true'][aria-label]",
      "send": "button[data-testid='send-button'], button#composer-submit-button, button[aria-label='Send prompt'], button[aria-label='Send message']",
      "assistant": "div[data-message-author-role='assistant'], [data-chatgpt-assistant-response] [data-response-body], div[data-response-body], [data-turn-response='answer'], [data-message-author-role='assistant']"
    },
    "auth_selectors": "input[type='password']",
    "auth_url_keywords": [
      "login",
      "signin",
      "sign_in",
      "auth",
      "passport"
    ],
    "dropdown": "button[data-testid='model-switcher-dropdown']",
    "toggle": ""
  },
  "claude": {
    "selectors": {
      "input": "div[contenteditable='true'].ProseMirror",
      "send": "button[aria-label='Send Message']",
      "assistant": "div[data-is-streaming='false'] .font-claude-message"
    },
    "auth_selectors": "input[type='password']",
    "auth_url_keywords": [
      "login",
      "signin",
      "sign_in",
      "auth",
      "passport"
    ],
    "dropdown": "button[data-testid='model-selector']",
    "toggle": ""
  },
  "gemini": {
    "selectors": {
      "input": "div.ql-editor[contenteditable='true'], rich-textarea div[contenteditable='true'], div[role='textbox'][contenteditable='true']",
      "send": "button.send-button, button[aria-label='Send message']",
      "assistant": "message-content.model-response-text, model-response message-content, .model-response-text"
    },
    "auth_selectors": "input[type='password']",
    "auth_url_keywords": [
      "login",
      "signin",
      "sign_in",
      "auth",
      "passport"
    ],
    "dropdown": "button[aria-label='Model selector']",
    "toggle": ""
  },
  "glm": {
    "selectors": {
      "input": "textarea#chat-input, textarea, div[contenteditable='true']",
      "send": "button#send-message-button, button.sendMessageButton, button[type='submit'], button.enter-icon",
      "assistant": "div.chat-assistant, div.chat-message-assistant, div.markdown-body"
    },
    "auth_selectors": "input[type='password'], a[href*='login'], a[href*='sign_in'], button[class*='login']",
    "auth_url_keywords": [
      "login",
      "signin",
      "sign_in",
      "auth",
      "passport"
    ],
    "dropdown": "button.modelSelectorButton, button[aria-label='Select a model']",
    "toggle": ""
  },
  "deepseek": {
    "selectors": {
      "input": "textarea#chat-input, textarea, div[contenteditable='true']",
      "send": "div.ds-button--primary.ds-button--circle[role='button'], div.ds-button--primary[role='button'], button[type='submit']",
      "assistant": "div.ds-markdown.ds-assistant-message-main-content, div.ds-markdown, div.markdown-body"
    },
    "auth_selectors": "input[type='password'], a[href*='login'], a[href*='sign_in'], button[class*='login']",
    "auth_url_keywords": [
      "login",
      "signin",
      "sign_in",
      "auth"
    ],
    "dropdown": "div.ds-toggle-button",
    "toggle": "div.ds-toggle-button"
  }
};
const GLM_LABELS = {"x-preview-l":"GLM-5.3-Flash","glm-5.3":"GLM-5.3","glm-5.2":"GLM-5.2"};
function profileFor(url) {
  const u = new URL(url);
  if (u.protocol !== "https:" || u.username || u.password || u.port || u.hash) throw new Error("Invalid restricted browser target");
  const host = u.hostname;
  const provider = host === "chatgpt.com" ? "chatgpt" :
    host === "claude.ai" ? "claude" : host === "gemini.google.com" ? "gemini" :
    host === "chat.deepseek.com" ? "deepseek" :
    (host === "chat.z.ai" || host === "chatglm.cn" || host.endsWith(".chatglm.cn")) ? "glm" : null;
  if (!provider) throw new Error("Unapproved browser profile");
  return {provider, profile: PROFILES[provider]};
}
function exactKeys(args, keys) {
  if (!args || typeof args !== "object" || Array.isArray(args) ||
      Object.keys(args).length !== keys.length || keys.some(k => !Object.hasOwn(args,k))) throw new Error("Invalid restricted action arguments");
}
function boundedString(value, max) {
  return typeof value === "string" && value.length <= max;
}
function build(name, args, expectedUrl) {
  const {provider, profile} = profileFor(expectedUrl);
  const empty = ["bring_to_front","snapshot","prepare_composer","deepseek_verify","read_thinking"];
  if (empty.includes(name)) exactKeys(args, []);
  else if (["glm_select","glm_verify"].includes(name)) {
    exactKeys(args, ["modelId"]);
    if (provider !== "glm" || typeof args.modelId !== "string" || !Object.hasOwn(GLM_LABELS,args.modelId)) throw new Error("Invalid approved model");
  } else if (name === "deepseek_inspect") {
    exactKeys(args, ["want"]);
    if (args.want !== null && typeof args.want !== "boolean") throw new Error("Invalid DeepThink flag");
  } else if (["write_prompt","submit_prompt"].includes(name)) {
    exactKeys(args, ["prompt"]);
    if (!boundedString(args.prompt, 65536) || !args.prompt.trim()) throw new Error("Invalid prompt length");
  } else if (name === "poll_reply") {
    exactKeys(args, ["count","userCount","lastMsgId","lastUserText","sentLongEnough"]);
    if (![args.count,args.userCount].every(v => Number.isSafeInteger(v) && v >= 0 && v <= 1000000) ||
        !boundedString(args.lastMsgId,1024) || !boundedString(args.lastUserText,65536) || typeof args.sentLongEnough !== "boolean") throw new Error("Invalid reply baseline");
  } else if (name === "verify_restore") {
    exactKeys(args, ["restore_challenge_nonce","expected_handoff_sha256","expected_task_snapshot_hash","expected_evidence_hash"]);
    if (!boundedString(args.restore_challenge_nonce, 128) || !args.restore_challenge_nonce.trim() ||
        !/^[0-9a-f]{64}$/.test(String(args.expected_handoff_sha256 || "")) ||
        !/^[0-9a-f]{64}$/.test(String(args.expected_task_snapshot_hash || "")) ||
        (args.expected_evidence_hash !== null && !/^[0-9a-f]{64}$/.test(String(args.expected_evidence_hash || "")))) {
      throw new Error("Invalid verify_restore arguments");
    }
  } else throw new Error("Unknown restricted browser action");
  if ((name.startsWith("deepseek_") || name === "read_thinking") && provider !== "deepseek") throw new Error("Wrong provider for restricted action");
  if (name === "bring_to_front") return {method:"Page.bringToFront", params:{}};
  const sel = profile.selectors, authSelectors = profile.auth_selectors, authUrlKeywords = profile.auth_url_keywords;
  const dropdownSelector = profile.dropdown, toggleSelector = profile.toggle;
  const step = {id: args.modelId, label: GLM_LABELS[args.modelId]};
  const wantDeepThink = args.want, prompt = args.prompt, baseline = args;
  const queryFirstHelper = "const qFirst=(s)=>{for(const p of String(s||'').split(',')){const t=p.trim();if(!t)continue;const el=document.querySelector(t);if(el)return el;}return null;};" +
    "const qAll=(s)=>{for(const p of String(s||'').split(',')){const t=p.trim();if(!t)continue;const els=Array.from(document.querySelectorAll(t));if(els.length)return els;}return [];};" +
    "const findAssistantMsgs=()=>qAll(" + JSON.stringify(sel.assistant) + ").filter((el)=>!el.closest('.ds-think-content, [class*=\"think-content\"], .thinking-block') && !el.querySelector('.ds-think-content, [class*=\"think-content\"], .thinking-block'));";
  const composerGuard = queryFirstHelper + "const inp=qFirst(" + JSON.stringify(sel.input) + ");" +
    "if (!inp || !(inp.tagName==='TEXTAREA' || inp.isContentEditable) || inp.disabled || inp.readOnly || document.querySelector('input[type=password]')) return false;";
  function expression() {
    switch(name) {
    case "glm_select": return (
      "(() => {" +
      "const GLM_SELECT_STEP = true;" +
      "const targetId = " + JSON.stringify(step.id) + ";" +
      "const targetLabel = " + JSON.stringify(step.label) + ";" +
      "const sel = " + JSON.stringify(dropdownSelector || "button.modelSelectorButton, button[aria-label='Select a model'], div.model-selector") + ";" +
      "const btn = document.querySelector(sel);" +
      "if (!btn) return { found: false, verified: false, error: 'Model selector button not found' };" +
      "const readActive = () => {" +
      "let fiberSelected = null;" +
      "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
      "if (fKey) {" +
      "let cur = btn[fKey];" +
      "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
      "const p = cur.memoizedProps;" +
      "if (p && Array.isArray(p.selectedModels) && p.selectedModels.length) { fiberSelected = String(p.selectedModels[0]); break; }" +
      "if (p && typeof p.value === 'string' && Array.isArray(p.items)) { fiberSelected = p.value; break; }" +
      "}" +
      "}" +
      "const btnText = (btn.textContent || '').trim();" +
      "return { fiberSelected, btnText, btnId: btn.id || '' };" +
      "};" +
      "const before = readActive();" +
      "let methodUsed = null;" +
      "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
      "if (fKey) {" +
      "let cur = btn[fKey];" +
      "let onModelsFn = null;" +
      "let onModelsProps = null;" +
      "let onValueFn = null;" +
      "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
      "const p = cur.memoizedProps;" +
      "if (!p) continue;" +
      "if (!onModelsFn && typeof p.onSelectedModelsChange === 'function' && (Array.isArray(p.selectedModels) || p.core || p.items)) {" +
      "onModelsFn = p.onSelectedModelsChange;" +
      "onModelsProps = p;" +
      "}" +
      "if (!onValueFn && typeof p.onValueChange === 'function' && Array.isArray(p.items)) {" +
      "onValueFn = p.onValueChange;" +
      "}" +
      "}" +
      "if (onModelsFn) {" +
      "if (onModelsProps && onModelsProps.core && onModelsProps.core.current) {" +
      "try { onModelsProps.core.current.selectedModels = [targetId]; } catch (_) {}" +
      "}" +
      "onModelsFn([targetId], { source: 'user' });" +
      "methodUsed = 'react_onSelectedModelsChange';" +
      "} else if (onValueFn) {" +
      "onValueFn(targetId);" +
      "methodUsed = 'react_onValueChange';" +
      "}" +
      "}" +
      "if (!methodUsed) {" +
      "try { btn.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0 })); } catch (_) {}" +
      "btn.click();" +
      "const items = Array.from(document.querySelectorAll('[role=\"menuitem\"], [role=\"option\"], [data-slot=\"dropdown-menu-item\"], li, button'));" +
      "const targetLow = targetLabel.toLowerCase();" +
      "const idLow = targetId.toLowerCase();" +
      "let pick = items.find((el) => String(el.getAttribute('data-value') || '').toLowerCase() === idLow);" +
      "if (!pick) pick = items.find((el) => (el.textContent || '').trim().toLowerCase() === targetLow);" +
      "if (!pick) pick = items.find((el) => { const t = (el.textContent || '').trim().toLowerCase(); return t.startsWith(targetLow) && !t.includes('flash'); });" +
      "if (!pick && targetLow.includes('flash')) pick = items.find((el) => (el.textContent || '').trim().toLowerCase().includes(targetLow));" +
      "if (pick) { pick.click(); methodUsed = 'dom_menu_click'; }" +
      "}" +
      "return { found: true, methodUsed, before, targetId, targetLabel };" +
      "})()"
    );
    case "glm_verify": return (
      "(() => {" +
      "const GLM_VERIFY_STEP = true;" +
      "const targetId = " + JSON.stringify(step.id) + ";" +
      "const targetLabel = " + JSON.stringify(step.label) + ";" +
      "const sel = " + JSON.stringify(dropdownSelector || "button.modelSelectorButton, button[aria-label='Select a model'], div.model-selector") + ";" +
      "const btn = document.querySelector(sel);" +
      "if (!btn) return { found: false, verified: false };" +
      "let fiberSelected = null;" +
      "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
      "if (fKey) {" +
      "let cur = btn[fKey];" +
      "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
      "const p = cur.memoizedProps;" +
      "if (p && Array.isArray(p.selectedModels) && p.selectedModels.length) { fiberSelected = String(p.selectedModels[0]); break; }" +
      "if (p && typeof p.value === 'string' && Array.isArray(p.items)) { fiberSelected = p.value; break; }" +
      "}" +
      "}" +
      "const btnText = (btn.textContent || '').trim();" +
      "const btnId = btn.id || '';" +
      "const txtLow = btnText.toLowerCase();" +
      "const lblLow = targetLabel.toLowerCase();" +
      "const matchesText = txtLow === lblLow || (lblLow.includes('flash') ? txtLow.includes(lblLow) : (txtLow.includes(lblLow) && !txtLow.includes('flash')));" +
      "const matchesFiber = fiberSelected === targetId;" +
      "const matchesId = btnId.toLowerCase().includes(targetId.replace(/[.]/g, '_'));" +
      "return { found: true, verified: Boolean(matchesFiber || matchesText || matchesId), fiberSelected, btnText, btnId };" +
      "})()"
    );
    case "deepseek_inspect": return (
      "(() => {" +
      "const DEEPSEEK_DEEPTHINK_INSPECT = true;" +
      "const want = " + JSON.stringify(wantDeepThink) + ";" +
      "const sel = " + JSON.stringify(toggleSelector || "div.ds-toggle-button") + ";" +
      "const candidates = Array.from(document.querySelectorAll(sel + ', button, [role=\"button\"]'));" +
      "const btn = candidates.find((el) => {" +
      "const t = (el.textContent || '').trim().toLowerCase();" +
      "const al = (el.getAttribute('aria-label') || '').trim().toLowerCase();" +
      "return t === 'deepthink' || al === 'deepthink' || (t.includes('deepthink') && t.length < 30);" +
      "});" +
      "if (!btn) return { found: false, enabled: null };" +
      "const readState = (el) => Boolean(el.classList.contains('ds-toggle-button--selected') || el.getAttribute('aria-pressed') === 'true');" +
      "const before = readState(btn);" +
      "let clicked = false;" +
      "if (want !== null && before !== want) {" +
      "btn.click();" +
      "clicked = true;" +
      "}" +
      "return { found: true, previous: before, clicked, immediateAfter: readState(btn) };" +
      "})()"
    );
    case "deepseek_verify": return (
      "(() => {" +
      "const DEEPSEEK_DEEPTHINK_VERIFY = true;" +
      "const sel = " + JSON.stringify(toggleSelector || "div.ds-toggle-button") + ";" +
      "const candidates = Array.from(document.querySelectorAll(sel + ', button, [role=\"button\"]'));" +
      "const btn = candidates.find((el) => {" +
      "const t = (el.textContent || '').trim().toLowerCase();" +
      "const al = (el.getAttribute('aria-label') || '').trim().toLowerCase();" +
      "return t === 'deepthink' || al === 'deepthink' || (t.includes('deepthink') && t.length < 30);" +
      "});" +
      "if (!btn) return { found: false, enabled: null };" +
      "return { found: true, enabled: Boolean(btn.classList.contains('ds-toggle-button--selected') || btn.getAttribute('aria-pressed') === 'true') };" +
      "})()"
    );
    case "snapshot": return (
      "(() => {" +
      queryFirstHelper +
      "const url = String(location.href || '');" +
      "const ready = Boolean(qFirst(" + JSON.stringify(sel.input) + "));" +
      "const authEl = " + JSON.stringify(authSelectors) + " ? Boolean(qFirst(" + JSON.stringify(authSelectors) + ")) : false;" +
      "const urlLower = url.toLowerCase();" +
      "const kws = " + JSON.stringify(authUrlKeywords) + ";" +
      "const authUrl = kws.some((k) => urlLower.includes('/' + k) || urlLower.includes('?' + k) || urlLower.includes('#' + k));" +
      "const msgs = findAssistantMsgs();" +
      "const lastEl = msgs.length ? msgs[msgs.length - 1] : null;" +
      "const lastWrap = lastEl && lastEl.closest ? lastEl.closest('[id^=\"message-\"]') : null;" +
      "const lastAttrId = lastEl && lastEl.getAttribute ? (lastEl.getAttribute('data-response-body') || lastEl.getAttribute('data-message-id') || '') : '';" +
      "const lastMsgId = (lastAttrId || (lastWrap ? (lastWrap.id || '') : '')).slice(0,1024);" +
      "const uMsgs = Array.from(document.querySelectorAll('.chat-user, [class*=\"user-message\"]'));" +
      "const lastUserText = uMsgs.length ? (uMsgs[uMsgs.length - 1].textContent || '').trim().slice(0,65536) : '';" +
      "return {" +
      "url," +
      "count: msgs.length," +
      "lastMsgId," +
      "userCount: uMsgs.length," +
      "lastUserText," +
      "ready," +
      "authWall: (!ready && (authEl || authUrl))" +
      "};" +
      "})()"
    );
    case "prepare_composer":
      return "(() => {" + composerGuard +
        "if ((inp.value || inp.innerText || inp.textContent || '').trim()) return false;" +
        "inp.focus(); return document.activeElement === inp; })()";
    case "write_prompt":
      return "(() => {" + composerGuard +
        "if(document.activeElement !== inp) return false;" +
        "const promptVal=" + JSON.stringify(prompt) + ";" +
        "const norm=(t)=>String(t||'').replace(/\\r\\n/g,'\\n').replace(/\\n+/g,'\\n').trim();" +
        "const existing=(inp.value || inp.innerText || inp.textContent || ''); if(existing.trim() && norm(existing) !== norm(promptVal)) return false;" +
        "if (inp.tagName === 'TEXTAREA') {" +
        "const setter=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set;" +
        "if(inp._valueTracker) inp._valueTracker.setValue(''); setter.call(inp,promptVal);" +
        "inp.dispatchEvent(new InputEvent('input',{bubbles:true,data:promptVal,inputType:'insertText'}));" +
        "inp.dispatchEvent(new Event('change',{bubbles:true}));" +
        "} else {" +
        "let ok=false;" +
        "try { if(typeof document.execCommand==='function'){ inp.focus(); ok=Boolean(document.execCommand('insertText',false,promptVal)); } } catch(_) {}" +
        "if(!ok || norm(inp.innerText || inp.textContent) !== norm(promptVal)){" +
        "inp.textContent=promptVal;" +
        "inp.dispatchEvent(new InputEvent('input',{bubbles:true,data:promptVal,inputType:'insertText'}));" +
        "inp.dispatchEvent(new Event('change',{bubbles:true}));" +
        "}" +
        "}" +
        "return norm(inp.value || inp.innerText || inp.textContent) === norm(promptVal); })()";
    case "submit_prompt":
      return "(() => {" + composerGuard +
        "const norm=(t)=>String(t||'').replace(/\\r\\n/g,'\\n').replace(/\\n+/g,'\\n').trim();" +
        "const expected=" + JSON.stringify(prompt) + ";" +
        "if (norm(inp.value || inp.innerText || inp.textContent) !== norm(expected)) return false;" +
        "const qFirstIn=(root,s)=>{if(!root||typeof root.querySelector!=='function')return null;for(const p of String(s||'').split(',')){const t=p.trim();if(!t)continue;const el=root.querySelector(t);if(el)return el;}return null;};" +
        "const hasDomTree=typeof inp.closest==='function'||Boolean(inp.parentElement);" +
        "const composerForm=inp.form||(typeof inp.closest==='function'?inp.closest('form'):null);" +
        "const composerRoot=composerForm||(typeof inp.closest==='function'?inp.closest('[data-testid*=\"composer\"], [class*=\"composer\"], input-area-v2, .input-area-container, .text-input-field, [role=\"form\"]'):null);" +
        "const isOwnedByComposer=(b)=>{if(!b)return false;const bf=b.form||(typeof b.closest==='function'?b.closest('form'):null);if(composerForm){if(bf&&bf!==composerForm)return false;if(typeof composerForm.contains==='function'&&!composerForm.contains(b)&&b.form!==composerForm)return false;return true;}if(composerRoot){if(bf)return false;if(typeof composerRoot.contains==='function'&&!composerRoot.contains(b))return false;return true;}return !hasDomTree && inp.tagName==='TEXTAREA' && !bf && typeof b.closest!=='function';};" +
        "let btn=null;" +
        "if(composerForm){" +
        "btn=qFirstIn(composerForm," + JSON.stringify(sel.send) + ");" +
        "if(!btn&&typeof composerForm.querySelector==='function'){" +
        "btn=composerForm.querySelector(\"button[data-testid*='send'], button[type='submit'], button[aria-label='Send prompt'], button[aria-label='Send message'], button[aria-label='Submit'], button[aria-label='ส่ง']\");" +
        "}" +
        "}else if(composerRoot){" +
        "btn=qFirstIn(composerRoot," + JSON.stringify(sel.send) + ");" +
        "}else if(!hasDomTree && inp.tagName==='TEXTAREA'){" +
        "btn=qFirst(" + JSON.stringify(sel.send) + ");" +
        "}" +
        "if(btn && !btn.disabled && btn.getAttribute('aria-disabled')!=='true' && isOwnedByComposer(btn)){ btn.click(); return true; }" +
        "if(inp.isContentEditable && typeof KeyboardEvent==='function'){" +
        "inp.focus();" +
        "inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true,cancelable:true}));" +
        "return true;" +
        "}" +
        "return false; })()";
    case "poll_reply": return (
      "(() => {" +
      queryFirstHelper +
      "const msgs = findAssistantMsgs();" +
      "if (msgs.length > " + baseline.count + ") {" +
      "return String(msgs[msgs.length - 1].textContent || '').slice(0,65537);" +
      "}" +
      "if (msgs.length > 0) {" +
      "const lastEl = msgs[msgs.length - 1];" +
      "const wrap = lastEl && lastEl.closest ? lastEl.closest('[id^=\"message-\"]') : null;" +
      "const curId = (lastEl && lastEl.getAttribute ? (lastEl.getAttribute('data-response-body') || lastEl.getAttribute('data-message-id') || '') : '') || (wrap ? (wrap.id || '') : '');" +
      "const baseId = " + JSON.stringify(baseline.lastMsgId || "") + ";" +
      "if (baseId && curId && curId !== baseId) {" +
      "return String(msgs[msgs.length - 1].textContent || '').slice(0,65537);" +
      "}" +
      "const uMsgs = Array.from(document.querySelectorAll('.chat-user, [class*=\"user-message\"]'));" +
      "const curUText = uMsgs.length ? (uMsgs[uMsgs.length - 1].textContent || '').trim() : '';" +
      "if ((uMsgs.length > " + Number(baseline.userCount || 0) + " || (curUText && curUText !== " + JSON.stringify(baseline.lastUserText || "") + ")) && " + args.sentLongEnough + ") {" +
      "const txt = (lastEl.textContent || '').trim();" +
      "const low = txt.toLowerCase();" +
      "if (low.includes('verification failed, please try again') || low.includes('verify you are human')) {" +
      "return txt;" +
      "}" +
      "}" +
      "}" +
      "return null;" +
      "})()"
    );
    case "read_thinking": return (
      "(() => {" +
      "const DEEPSEEK_THINK_CAPTURE = true;" +
      "const ths = Array.from(document.querySelectorAll('.ds-think-content'));" +
      "if (!ths.length) return null;" +
      "return String(ths[ths.length - 1].textContent || '').trim().slice(0, 16384) || null;" +
      "})()"
    );
    case "verify_restore": return (
      "(() => {" +
      queryFirstHelper +
      "const url = String(location.href || '');" +
      "const ready = Boolean(qFirst(" + JSON.stringify(sel.input) + "));" +
      "const authEl = " + JSON.stringify(authSelectors) + " ? Boolean(qFirst(" + JSON.stringify(authSelectors) + ")) : false;" +
      "const urlLower = url.toLowerCase();" +
      "const kws = " + JSON.stringify(authUrlKeywords) + ";" +
      "const authUrl = kws.some((k) => urlLower.includes('/' + k) || urlLower.includes('?' + k) || urlLower.includes('#' + k));" +
      "const authWall = (!ready && (authEl || authUrl));" +
      "const nonce = " + JSON.stringify(args.restore_challenge_nonce) + ";" +
      "const hSha = " + JSON.stringify(args.expected_handoff_sha256) + ";" +
      "const tSnap = " + JSON.stringify(args.expected_task_snapshot_hash) + ";" +
      "const eHash = " + JSON.stringify(args.expected_evidence_hash) + ";" +
      "const bodyText = String((document.body && (document.body.innerText || document.body.textContent)) || '').slice(0, 524288);" +
      "const hasChallenge = bodyText.includes(nonce);" +
      "const hasHandoff = bodyText.includes(hSha);" +
      "const hasSnapshot = bodyText.includes(tSnap);" +
      "const hasEvidence = (eHash === null) || bodyText.includes(eHash);" +
      "const verified = Boolean(ready && !authWall && hasChallenge && hasHandoff && hasSnapshot && hasEvidence);" +
      "return {" +
      "verified," +
      "url," +
      "ready," +
      "authWall," +
      "echoed_challenge_nonce: hasChallenge ? nonce : ''," +
      "restored_handoff_sha256: hasHandoff ? hSha : ''," +
      "restored_task_snapshot_hash: hasSnapshot ? tSnap : ''," +
      "restored_evidence_hash: (eHash !== null && hasEvidence) ? eHash : null" +
      "};" +
      "})()"
    );
    default: throw new Error("Unknown restricted browser action");
    }
  }
  const code = "(() => { if(String(location.href)!==" + JSON.stringify(expectedUrl) +
    ") throw new Error('Browser target changed'); return (" + expression() + "); })()";
  return {method:"Runtime.evaluate", params:{expression:code, returnByValue:true, awaitPromise:true}};
}
globalThis.OrchestraBrowserActions = Object.freeze({build});
if (typeof module !== "undefined" && module.exports) module.exports = globalThis.OrchestraBrowserActions;
})();
