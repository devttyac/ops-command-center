import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const STATIC_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../hub/static");
const THEME_INIT_SRC = fs.readFileSync(path.join(STATIC_DIR, "theme-init.js"), "utf8");
const APP_JS_SRC = fs.readFileSync(path.join(STATIC_DIR, "app.js"), "utf8");

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) set.add(c); else set.delete(c);
      return !!force;
    },
    toString: () => [...set].join(" "),
  };
}

function makeEl(tag, attrs = {}, classNames = []) {
  const listeners = new Map();
  const children = [];
  const node = {
    tagName: tag.toUpperCase(),
    attrs: { ...attrs },
    dataset: {},
    children,
    parentNode: null,
    classList: makeClassList(classNames),
    className: classNames.join(" "),
    textContent: "",
    value: attrs.value || "",
    disabled: false,
    open: false,
    isConnected: true,
    scrollTop: 0,
    focused: false,
    get firstChild() { return children[0] || null; },
    appendChild(child) { child.parentNode = node; children.push(child); return child; },
    removeChild(child) {
      const idx = children.indexOf(child);
      if (idx !== -1) { children.splice(idx, 1); child.parentNode = null; }
      return child;
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(node.attrs, k) ? node.attrs[k] : null; },
    setAttribute(k, v) { node.attrs[k] = String(v); if (k === "open") node.open = true; },
    removeAttribute(k) { delete node.attrs[k]; if (k === "open") node.open = false; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(node.attrs, k); },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, ev = {}) {
      const event = {
        type,
        target: ev.target || node,
        submitter: ev.submitter || null,
        key: ev.key || "",
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopPropagation() {},
        ...ev,
      };
      for (const fn of listeners.get(type) || []) fn(event);
      return event;
    },
    contains(other) {
      if (other === node) return true;
      for (const ch of children) {
        if (ch.contains && ch.contains(other)) return true;
      }
      return false;
    },
    focus() { node.focused = true; if (node._doc) node._doc.activeElement = node; },
    showModal() { node.open = true; node._calls?.push("showModal"); },
    close() { node.open = false; node.dispatch("close"); },
    requestSubmit() { node._requests = (node._requests || 0) + 1; node.dispatch("submit"); },
    submit() { node._submits = (node._submits || 0) + 1; },
    scrollIntoView(opts) { node._scrollOpts = opts; },
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
  };
  return node;
}

function makeStorage(initial = {}, throwOnAccess = false) {
  const map = new Map(Object.entries(initial));
  return {
    getItem(k) { if (throwOnAccess) throw new Error("blocked"); return map.has(k) ? map.get(k) : null; },
    setItem(k, v) { if (throwOnAccess) throw new Error("blocked"); map.set(k, String(v)); },
  };
}

test("theme-init.js applies saved theme, prefers-color-scheme fallback, and survives storage errors", () => {
  for (const [saved, prefersDark, throwStorage, expected] of [
    ["dark", false, false, "dark"],
    ["light", true, false, "light"],
    [null, true, false, "dark"],
    [null, false, false, "light"],
    [null, true, true, "dark"],
  ]) {
    const docEl = makeEl("html");
    const sandbox = {
      document: { documentElement: docEl },
      localStorage: makeStorage(saved ? { occ_theme: saved } : {}, throwStorage),
      window: { matchMedia: () => ({ matches: prefersDark }) },
    };
    vm.runInNewContext(THEME_INIT_SRC, sandbox);
    assert.equal(docEl.getAttribute("data-theme"), expected);
  }
});

test("app.js covers view toggle, nav-menu Escape focus, reader modal, confirm/double-submit, calendar a11y, and copy", async () => {
  const docListeners = new Map();
  const winListeners = new Map();
  const docEl = makeEl("html", { "data-theme": "dark" });
  const ids = new Map();
  const doc = {
    documentElement: docEl,
    activeElement: null,
    createElement: (tag) => Object.assign(makeEl(tag), { _doc: doc }),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatch(type, ev = {}) {
      const event = {
        type,
        key: ev.key || "",
        target: ev.target || null,
        submitter: ev.submitter || null,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        ...ev,
      };
      for (const fn of docListeners.get(type) || []) fn(event);
      return event;
    },
    getElementById: (id) => ids.get(id) || null,
    querySelector: () => null,
    querySelectorAll: () => [],
  };

  // Elements
  const viewCardsBtn = makeEl("button", { "data-view-btn": "cards" }, ["view-btn"]);
  const viewListBtn = makeEl("button", { "data-view-btn": "list" }, ["view-btn"]);
  const viewContainer = makeEl("div", {}, ["cards-3"]);

  const navMenu = makeEl("details", { open: "" }, ["nav-menu"]);
  const navSummary = makeEl("summary", {}, ["nav-menu-trigger"]);
  const navLink = makeEl("a", {}, ["nav-menu-item"]);
  navSummary._doc = doc;
  navLink._doc = doc;
  navMenu.appendChild(navSummary);
  navMenu.appendChild(navLink);
  navMenu.querySelector = (s) => (s === "summary" ? navSummary : null);

  const readerDialog = makeEl("dialog", { id: "reader-dialog" });
  readerDialog._calls = [];
  const readerPill = makeEl("span", { id: "reader-pill" });
  const readerBody = makeEl("div", { id: "reader-body" });
  Object.defineProperty(readerBody, "scrollTop", {
    set() { readerDialog._calls.push("scrollTop"); },
    get() { return 0; },
  });
  const openBtn = makeEl("button", { "data-open-reader": "" });
  openBtn._doc = doc;
  const readerCard = makeEl("article", {
    "data-reader-title": "Demo",
    "data-reader-pill": "Work",
    "data-reader-pill-cls": "evil-injected-class",
  });
  readerCard.appendChild(openBtn);
  readerCard.querySelector = (s) => (s === "[data-open-reader]" ? openBtn : null);

  const confirmDialog = makeEl("dialog", { id: "confirm-dialog" });
  confirmDialog._calls = [];
  const confirmTitle = makeEl("h2", { id: "confirm-title" });
  const confirmMessage = makeEl("p", { id: "confirm-message" });
  const confirmAccept = makeEl("button", { id: "confirm-accept" });

  const dateField = makeEl("div", {}, ["date-field"]);
  const dateInput = makeEl("input", { "data-date-input": "" });
  const dateTrigger = makeEl("button", { "data-date-trigger": "" });
  const datePopover = makeEl("div", { "data-date-popover": "" }, ["hidden"]);
  dateInput._doc = doc;
  dateTrigger._doc = doc;
  dateField.appendChild(dateInput);
  dateField.appendChild(dateTrigger);
  dateField.appendChild(datePopover);
  dateField.querySelector = (s) => {
    if (s === "[data-date-input]") return dateInput;
    if (s === "[data-date-trigger]") return dateTrigger;
    if (s === "[data-date-popover]") return datePopover;
    return null;
  };

  const secretEl = makeEl("div", { id: "issued-key-val" });
  secretEl.textContent = "sk-demo-one-time";
  const copyBtn = makeEl("button", { "data-copy-target": "issued-key-val" });
  copyBtn.textContent = "Copy Key";

  const recoveryGrid = makeEl("div", { id: "setup-recovery-grid" });
  const p1 = makeEl("div", {}, ["code-pill"]); p1.textContent = "AAAA-BBBB";
  const p2 = makeEl("div", {}, ["code-pill"]); p2.textContent = "CCCC-DDDD";
  recoveryGrid.querySelectorAll = (s) => (s === ".code-pill" ? [p1, p2] : []);
  const copyAllBtn = makeEl("button", { "data-copy-join": "setup-recovery-grid" });
  copyAllBtn.textContent = "Copy All Codes";

  const submitBtn = makeEl("button", { type: "submit", "data-loading-label": "Saving…" });
  submitBtn.textContent = "Save";
  const normalForm = makeEl("form", { method: "post" });
  normalForm.querySelector = () => submitBtn;
  normalForm.querySelectorAll = () => [submitBtn];

  const confirmBtn = makeEl("button", { type: "submit" });
  confirmBtn._doc = doc;
  const confirmForm = makeEl("form", {
    method: "post",
    "data-confirm-title": "Revoke Host",
    "data-confirm-message": "Stop accepting snapshots?",
  });
  confirmForm.querySelector = () => confirmBtn;
  confirmForm.querySelectorAll = () => [confirmBtn];
  confirmForm.addEventListener("submit", (ev) => doc.dispatch("submit", { ...ev, target: confirmForm, submitter: confirmBtn }));

  const recWrap = makeEl("label", { "data-recurrence-interval-wrap": "" }, ["hidden"]);
  const recForm = makeEl("form", { method: "post" });
  recForm.querySelector = (s) => (s === "[data-recurrence-interval-wrap]" ? recWrap : null);
  const recSelect = makeEl("select", { "data-recurrence-select": "", value: "" });
  recSelect.closest = (s) => (s === "form" ? recForm : null);

  ids.set("reader-dialog", readerDialog);
  ids.set("reader-pill", readerPill);
  ids.set("reader-body", readerBody);
  ids.set("confirm-dialog", confirmDialog);
  ids.set("confirm-title", confirmTitle);
  ids.set("confirm-message", confirmMessage);
  ids.set("confirm-accept", confirmAccept);
  ids.set("issued-key-val", secretEl);
  ids.set("setup-recovery-grid", recoveryGrid);

  doc.querySelectorAll = (sel) => {
    if (sel === "[data-view-btn]") return [viewCardsBtn, viewListBtn];
    if (sel === "[data-view-container]") return [viewContainer];
    if (sel === "details.nav-menu") return [navMenu];
    if (sel === "[data-reader-card]") return [readerCard];
    if (sel === ".date-field") return [dateField];
    if (sel === "[data-copy-target], [data-copy-join]") return [copyBtn, copyAllBtn];
    if (sel === "form[data-submitting='1'], form[data-confirmed='1']") return [normalForm];
    if (sel === "[data-recurrence-select]") return [recSelect];
    return [];
  };

  const clipboardWrites = [];
  const timeouts = [];
  const storage = makeStorage({ occ_theme: "dark" });
  const win = {
    matchMedia: () => ({ matches: true }),
    getSelection: () => "",
    setTimeout: (fn) => { timeouts.push(fn); return timeouts.length; },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    dispatch(type) { for (const fn of winListeners.get(type) || []) fn(); },
  };
  const sandbox = {
    document: doc,
    window: win,
    localStorage: storage,
    navigator: { clipboard: { writeText: (t) => { clipboardWrites.push(t); return Promise.resolve(); } } },
    HTMLDialogElement: function HTMLDialogElement() {},
  };
  sandbox.HTMLDialogElement.prototype.closedBy = "any";

  vm.runInNewContext(APP_JS_SRC, sandbox);
  doc.dispatch("DOMContentLoaded");

  // 1. Cards | List toggle persists
  viewListBtn.dispatch("click");
  assert.equal(viewContainer.classList.contains("view-list"), true);
  assert.equal(storage.getItem("cc_view_mode"), "list");
  assert.equal(viewListBtn.getAttribute("aria-pressed"), "true");

  // 2. Nav menu Escape closes and restores focus to <summary>
  navLink.focus();
  doc.dispatch("keydown", { key: "Escape" });
  assert.equal(navMenu.hasAttribute("open"), false);
  assert.equal(doc.activeElement, navSummary);

  // 3. Reader modal: allowlist strips unknown pill class, showModal() before scrollTop = 0, focus restored on close
  openBtn.dispatch("click");
  assert.equal(readerPill.className, "pill");
  assert.deepEqual(readerDialog._calls, ["showModal", "scrollTop"]);
  readerDialog.close();
  assert.equal(doc.activeElement, openBtn);

  // 4. Calendar: ArrowDown opens, prev/next month preserves focus, Escape restores focus to trigger, ignored when dialog open
  dateInput.dispatch("keydown", { key: "ArrowDown" });
  assert.equal(datePopover.classList.contains("hidden"), false);
  const firstHead = datePopover.children[0];
  const nextBtn1 = firstHead.children[2];
  nextBtn1.dispatch("click");
  const rebuiltNext = datePopover.children[0].children[2];
  assert.equal(doc.activeElement, rebuiltNext);
  const rebuiltPrev = datePopover.children[0].children[0];
  rebuiltPrev.dispatch("click");
  assert.equal(doc.activeElement, datePopover.children[0].children[0]);
  readerDialog.open = true;
  doc.dispatch("keydown", { key: "Escape" });
  assert.equal(datePopover.classList.contains("hidden"), false);
  readerDialog.open = false;
  doc.dispatch("keydown", { key: "Escape" });
  assert.equal(datePopover.classList.contains("hidden"), true);
  assert.equal(doc.activeElement, dateTrigger);

  // 5. Copy buttons write single value and joined recovery codes; timeout restores labels
  copyBtn.dispatch("click");
  copyAllBtn.dispatch("click");
  await Promise.resolve();
  assert.deepEqual(clipboardWrites, ["sk-demo-one-time", "AAAA-BBBB\nCCCC-DDDD"]);
  assert.equal(copyBtn.textContent, "Copied");
  assert.equal(copyAllBtn.textContent, "Copied");
  while (timeouts.length) timeouts.shift()();
  assert.equal(copyBtn.textContent, "Copy Key");
  assert.equal(copyAllBtn.textContent, "Copy All Codes");

  // 6. Double-submit guard disables button after tick + loading label + pageshow reset re-enables
  const ev1 = doc.dispatch("submit", { target: normalForm, submitter: submitBtn });
  assert.equal(ev1.defaultPrevented, false);
  assert.equal(submitBtn.textContent, "Saving…");
  assert.equal(normalForm.getAttribute("aria-busy"), "true");
  while (timeouts.length) timeouts.shift()();
  assert.equal(submitBtn.disabled, true);
  const ev2 = doc.dispatch("submit", { target: normalForm, submitter: submitBtn });
  assert.equal(ev2.defaultPrevented, true);
  win.dispatch("pageshow");
  assert.equal(submitBtn.textContent, "Save");
  assert.equal(submitBtn.disabled, false);
  assert.equal(normalForm.dataset.submitting, undefined);

  // 7. Confirmation dialog cancel restores focus; accept submits once
  const cEv = doc.dispatch("submit", { target: confirmForm, submitter: confirmBtn });
  assert.equal(cEv.defaultPrevented, true);
  assert.equal(confirmDialog.open, true);
  assert.equal(confirmMessage.textContent, "Stop accepting snapshots?");
  confirmDialog.close();
  assert.equal(doc.activeElement, confirmBtn);
  doc.dispatch("submit", { target: confirmForm, submitter: confirmBtn });
  confirmAccept.dispatch("click");
  assert.equal(confirmForm._requests, 1);
  assert.equal(confirmForm.dataset.submitting, "1");

  // 8. Recurrence select toggles custom days interval visibility
  assert.equal(recWrap.classList.contains("hidden"), true);
  recSelect.value = "custom_days";
  recSelect.dispatch("change");
  assert.equal(recWrap.classList.contains("hidden"), false);
  recSelect.value = "weekly";
  recSelect.dispatch("change");
  assert.equal(recWrap.classList.contains("hidden"), true);
});
