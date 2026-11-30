"use strict";

// UI strings and worker reports share a catalog. Protocol values, user input,
// file paths and VM names are kept in their original form by their callers.
const i18n = (() => {
  const argumentsRE = /%[dsqwmv]/g;
  const patterns = [];
  for (const [source, english] of Object.entries(englishMessages)) {
    const args = source.match(argumentsRE);
    if (!args) continue;
    const parts = source.split(argumentsRE);
    let expression = "^";
    for (let i = 0; i < parts.length; i++) {
      expression += parts[i].replace(/[.*+?^$()|[\]\\]/g, "\\$&");
      if (i < args.length) expression += args[i] === "%d" ? "(\\d+)" : "([\\s\\S]+?)";
    }
    patterns.push({regex: new RegExp(expression + "$"), english, args, specificity: parts.join("").length});
  }
  patterns.sort((a, b) => b.specificity - a.specificity);

  function translate(source, depth = 0) {
    if (document.documentElement.lang !== "en" || !source) return source;
    if (Object.hasOwn(englishMessages, source)) return englishMessages[source];
    if (depth > 5 || !/\p{Script=Han}/u.test(source)) return source;
    for (const {regex, english, args} of patterns) {
      const match = regex.exec(source);
      if (!match) continue;
      let i = 0;
      return english.replace(argumentsRE, () => {
        const type = args[i++], value = match[i];
        return ["%w", "%v", "%m"].includes(type) ? translate(value, depth + 1) : value;
      });
    }
    // Activity entries can join independent reports from multiple layers.
    for (const separator of ["\n", " · ", ": "]) {
      if (source.includes(separator)) return source.split(separator).map(s => translate(s, depth + 1)).join(separator);
    }
    return source;
  }

  // Keep the original message on its text node. Switching languages can then
  // update the existing view without losing edits, focus or an active session.
  const originals = new WeakMap(), attributes = new WeakMap();
  function renderText(node, source) {
    const key = source.trim();
    const value = source.replace(key, () => translate(key));
    if (node.data !== value) node.data = value;
  }
  function setText(node, source) {
    source = String(source ?? "");
    const text = node.firstChild;
    if (text?.nodeType === Node.TEXT_NODE && !text.nextSibling && originals.get(text) === source) return;
    const value = translate(source);
    if (node.textContent !== value) node.textContent = value;
    if (node.firstChild) originals.set(node.firstChild, source);
  }
  function setAttribute(node, name, source) {
    let saved = attributes.get(node);
    if (!saved) attributes.set(node, saved = new Map());
    saved.set(name, source);
    node.setAttribute(name, translate(source));
  }
  function visit(root, callback) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node = root;
    do { callback(node); } while ((node = walker.nextNode()));
  }
  function register(root) {
    visit(root, node => {
      if (node.nodeType === Node.TEXT_NODE) {
        if (Object.hasOwn(englishMessages, node.data.trim())) {
          originals.set(node, node.data);
          renderText(node, node.data);
        }
      } else {
        for (const key of ["title", "aria-label", "placeholder", "alt"]) {
          const value = node.getAttribute(key);
          if (value && Object.hasOwn(englishMessages, value)) setAttribute(node, key, value);
        }
      }
    });
    return root;
  }
  let preference = "system", hostLanguage = "";
  function apply(choice, host = hostLanguage) {
    preference = choice || "system";
    hostLanguage = host;
    const requested = preference === "system" ? host || navigator.language : preference;
    const lang = /^zh(?:[-_]|$)/i.test(requested) ? "zh-CN" : "en";
    if (document.documentElement.lang === lang) return;
    document.documentElement.lang = lang;
    visit(document.body, node => {
      if (originals.has(node)) renderText(node, originals.get(node));
      for (const [key, value] of attributes.get(node) || []) node.setAttribute(key, translate(value));
    });
  }
  register(document.body);
  apply("system");
  window.addEventListener("languagechange", () => apply(preference));
  return {apply, register, setText, setAttribute, translate};
})();
