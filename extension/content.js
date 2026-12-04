// AI Guard content script.
//
// 1. On paste: shows a banner if the pasted text contains personal data,
//    secrets or prompt-injection phrases (early heads-up, never blocks).
// 2. On send (Enter key or the send button): checks the whole message,
//    typed or pasted.
//    - High-severity finding: the send is paused. The user picks
//      "Send anyway" or "Edit message". The user always decides.
//    - Medium only (such as an email address): sends, and shows a banner.
//
// Nothing leaves the browser. The banner lists categories, never the values.

(function () {
  let banner = null;
  let lastComposer = null; // the chat input the user last typed in
  let allowedText = null; // the exact message the user chose to send anyway

  // Send buttons on the supported sites. Checked only when the composer holds
  // something worth flagging, so a wrong match costs at most a banner.
  const SEND_BUTTON_SELECTORS = [
    'button[data-testid="send-button"]', // ChatGPT
    'button[aria-label="Send message"]', // Claude, Gemini
    'button[aria-label="Send prompt"]',
    'button[aria-label="Send"]',
    'button[aria-label="Submit message"]' // Copilot (unverified: needs sign-in)
  ];

  // Fallback for sites whose labels we don't know: a submit button in the same
  // form as the chat input.
  function formSubmitButton(composer) {
    const form = composer && composer.closest && composer.closest("form");
    return form ? form.querySelector('button[type="submit"]') : null;
  }

  function isSendButton(btn) {
    if (!btn) return false;
    if (btn.matches(SEND_BUTTON_SELECTORS.join(","))) return true;
    return btn === formSubmitButton(findComposer());
  }

  // ---------- composer helpers ----------

  function isComposer(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.tagName === "TEXTAREA") return true;
    return el.isContentEditable === true;
  }

  // The outermost editable element, so innerText covers the whole message.
  function composerRoot(el) {
    let node = el;
    while (node && node.parentElement && node.parentElement.isContentEditable) {
      node = node.parentElement;
    }
    return node;
  }

  function findComposer() {
    if (lastComposer && lastComposer.isConnected) return lastComposer;
    const el = document.querySelector('textarea, [contenteditable="true"]');
    return el ? composerRoot(el) : null;
  }

  function composerText(el) {
    if (!el) return "";
    return el.tagName === "TEXTAREA" ? el.value : el.innerText || "";
  }

  // The send button closest to the chat input the user is in: search the
  // composer's parent, then its parent, and so on. This avoids clicking the
  // send button of a different chat box on the same page.
  function findSendButton() {
    const composer = findComposer();
    const wanted = SEND_BUTTON_SELECTORS.join(",") + ',button[type="submit"]';
    let node = composer ? composer.parentElement : null;
    while (node) {
      const found = [...node.querySelectorAll(wanted)].filter((b) => !b.disabled && isSendButton(b));
      if (found.length > 0) {
        // Send buttons sit after the chat box, so prefer the first one that
        // follows it; otherwise take the nearest one before it.
        const after = found.find(
          (b) => composer.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING
        );
        return after || found[found.length - 1];
      }
      node = node.parentElement;
    }
    return null;
  }

  // ---------- banner ----------

  function removeBanner() {
    if (banner) {
      banner.remove();
      banner = null;
    }
  }

  // mode: "paste" (heads-up), "hold" (send paused) or "warn" (sent, FYI)
  function showBanner(findings, mode) {
    removeBanner();
    banner = document.createElement("div");
    banner.className = "aiguard-banner" + (mode === "hold" ? " aiguard-hold" : "");
    banner.setAttribute("role", mode === "hold" ? "alertdialog" : "alert");

    const titles = {
      paste: "AI Guard found something to check before sending:",
      hold: "AI Guard paused this message. It contains:",
      warn: "AI Guard: this message contained:"
    };
    const title = document.createElement("strong");
    title.textContent = titles[mode];
    banner.appendChild(title);

    const list = document.createElement("ul");
    for (const f of findings) {
      const li = document.createElement("li");
      li.textContent = f.count > 1 ? `${f.label} (${f.count})` : f.label;
      list.appendChild(li);
    }
    banner.appendChild(list);

    const hint = document.createElement("p");
    const hints = {
      paste: "Remove personal data or check that you trust any instructions before you send.",
      hold: "Remove it, or send anyway if you meant to share it.",
      warn: "It was sent. Leave personal details out next time if the AI does not need them."
    };
    hint.textContent = hints[mode];
    banner.appendChild(hint);

    const buttons = document.createElement("div");
    buttons.className = "aiguard-buttons";
    if (mode === "hold") {
      buttons.appendChild(makeButton("Edit message", editMessage, true));
      buttons.appendChild(makeButton("Send anyway", sendAnyway, false));
    } else {
      buttons.appendChild(makeButton("Dismiss", removeBanner, true));
    }
    banner.appendChild(buttons);

    document.body.appendChild(banner);
    if (mode === "hold") banner.querySelector("button").focus();
  }

  function makeButton(label, onClick, primary) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    if (primary) b.className = "aiguard-primary";
    b.addEventListener("click", onClick);
    return b;
  }

  function editMessage() {
    removeBanner();
    const c = findComposer();
    if (c) c.focus();
  }

  function sendAnyway() {
    const c = findComposer();
    allowedText = composerText(c);
    removeBanner();
    const btn = findSendButton();
    if (btn) {
      btn.click(); // our click check sees allowedText and lets it through
    } else {
      // No send button found (site layout changed): let the next Enter through.
      if (c) c.focus();
      showNotice("Press Enter to send.");
    }
  }

  function showNotice(text) {
    removeBanner();
    banner = document.createElement("div");
    banner.className = "aiguard-banner";
    banner.setAttribute("role", "status");
    banner.textContent = text;
    document.body.appendChild(banner);
    setTimeout(() => banner && banner.textContent === text && removeBanner(), 4000);
  }

  // ---------- the send check ----------

  // Returns true if the send should be stopped.
  function checkBeforeSend() {
    const text = composerText(findComposer());
    const { action, findings } = sendDecision(text, allowedText);
    if (action === "hold") {
      showBanner(findings, "hold");
      return true;
    }
    allowedText = null; // one-time permission is used up (or not needed)
    if (action === "warn") {
      showBanner(findings, "warn");
    } else {
      removeBanner();
    }
    return false;
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  // Remember which chat input the user is in.
  window.addEventListener(
    "focusin",
    (event) => {
      if (isComposer(event.target)) lastComposer = composerRoot(event.target);
    },
    true
  );

  // Paste: early heads-up, never blocks.
  window.addEventListener(
    "paste",
    (event) => {
      const text = event.clipboardData ? event.clipboardData.getData("text") : "";
      const findings = scanText(text);
      if (findings.length > 0) showBanner(findings, "paste");
    },
    true
  );

  // Enter in the chat input. Registered on window in the capture phase, so it
  // runs before the site's own handlers and can stop the send.
  window.addEventListener(
    "keydown",
    (event) => {
      if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;
      if (!isComposer(event.target)) return;
      if (checkBeforeSend()) stop(event);
    },
    true
  );

  // Clicks on the send button.
  window.addEventListener(
    "click",
    (event) => {
      if (banner && banner.contains(event.target)) return;
      const btn = event.target.closest && event.target.closest("button");
      if (!isSendButton(btn)) return;
      if (checkBeforeSend()) stop(event);
    },
    true
  );

  // Escape closes the banner.
  window.addEventListener(
    "keydown",
    (event) => {
      if (banner && event.key === "Escape") editMessage();
    },
    true
  );
})();
