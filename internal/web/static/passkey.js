// The only script in the portal: it moves WebAuthn data between the browser and
// the server, and runs the copy buttons. No third party code, no inline script.
"use strict";

const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function post(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "エラーが起きました。やり直してください");
  return data;
}

async function create({ publicKey }) {
  publicKey.challenge = bytes(publicKey.challenge);
  publicKey.user.id = bytes(publicKey.user.id);
  for (const c of publicKey.excludeCredentials || []) c.id = bytes(c.id);
  const c = await navigator.credentials.create({ publicKey });
  return {
    id: c.id, rawId: text(c.rawId), type: c.type,
    response: {
      clientDataJSON: text(c.response.clientDataJSON),
      attestationObject: text(c.response.attestationObject),
      transports: c.response.getTransports ? c.response.getTransports() : [],
    },
    clientExtensionResults: c.getClientExtensionResults(),
  };
}

async function get({ publicKey }) {
  publicKey.challenge = bytes(publicKey.challenge);
  for (const c of publicKey.allowCredentials || []) c.id = bytes(c.id);
  const c = await navigator.credentials.get({ publicKey });
  return {
    id: c.id, rawId: text(c.rawId), type: c.type,
    response: {
      clientDataJSON: text(c.response.clientDataJSON),
      authenticatorData: text(c.response.authenticatorData),
      signature: text(c.response.signature),
      userHandle: c.response.userHandle ? text(c.response.userHandle) : null,
    },
    clientExtensionResults: c.getClientExtensionResults(),
  };
}

for (const form of document.querySelectorAll("form[data-passkey]")) {
  const error = form.querySelector("[role=alert]");
  const button = form.querySelector("button");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    button.disabled = true;
    const input = Object.fromEntries(new FormData(form));
    const base = form.dataset.base;
    try {
      let done;
      if (form.dataset.passkey === "login") {
        if (form.dataset.step === "code") {
          delete form.dataset.step;
          done = await post("/login/finish", { code: input.code });
        } else {
          const options = await post("/login/begin", input);
          if (options.code) {
            form.dataset.step = "code";
            form.querySelector("[data-code]").hidden = false;
            form.querySelector("[name=code]").focus();
            return;
          }
          done = await post("/login/finish", { credential: await get(options) });
        }
      } else {
        const options = await post(base + "/begin", input);
        done = await post(base + "/finish", { label: input.label, credential: await create(options) });
      }
      location.assign(done.redirect);
    } catch (e) {
      error.textContent = e.name === "NotAllowedError" ? "パスキーの操作が中止されました。もう一度押してください"
        : e.name === "InvalidStateError" ? "この端末のパスキーは登録済みです" : e.message;
      error.hidden = false;
    } finally {
      button.disabled = false;
    }
  });
}

for (const button of document.querySelectorAll("button[data-copy]")) {
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(source.textContent);
      button.textContent = "コピーしました";
    } catch {
      getSelection().selectAllChildren(source);
    }
  });
}
