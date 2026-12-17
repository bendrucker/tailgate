"use strict";
(() => {
  const form = document.getElementById("consent");
  const status = document.getElementById("passkey-status");
  const { enroll, publicKey } = JSON.parse(form.dataset.ceremony);

  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  publicKey.challenge = decode(publicKey.challenge);
  if (publicKey.user) publicKey.user.id = decode(publicKey.user.id);
  for (const list of [publicKey.excludeCredentials, publicKey.allowCredentials]) {
    for (const c of list || []) c.id = decode(c.id);
  }

  const answer = (credential) => {
    const r = credential.response;
    const response = { clientDataJSON: encode(r.clientDataJSON) };
    if (enroll) {
      response.attestationObject = encode(r.attestationObject);
      if (r.getTransports) response.transports = r.getTransports();
    } else {
      response.authenticatorData = encode(r.authenticatorData);
      response.signature = encode(r.signature);
      if (r.userHandle) response.userHandle = encode(r.userHandle);
    }
    return JSON.stringify({
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: credential.getClientExtensionResults(),
      response,
    });
  };

  // A ceremony the browser refuses never reaches the server, so the page
  // reports it for tailgate's log. The report is best effort.
  const report = (err) =>
    fetch("/authorize/passkey-failure", {
      method: "POST",
      body: new URLSearchParams({
        request: form.elements.request.value,
        name: String(err?.name ?? ""),
        message: String(err?.message ?? err),
      }),
      keepalive: true,
    }).catch(() => {});

  form.addEventListener("submit", async (event) => {
    if (event.submitter?.value !== "approve") return;
    event.preventDefault();
    form.querySelectorAll("button").forEach((b) => (b.disabled = true));
    status.textContent = enroll ? "Create a passkey for tailgate to approve." : "Confirm with your passkey to approve.";
    try {
      const credential = enroll
        ? await navigator.credentials.create({ publicKey })
        : await navigator.credentials.get({ publicKey });
      form.elements.credential.value = answer(credential);
      const decision = document.createElement("input");
      decision.type = "hidden";
      decision.name = "decision";
      decision.value = "approve";
      form.append(decision);
      form.submit();
    } catch (err) {
      status.textContent = "The passkey check did not complete (" + err.name + "). Approve again to retry.";
      form.querySelectorAll("button").forEach((b) => (b.disabled = false));
      report(err);
    }
  });
})();
