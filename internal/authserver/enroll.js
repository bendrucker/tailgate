"use strict";
(() => {
  const status = document.getElementById("enroll-status");
  const button = document.getElementById("enroll");
  const code = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);

  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const post = async (fields) => {
    const response = await fetch("/enroll", { method: "POST", body: new URLSearchParams(fields) });
    if (response.ok) return response.status === 204 ? null : response.json();
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || "tailgate refused the enrollment (" + response.status + ").");
  };

  if (!code) {
    status.textContent = "This page needs the full enrollment link, including the part after #.";
    return;
  }
  button.disabled = false;

  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "Create a passkey for tailgate.";
    try {
      const { request, publicKey } = await post({ code });
      publicKey.challenge = decode(publicKey.challenge);
      publicKey.user.id = decode(publicKey.user.id);
      for (const c of publicKey.excludeCredentials || []) c.id = decode(c.id);
      const credential = await navigator.credentials.create({ publicKey });
      const r = credential.response;
      await post({
        code,
        request,
        credential: JSON.stringify({
          id: credential.id,
          rawId: encode(credential.rawId),
          type: credential.type,
          response: {
            clientDataJSON: encode(r.clientDataJSON),
            attestationObject: encode(r.attestationObject),
          },
        }),
      });
      status.textContent = "Passkey enrolled. Approving a client now asks for it.";
    } catch (err) {
      status.textContent = err.name === "NotAllowedError"
        ? "The passkey prompt was cancelled. Try again."
        : err.message;
      button.disabled = false;
    }
  });
})();
