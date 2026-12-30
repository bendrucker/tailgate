"use strict";
(() => {
  const status = document.getElementById("signin-status");
  const button = document.getElementById("signin");
  const ceremony = JSON.parse(button.dataset.ceremony);

  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = "";
    try {
      const publicKey = ceremony.publicKey;
      publicKey.challenge = decode(publicKey.challenge);
      const credential = await navigator.credentials.get({ publicKey });
      publicKey.challenge = encode(publicKey.challenge);
      const r = credential.response;
      const response = await fetch("/signin", {
        method: "POST",
        body: new URLSearchParams({
          request: ceremony.request,
          credential: JSON.stringify({
            id: credential.id,
            rawId: encode(credential.rawId),
            type: credential.type,
            response: {
              clientDataJSON: encode(r.clientDataJSON),
              authenticatorData: encode(r.authenticatorData),
              signature: encode(r.signature),
              userHandle: r.userHandle ? encode(r.userHandle) : "",
            },
          }),
        }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.error || "tailgate refused the sign-in (" + response.status + ").");
      }
      location.replace(location.href);
    } catch (err) {
      status.textContent = err.name === "NotAllowedError"
        ? "The passkey prompt was cancelled. Reload the page to try again."
        : err.message + " Reload the page to try again.";
    }
  });
})();
