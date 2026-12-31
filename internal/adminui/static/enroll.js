"use strict";
(() => {
  const form = document.getElementById("enroll");
  const status = document.getElementById("enroll-status");
  const result = document.getElementById("enroll-link");
  const link = document.getElementById("enroll-url");

  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const post = async (path, body) => {
    const response = await fetch(path, { method: "POST", body: new URLSearchParams(body) });
    const answer = await response.json();
    if (!response.ok) throw new Error(answer.error);
    return answer;
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    result.hidden = true;
    status.textContent = "Confirm with your passkey.";
    try {
      const { request, publicKey } = await post("/enroll/begin", new FormData(form));
      publicKey.challenge = decode(publicKey.challenge);
      for (const c of publicKey.allowCredentials) c.id = decode(c.id);
      const credential = await navigator.credentials.get({ publicKey });
      const r = credential.response;
      const response = {
        clientDataJSON: encode(r.clientDataJSON),
        authenticatorData: encode(r.authenticatorData),
        signature: encode(r.signature),
      };
      if (r.userHandle) response.userHandle = encode(r.userHandle);
      const { url } = await post("/enroll/finish", {
        request,
        credential: JSON.stringify({ id: credential.id, rawId: encode(credential.rawId), type: credential.type, response }),
      });
      link.value = url;
      result.hidden = false;
      link.select();
      status.textContent = "";
    } catch (err) {
      status.textContent = err.message || String(err);
    } finally {
      button.disabled = false;
    }
  });
})();
