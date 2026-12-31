"use strict";
(() => {
  const form = document.getElementById("register");
  const status = document.getElementById("register-status");
  const base = "/users/" + encodeURIComponent(form.dataset.subject) + "/passkeys";

  const decode = (s) =>
    Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const encode = (buf) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const post = async (path, body) => {
    const response = await fetch(path, { method: "POST", body: new URLSearchParams(body) });
    if (response.status === 204) return {};
    const answer = await response.json();
    if (!response.ok) throw new Error(answer.error);
    return answer;
  };

  const credential = (c, response) =>
    JSON.stringify({ id: c.id, rawId: encode(c.rawId), type: c.type, response });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      status.textContent = "Confirm with your own passkey.";
      const signIn = await post(base + "/sign-in", {});
      signIn.publicKey.challenge = decode(signIn.publicKey.challenge);
      for (const c of signIn.publicKey.allowCredentials) c.id = decode(c.id);
      const mine = await navigator.credentials.get({ publicKey: signIn.publicKey });
      const signed = {
        clientDataJSON: encode(mine.response.clientDataJSON),
        authenticatorData: encode(mine.response.authenticatorData),
        signature: encode(mine.response.signature),
      };
      if (mine.response.userHandle) signed.userHandle = encode(mine.response.userHandle);

      const create = await post(base + "/create", {
        request: signIn.request,
        credential: credential(mine, signed),
        replace: form.elements.replace.checked ? "on" : "",
      });
      status.textContent = "Now create their passkey.";
      const options = create.publicKey;
      options.challenge = decode(options.challenge);
      options.user.id = decode(options.user.id);
      for (const c of options.excludeCredentials || []) c.id = decode(c.id);
      const theirs = await navigator.credentials.create({ publicKey: options });
      const created = {
        clientDataJSON: encode(theirs.response.clientDataJSON),
        attestationObject: encode(theirs.response.attestationObject),
      };
      if (theirs.response.getTransports) created.transports = theirs.response.getTransports();
      await post(base, { request: create.request, credential: credential(theirs, created) });
      location.reload();
    } catch (err) {
      status.textContent = err.message || String(err);
      button.disabled = false;
    }
  });
})();
