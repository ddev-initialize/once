// Secrets are encrypted and decrypted here, in the browser. The key lives only
// in the link's #fragment, which browsers never send to the server. The server
// gets ciphertext plus sha256(key), which lets it check a reveal but not decrypt.

const b64 = (bytes) => bytes.toBase64({ alphabet: "base64url", omitPadding: true });
const unb64 = (text) => Uint8Array.fromBase64(text, { alphabet: "base64url" });
const aes = (key, use) => crypto.subtle.importKey("raw", key, "AES-GCM", false, [use]);
const auth = async (key) => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", key)));
const linkKey = () => unb64(location.hash.slice(1));

// new: encrypt the rows, post only ciphertext; the key rides along in the action's #fragment
const create = document.querySelector("#create");
create?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const pairs = [...create.querySelectorAll(".pair")]
    .map((row) => [row.querySelector("input").value.trim(), row.querySelector("textarea").value])
    .filter(([key, value]) => key || value.trim());
  if (!pairs.length) return;

  const key = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(pairs));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aes(key, "encrypt"), plaintext));

  create.elements.data.value = b64(new Uint8Array([...iv, ...sealed]));
  create.elements.auth.value = await auth(key);
  create.action = "/#" + b64(key);
  create.submit();
});

// created: complete the link with the key, then drop it from this tab's URL
const link = document.querySelector(".link");
if (link) {
  link.value += location.hash;
  link.nextElementSibling.dataset.copy = link.value;
  history.replaceState(null, "", "/");
}

// peek: prove we hold the key, keep the #fragment on the response page
const reveal = document.querySelector("#reveal");
reveal?.addEventListener("submit", async (event) => {
  event.preventDefault();
  reveal.elements.auth.value = await auth(linkKey());
  reveal.action = location.href;
  reveal.submit();
});

// secret: decrypt and render rows from the <template>
const secret = document.querySelector("[data-secret]");
if (secret) {
  const data = unb64(secret.dataset.secret);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(0, 12) }, await aes(linkKey(), "decrypt"), data.slice(12));
  const row = document.querySelector("#row");
  for (const [key, value] of JSON.parse(new TextDecoder().decode(plaintext))) {
    const item = row.content.cloneNode(true);
    if (key) item.querySelector("dt").textContent = key;
    else item.querySelector("dt").remove();
    item.querySelector("dd").textContent = value;
    item.querySelector("button").dataset.copy = value;
    secret.append(item);
  }
}

// copy and download buttons
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy], [data-download]");
  if (!button) return;

  if ("copy" in button.dataset) {
    await navigator.clipboard.writeText(button.dataset.copy);
  } else {
    const rows = [...document.querySelectorAll(".secret > div")];
    const dict = Object.fromEntries(rows.map((row) => [
      row.querySelector("dt")?.textContent ?? "",
      row.querySelector("dd").textContent,
    ]));
    const blob = new Blob([JSON.stringify(dict, null, 2)], { type: "application/json" });
    const link = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(blob),
      download: "secret.json",
    });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href));
  }

  button.classList.add("done");
  setTimeout(() => button.classList.remove("done"), 2000);
});
