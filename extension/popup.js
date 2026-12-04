// Popup logic. Every check runs only after a click.

function setText(el, text, cls) {
  el.textContent = text;
  el.className = cls || "";
}

document.getElementById("pwBtn").addEventListener("click", async () => {
  const out = document.getElementById("pwResult");
  const pw = document.getElementById("pw").value;
  if (!pw) return setText(out, "Enter a password first.", "note");
  setText(out, "Checking...", "note");
  try {
    const { breached, count } = await checkPasswordBreached(pw);
    document.getElementById("pw").value = "";
    if (breached) {
      setText(out, `This password appeared in breaches ${count.toLocaleString()} times. Change it everywhere you use it.`, "bad");
    } else {
      setText(out, "Not found in the known breach data.", "ok");
    }
  } catch (err) {
    setText(out, err.message, "bad");
  }
});

document.getElementById("emailBtn").addEventListener("click", async () => {
  const out = document.getElementById("emailResult");
  const email = document.getElementById("email").value.trim();
  const apiKey = document.getElementById("apiKey").value.trim();
  const consent = document.getElementById("consent").checked;

  if (!consent) return setText(out, "Tick the consent box first.", "bad");
  if (!email.includes("@")) return setText(out, "Enter a valid email address.", "bad");

  setText(out, "Checking...", "note");
  try {
    const names = await checkEmailBreaches(email, apiKey);
    if (names.length === 0) {
      setText(out, "No known breaches found for this address.", "ok");
      return;
    }
    out.className = "bad";
    out.innerHTML = "";
    const heading = document.createElement("div");
    heading.textContent = `Found in ${names.length} known breach(es):`;
    const list = document.createElement("ul");
    for (const name of names) {
      const li = document.createElement("li");
      li.textContent = name;
      list.appendChild(li);
    }
    out.appendChild(heading);
    out.appendChild(list);
    const advice = document.createElement("p");
    advice.className = "note";
    advice.textContent = "Change the password on those services and turn on two-factor authentication.";
    out.appendChild(advice);
  } catch (err) {
    setText(out, err.message, "bad");
  } finally {
    document.getElementById("email").value = "";
    document.getElementById("apiKey").value = "";
    document.getElementById("consent").checked = false;
  }
});
