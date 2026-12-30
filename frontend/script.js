const $ = (id) => document.getElementById(id);
const level = (s) => (s >= 60 ? "high" : s >= 30 ? "mid" : "low");

// textContent only: scanned URLs are untrusted input.
function row(left, right, cls) {
  const li = document.createElement("li");
  for (const [text, c] of [[left, ""], [right, cls]]) {
    const span = document.createElement("span");
    span.textContent = text;
    span.className = c || "";
    li.append(span);
  }
  return li;
}

function show(data) {
  const { scheme, subdomain, domain, path } = data.parts;
  const mark = document.createElement("mark");
  mark.textContent = domain;
  $("anatomy").replaceChildren(
    (scheme ? scheme + "://" : "") + (subdomain ? subdomain + "." : ""), mark, path);
  $("verdict").textContent = data.verdict;
  $("score").textContent = `${data.score}/100`;
  $("verdict").parentElement.className = level(data.score);
  $("meter").value = data.score;
  $("reasons").replaceChildren(...(data.reasons.length
    ? data.reasons.map((r) => row(r.text, "+" + r.points))
    : [row("No warning signs found by the rules. This does not prove the site is safe.", "")]));
  $("ml").textContent = data.ml_probability === null
    ? "Rule-based result. No machine learning model is loaded."
    : `Model estimate of phishing: ${data.ml_probability}%`;
  $("result").hidden = false;
}

async function loadHistory() {
  const res = await fetch("/api/history");
  const items = await res.json();
  $("history").replaceChildren(...(items.length
    ? items.map((i) => row(i.url, `${i.verdict} (${i.score})`, level(i.score)))
    : [row("Links you check will appear here.", "")]));
}

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = e.target.querySelector("button");
  button.disabled = true;
  $("error").textContent = "";
  $("result").hidden = true;
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("url").value }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Enter a web address between 4 and 2048 characters.");
    show(data);
    await loadHistory();
  } catch (err) {
    $("error").textContent = err.message;
  } finally {
    button.disabled = false;
  }
});

loadHistory().catch(() => ($("error").textContent = "Cannot reach the server. Start the backend first."));
