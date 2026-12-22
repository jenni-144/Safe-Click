/*
  SafeClick educational URL analyser.
  This project uses local heuristics only. It does not contact websites,
  check live threat-intelligence feeds, or guarantee that a URL is safe.
*/
const urlInput = document.getElementById("urlInput");
const checkButton = document.getElementById("checkButton");
const resultPanel = document.getElementById("analysisResult");
const errorBox = document.getElementById("errorBox");

const suspiciousTerms = [
  ["login", "The address contains a login-related term. Check that you reached the genuine service."],
  ["verify", "The address uses verification language. Scammers may use it to imitate account checks."],
  ["account", "The address contains an account-related term. Confirm the exact domain before entering credentials."],
  ["secure", "The word “secure” appears in the address. This word alone does not prove a site is trustworthy."],
  ["update", "The address refers to an update. Unexpected update links should be verified independently."],
  ["password", "The address contains a password-related term. Avoid entering credentials unless the domain is confirmed."],
  ["wallet", "The address refers to a wallet. Be especially cautious with financial or crypto-related requests."],
  ["prize", "Prize-related wording can be used in misleading promotions. Be wary of requests for fees or personal data."],
  ["claim", "Claim-related wording may create urgency. Verify unexpected rewards through an official channel."],
  ["urgent", "Urgency language can pressure visitors into acting before checking the source."]
];

function analyseUrl(raw) {
  let parsed;
  try {
    let candidate = raw.trim();
    if (!candidate) throw new Error("Enter a URL to analyse.");
    if (!/^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(candidate)) candidate = "https://" + candidate;
    parsed = new URL(candidate);
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP and HTTPS website URLs can be checked.");
    if (!parsed.hostname || !parsed.hostname.includes(".")) throw new Error("Enter a complete website address, such as example.com.");
    if (/\s/.test(candidate)) throw new Error("The URL cannot contain spaces.");
  } catch (err) {
    throw new Error(err.message || "That URL does not look valid. Please check it and try again.");
  }

  const host = parsed.hostname.toLowerCase();
  const full = (parsed.hostname + parsed.pathname + parsed.search).toLowerCase();
  const findings = [];
  let score = 0;
  const add = (title, detail, points) => {
    findings.push({title, detail});
    score += points;
  };

  if (parsed.protocol === "http:") add("Not using HTTPS", "This address uses HTTP, so the connection is not encrypted. HTTPS is preferable, but HTTPS alone does not prove a site is genuine.", 18);
  if (parsed.username || parsed.password) add("Credentials embedded in URL", "The address contains text before the @ symbol that may disguise the actual destination host.", 30);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("Uses an IP address", "The website is addressed by a numeric IP instead of a recognisable domain. This can be legitimate, but unexpected login links using IPs deserve caution.", 24);
  if (host.includes("xn--")) add("Internationalised domain encoding", "The domain contains punycode. Some look-alike domains use similar-looking characters to imitate familiar names.", 25);
  if (host.split(".").length >= 5) add("Many domain sections", "The hostname has several subdomain sections. Check which registered domain actually owns the site.", 12);
  if (host.length > 35) add("Unusually long hostname", "Long hostnames can make the real domain harder to recognise. Read the domain carefully.", 12);
  if (/@/.test(raw)) add("Contains an @ symbol", "An @ symbol can make text before it look like a trusted address while the browser opens the host after it.", 20);
  if (/[^\x00-\x7F]/.test(host)) add("Non-ASCII domain characters", "The domain contains non-ASCII characters. This can be valid, but look-alike characters may be used in impersonation.", 15);
  if ((host.match(/-/g) || []).length >= 3) add("Several hyphens in hostname", "Multiple hyphens can make a domain look cluttered or imitate a brand-style address. Verify the exact spelling.", 10);
  const matches = suspiciousTerms.filter(([term]) => full.includes(term));
  matches.slice(0, 4).forEach(([term, detail]) => add(`Contains “${term}”`, detail, 7));
  if (parsed.port && !["80", "443"].includes(parsed.port)) add("Unusual port number", `The address uses port ${parsed.port}. This may be valid for some services, but unexpected ports deserve extra checking.`, 12);
  if (parsed.search.length > 100) add("Long query string", "The address has a long set of query parameters. Avoid sharing links that contain personal tokens or private information.", 5);

  score = Math.min(100, score);
  let level, title, advice;
  if (score >= 50) {
    level = "high"; title = "Several warning signs found";
    advice = "Do not sign in, download files or share personal information through this link. Open the organisation's official app or type its known website address yourself.";
  } else if (score >= 20) {
    level = "medium"; title = "Some warning signs found";
    advice = "Pause and verify the exact domain using an independent, trusted source. Do not enter passwords, payment details or OTPs unless you are certain of the destination.";
  } else {
    level = "low"; title = "Few common warning signs found";
    advice = "The basic checks found few warning signs, but this does not establish that the website is safe. Verify the sender and domain before sharing information.";
  }
  return {parsed, score, level, title, advice, findings};
}

function renderReport(report) {
  const {parsed, score, level, title, advice, findings} = report;
  document.getElementById("resultTitle").textContent = title;
  document.getElementById("normalisedUrl").textContent = parsed.href;
  const badge = document.getElementById("riskBadge");
  badge.className = "risk-badge " + level;
  badge.textContent = level.toUpperCase() + " RISK INDICATOR";
  document.getElementById("riskScore").textContent = score;
  document.getElementById("scoreRing").style.setProperty("--score", score + "%");
  document.getElementById("scoreRing").style.background = `conic-gradient(${level === "high" ? "#d36d5e" : level === "medium" ? "#d5a34c" : "#58a67c"} ${score}%, #e6eee8 0)`;
  document.getElementById("findingCount").textContent = findings.length + (findings.length === 1 ? " signal" : " signals");
  const list = document.getElementById("findingList");
  list.innerHTML = "";
  if (!findings.length) {
    const empty = document.createElement("div");
    empty.className = "no-finding";
    empty.textContent = "No common warning signs from this demo's limited checks were detected. This is not a safety certification.";
    list.appendChild(empty);
  } else {
    findings.forEach(item => {
      const row = document.createElement("div");
      row.className = "finding";
      const icon = document.createElement("span");
      icon.className = "finding-icon";
      icon.textContent = "!";
      const copy = document.createElement("div");
      const heading = document.createElement("b");
      heading.textContent = item.title;
      const detail = document.createElement("p");
      detail.textContent = item.detail;
      copy.append(heading, detail);
      row.append(icon, copy);
      list.appendChild(row);
    });
  }
  document.getElementById("recommendationText").textContent = advice;
  resultPanel.hidden = false;
  resultPanel.scrollIntoView({behavior:"smooth", block:"nearest"});
}

function runCheck() {
  errorBox.hidden = true;
  try {
    renderReport(analyseUrl(urlInput.value));
  } catch (err) {
    errorBox.textContent = err.message;
    errorBox.hidden = false;
    resultPanel.hidden = true;
  }
}
checkButton.addEventListener("click", runCheck);
urlInput.addEventListener("keydown", event => { if (event.key === "Enter") runCheck(); });
document.querySelectorAll("[data-url]").forEach(button => {
  button.addEventListener("click", () => {
    urlInput.value = button.dataset.url;
    runCheck();
  });
});
