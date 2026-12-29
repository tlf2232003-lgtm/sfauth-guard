(function () {
  "use strict";

  const STATE = {
    isPro: (typeof window !== "undefined" && !!window.SFAUTH_CONFIG && window.SFAUTH_CONFIG.offlinePro === true),
    auditResult: null,
    ipResult: null
  };

  const SAMPLE_CSV = [
    "Username,Login Time,Source IP,Login Type,Status,Application,API Type,API Version,Login Subtype",
    "etl.sync@example.invalid,2026-12-20 08:12:00,198.51.100.14,Remote Access 2.0,Success,Legacy ERP Connector,REST,62.0,OAuth Username-Password",
    "mobile.rep@example.invalid,2026-12-22 14:40:00,203.0.113.22,Remote Access 2.0,OAuth Username-Password Flow Disabled,Field Sales Mobile App,REST,61.0,OAuth Username-Password",
    "billing.job@example.invalid,2026-12-24 02:00:00,198.51.100.40,Other Apex API,Success,Nightly Billing SOAP Sync,SOAP Partner,58.0,None",
    "data.loader@example.invalid,2026-12-25 11:05:00,203.0.113.88,Other Apex API,TOKEN_REQUIRED,Legacy Data Loader Script,SOAP Enterprise,54.0,None",
    "modern.svc@example.invalid,2026-12-26 09:15:00,198.51.100.99,Remote Access 2.0,Success,Modern Integration Hub,REST,65.0,OAuth Client Credentials"
  ].join("\n");

  const SAMPLE_IP_RANGES = [
    "0.0.0.0 - 255.255.255.255",
    "10.0.0.0/7",
    "198.51.100.0 - 198.51.100.255",
    "2001:db8::/28",
    "2001:db8:1234::/32"
  ].join("\n");

  function parseCsvLine(line) {
    const out = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = !inQuotes;
      } else if (ch === "," && !inQuotes) {
        out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  }

  function auditLoginHistoryCsv(csvText) {
    const lines = (csvText || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 2) {
      return { totalRows: 0, oauthPwRows: 0, soapRows: 0, safeRows: 0, apps: [], warnings: ["No data rows found in CSV."] };
    }
    const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ""));
    const idx = (names) => {
      for (const n of names) {
        const pos = headers.indexOf(n);
        if (pos !== -1) return pos;
      }
      return -1;
    };

    const iUser = idx(["username", "user"]);
    const iTime = idx(["logintime", "time"]);
    const iIp = idx(["sourceip", "ip"]);
    const iType = idx(["logintype", "type"]);
    const iStatus = idx(["status"]);
    const iApp = idx(["application", "app"]);
    const iApiType = idx(["apitype"]);
    const iApiVer = idx(["apiversion"]);
    const iSub = idx(["loginsubtype", "subtype"]);

    const appMap = new Map();
    let totalRows = 0;
    let oauthPwRows = 0;
    let soapRows = 0;
    let safeRows = 0;

    for (let r = 1; r < lines.length; r++) {
      const cols = parseCsvLine(lines[r]);
      if (cols.length < 3) continue;
      totalRows++;

      const user = iUser >= 0 ? (cols[iUser] || "") : "";
      const time = iTime >= 0 ? (cols[iTime] || "") : "";
      const ip = iIp >= 0 ? (cols[iIp] || "") : "";
      const lType = iType >= 0 ? (cols[iType] || "") : "";
      const status = iStatus >= 0 ? (cols[iStatus] || "") : "";
      const app = (iApp >= 0 && cols[iApp]) ? cols[iApp] : "(Unnamed Application)";
      const apiType = iApiType >= 0 ? (cols[iApiType] || "") : "";
      const apiVerStr = iApiVer >= 0 ? (cols[iApiVer] || "") : "";
      const apiVer = parseFloat(apiVerStr) || 0;
      const sub = iSub >= 0 ? (cols[iSub] || "") : "";

      const isOauthPw =
        sub.toLowerCase().includes("username-password") ||
        lType.toLowerCase().includes("username-password") ||
        status.toLowerCase().includes("oauth username-password flow disabled");

      const isSoap =
        !isOauthPw && (
          apiType.toLowerCase().includes("soap") ||
          lType.toLowerCase().includes("soap") ||
          (lType.toLowerCase().includes("other apex api") && (apiVer === 0 || (apiVer >= 31 && apiVer <= 64)))
        );

      let category = "MODERN";
      let severity = "ok";
      let deadline = "No immediate deprecation match";
      let recommendation = "Keep monitoring; verify OAuth scope least privilege.";

      if (isOauthPw) {
        oauthPwRows++;
        category = "OAUTH_USERNAME_PASSWORD";
        severity = "danger";
        deadline = "Feb 20, 2027 (No Opt-Out)";
        recommendation = "Migrate interactive apps to OAuth 2.0 Web Server Flow + PKCE; migrate server-to-server jobs to JWT Bearer or Client Credentials.";
      } else if (isSoap) {
        soapRows++;
        category = "SOAP_LOGIN";
        severity = "warn";
        deadline = "Jan 31, 2027 (Prod IP/Token Rule) & Summer '27 (API 31.0-64.0 Removal)";
        recommendation = "Enforce security token or mTLS if IP range > IPv4 /8 or IPv6 /29 before Jan 31, 2027; migrate off SOAP login() before Summer '27 (API 65.0+ already removed it).";
      } else {
        safeRows++;
      }

      const key = app + "||" + category;
      if (!appMap.has(key)) {
        appMap.set(key, {
          application: app,
          category,
          severity,
          deadline,
          recommendation,
          count: 0,
          users: new Set(),
          ips: new Set(),
          apiVersions: new Set(),
          sawTokenRequired: false,
          sawFlowDisabled: false,
          lastSeen: time
        });
      }
      const entry = appMap.get(key);
      entry.count++;
      if (user) entry.users.add(user);
      if (ip) entry.ips.add(ip);
      if (apiVerStr) entry.apiVersions.add(apiVerStr);
      if (status.toUpperCase().includes("TOKEN_REQUIRED")) entry.sawTokenRequired = true;
      if (status.toLowerCase().includes("oauth username-password flow disabled")) entry.sawFlowDisabled = true;
      if (time && time > entry.lastSeen) entry.lastSeen = time;
    }

    const apps = Array.from(appMap.values()).map((a) => ({
      application: a.application,
      category: a.category,
      severity: a.severity,
      deadline: a.deadline,
      recommendation: a.recommendation,
      count: a.count,
      uniqueUsers: a.users.size,
      uniqueIps: a.ips.size,
      apiVersions: Array.from(a.apiVersions).join(", ") || "—",
      sawTokenRequired: a.sawTokenRequired,
      sawFlowDisabled: a.sawFlowDisabled,
      lastSeen: a.lastSeen || "—"
    })).sort((a, b) => {
      const rank = { danger: 0, warn: 1, ok: 2 };
      return rank[a.severity] - rank[b.severity] || b.count - a.count;
    });

    const warnings = [];
    if (soapRows === 0) {
      warnings.push("Zero SOAP login() rows detected in this CSV: per Salesforce's Jan 31, 2027 one-time inactivity check, orgs with no SOAP login() activity in the past 6 months will have SOAP login() disabled. Remember Login History only retains ~6 months, so annual/infrequent scripts may be invisible here.");
    } else {
      warnings.push("Reminder: Salesforce Login History only retains ~6 months of records. Annual or infrequent integrations using SOAP login() or OAuth username-password flow may not appear in this CSV.");
    }

    return { totalRows, oauthPwRows, soapRows, safeRows, apps, warnings };
  }

  function ipv4ToInt(ip) {
    const parts = ip.trim().split(".");
    if (parts.length !== 4) return null;
    let num = 0;
    for (const p of parts) {
      if (!/^\d+$/.test(p)) return null;
      const n = Number(p);
      if (n < 0 || n > 255) return null;
      num = (num * 256) + n;
    }
    return num;
  }

  function checkIpRanges(text) {
    const lines = (text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const MAX_IPV4_COUNT = 16777216; // IPv4 /8 = 2^24 addresses
    const results = [];

    for (const raw of lines) {
      if (raw.includes("/")) {
        const [addr, prefStr] = raw.split("/").map((s) => s.trim());
        const pref = Number(prefStr);
        if (addr.includes(":")) {
          const tooBroad = !isNaN(pref) && pref < 29;
          results.push({
            raw,
            family: "IPv6",
            tooBroad,
            reason: tooBroad ? `CIDR /${pref} is broader than IPv6 /29 — triggers TOKEN_REQUIRED on SOAP login() unless security token or mTLS is used.` : `CIDR /${pref} is within IPv6 /29 limit.`
          });
        } else if (ipv4ToInt(addr) !== null) {
          const tooBroad = !isNaN(pref) && pref < 8;
          results.push({
            raw,
            family: "IPv4",
            tooBroad,
            reason: tooBroad ? `CIDR /${pref} is broader than IPv4 /8 — triggers TOKEN_REQUIRED on SOAP login() unless security token or mTLS is used.` : `CIDR /${pref} is within IPv4 /8 limit.`
          });
        } else {
          results.push({ raw, family: "Unknown", tooBroad: false, reason: "Could not parse CIDR entry." });
        }
      } else if (raw.includes("-")) {
        const [s, e] = raw.split("-").map((x) => x.trim());
        const sInt = ipv4ToInt(s);
        const eInt = ipv4ToInt(e);
        if (sInt !== null && eInt !== null && eInt >= sInt) {
          const count = (eInt - sInt) + 1;
          const tooBroad = count > MAX_IPV4_COUNT;
          results.push({
            raw,
            family: "IPv4",
            tooBroad,
            reason: tooBroad
              ? `Span of ${count.toLocaleString("en-US")} IPs exceeds IPv4 /8 (${MAX_IPV4_COUNT.toLocaleString("en-US")}) — triggers TOKEN_REQUIRED on SOAP login() in Prod on Jan 31, 2027 (Sandbox active Dec 15, 2026).`
              : `Span of ${count.toLocaleString("en-US")} IPs is within IPv4 /8 limit.`
          });
        } else {
          results.push({ raw, family: "Unknown", tooBroad: false, reason: "Use IPv4 start - end or CIDR (IPv4 /8, IPv6 /29)." });
        }
      } else {
        results.push({ raw, family: "Unknown", tooBroad: false, reason: "Use 'start - end' or CIDR notation." });
      }
    }
    return {
      total: results.length,
      flagged: results.filter((r) => r.tooBroad).length,
      results
    };
  }

  function buildMarkdownRunbook(audit, ipRes) {
    const lines = [
      "# SFAuthGuard — Salesforce Legacy Auth Audit & Cutover Runbook",
      "",
      `- **Login History Rows Audited**: ${audit ? audit.totalRows : 0}`,
      `- **OAuth 2.0 Username-Password Rows (Feb 20, 2027 — No Opt-Out)**: ${audit ? audit.oauthPwRows : 0}`,
      `- **SOAP login() Rows (Jan 31, 2027 Prod IP/Token + Summer '27 Removal API 31.0-64.0)**: ${audit ? audit.soapRows : 0}`,
      `- **Flagged Broad Login IP Ranges (> IPv4 /8 or > IPv6 /29)**: ${ipRes ? ipRes.flagged : 0}`,
      "",
      "## Application Migration Plan",
      "| Application | Auth Category | Events | API Versions | Deadline | Official Replacement Path |",
      "|---|---|---:|---|---|---|"
    ];
    if (audit) {
      audit.apps.forEach((a) => {
        lines.push(`| ${a.application} | ${a.category} | ${a.count} | ${a.apiVersions} | ${a.deadline} | ${a.recommendation} |`);
      });
    }
    lines.push("", "## Caveats", "- Login History retains approximately 6 months of events; verify annual/infrequent jobs separately.", "- Jan 31, 2027 is NOT full SOAP login() removal — it enforces security token/mTLS for broad IP ranges (> IPv4 /8 or IPv6 /29) and runs a one-time 6-month inactivity disable check. Full SOAP login() removal for API 31.0-64.0 is Summer '27.");
    return lines.join("\n");
  }

  function buildIcsCalendar() {
    return [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//SFAuthGuard//Salesforce Auth Cutover//EN",
      "BEGIN:VEVENT",
      "UID:sfauthguard-soap-sec-20270131@example.invalid",
      "DTSTART;VALUE=DATE:20270131",
      "DTEND;VALUE=DATE:20270201",
      "SUMMARY:Salesforce Prod SOAP login() Security Enforcement & 6-Month Inactivity Check",
      "DESCRIPTION:Production enforcement: orgs/profiles with Login IP ranges broader than IPv4 /8 or IPv6 /29 require security token or mTLS for SOAP login() (TOKEN_REQUIRED). One-time check disables SOAP login() on orgs with no SOAP login() activity in past 6 months. Full SOAP login() removal (API 31.0-64.0) is Summer '27.",
      "END:VEVENT",
      "BEGIN:VEVENT",
      "UID:sfauthguard-oauth-up-20270220@example.invalid",
      "DTSTART;VALUE=DATE:20270220",
      "DTEND;VALUE=DATE:20270221",
      "SUMMARY:Salesforce OAuth 2.0 Username-Password Flow Disabled (No Opt-Out)",
      "DESCRIPTION:Connected Apps OAuth 2.0 username-password flow is disabled with no opt-out (Login History: OAuth Username-Password Flow Disabled). Migrate interactive apps to Web Server + PKCE and server-to-server to JWT Bearer or Client Credentials.",
      "END:VEVENT",
      "END:VCALENDAR"
    ].join("\r\n");
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      SAMPLE_CSV,
      SAMPLE_IP_RANGES,
      auditLoginHistoryCsv,
      checkIpRanges,
      buildMarkdownRunbook,
      buildIcsCalendar
    };
    return;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderAudit() {
    const csv = document.getElementById("csvInput").value;
    const res = auditLoginHistoryCsv(csv);
    STATE.auditResult = res;

    document.getElementById("kpiTotal").textContent = res.totalRows.toLocaleString("en-US");
    document.getElementById("kpiOauth").textContent = res.oauthPwRows.toLocaleString("en-US");
    document.getElementById("kpiSoap").textContent = res.soapRows.toLocaleString("en-US");
    document.getElementById("kpiSafe").textContent = res.safeRows.toLocaleString("en-US");

    const warnBox = document.getElementById("auditWarn");
    warnBox.innerHTML = res.warnings.map((w) => escapeHtml(w)).join("<br>");

    const tbody = document.getElementById("auditBody");
    tbody.innerHTML = "";
    res.apps.forEach((a) => {
      const tr = document.createElement("tr");
      tr.innerHTML =
        "<td><strong>" + escapeHtml(a.application) + "</strong>" +
        (a.sawFlowDisabled ? "<br><span class='pill danger'>Saw Flow Disabled</span>" : "") +
        (a.sawTokenRequired ? "<br><span class='pill warn'>Saw TOKEN_REQUIRED</span>" : "") +
        "</td>" +
        "<td><span class='pill " + a.severity + "'>" + escapeHtml(a.category) + "</span></td>" +
        "<td>" + a.count + " (" + a.uniqueUsers + " users / " + a.uniqueIps + " IPs)</td>" +
        "<td>" + escapeHtml(a.apiVersions) + "</td>" +
        "<td>" + escapeHtml(a.deadline) + "</td>" +
        "<td>" + escapeHtml(a.recommendation) + "</td>";
      tbody.appendChild(tr);
    });
  }

  function renderIps() {
    const txt = document.getElementById("ipInput").value;
    const res = checkIpRanges(txt);
    STATE.ipResult = res;
    const tbody = document.getElementById("ipBody");
    tbody.innerHTML = "";
    res.results.forEach((r) => {
      const tr = document.createElement("tr");
      tr.innerHTML =
        "<td><code>" + escapeHtml(r.raw) + "</code></td>" +
        "<td>" + escapeHtml(r.family) + "</td>" +
        "<td><span class='pill " + (r.tooBroad ? "danger" : "ok") + "'>" + (r.tooBroad ? "Exceeds Limit (TOKEN_REQUIRED)" : "OK") + "</span></td>" +
        "<td>" + escapeHtml(r.reason) + "</td>";
      tbody.appendChild(tr);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("csvInput").value = SAMPLE_CSV;
    document.getElementById("ipInput").value = SAMPLE_IP_RANGES;

    document.getElementById("runAuditBtn").addEventListener("click", renderAudit);
    document.getElementById("loadSampleBtn").addEventListener("click", () => {
      document.getElementById("csvInput").value = SAMPLE_CSV;
      renderAudit();
    });
    document.getElementById("fileInput").addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        document.getElementById("csvInput").value = String(reader.result || "");
        renderAudit();
      };
      reader.readAsText(file);
    });

    document.getElementById("runIpBtn").addEventListener("click", renderIps);

    document.getElementById("exportCsvBtn").addEventListener("click", () => {
      if (!STATE.auditResult) renderAudit();
      const rows = STATE.auditResult.apps;
      const limit = STATE.isPro ? rows.length : Math.min(5, rows.length);
      const header = "application,category,events,unique_users,unique_ips,api_versions,deadline,recommendation";
      const body = rows.slice(0, limit).map((a) =>
        ['"' + a.application.replace(/"/g, '""') + '"', a.category, a.count, a.uniqueUsers, a.uniqueIps, '"' + a.apiVersions + '"', '"' + a.deadline + '"', '"' + a.recommendation + '"'].join(",")
      );
      downloadFile("sfauthguard-migration-plan.csv", [header].concat(body).join("\n"), "text/csv;charset=utf-8");
    });

    document.getElementById("exportMdBtn").addEventListener("click", () => {
      if (!STATE.isPro) {
        alert("Admin Cutover Markdown Runbook is a Pro feature. Use the Pro offline package.");
        return;
      }
      if (!STATE.auditResult) renderAudit();
      if (!STATE.ipResult) renderIps();
      downloadFile("sfauthguard-cutover-runbook.md", buildMarkdownRunbook(STATE.auditResult, STATE.ipResult), "text/markdown;charset=utf-8");
    });

    document.getElementById("exportIcsBtn").addEventListener("click", () => {
      if (!STATE.isPro) {
        alert("Deadline .ICS export is a Pro feature. Use the Pro offline package.");
        return;
      }
      downloadFile("sfauthguard-2027-deadlines.ics", buildIcsCalendar(), "text/calendar;charset=utf-8");
    });


    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(target).classList.add("active");
      });
    });

    renderAudit();
    renderIps();
  });
})();

;(function () {
  function renderProPurchase() {
    var cfg = window.SFAUTH_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();
