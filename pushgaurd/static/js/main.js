/**
 * PhishGuard AI — Frontend Controller
 * Static GitHub Pages & Flask-compatible SPA connecting Dashboard, Email Scanner,
 * URL Analyzer, Model Performance, and Analysis History to a configurable Flask ML API.
 */

(function () {
  "use strict";

  const API_STORAGE_KEY = "phishguard_api_base_url";

  const EMAIL_PRESETS = {
    phishing_paypal: {
      subject: "Urgent: Your PayPal account has been limited",
      sender: "security@paypa1-verification.tk",
      body:
        "Dear Customer,\n\nWe detected unauthorized login attempts on your PayPal account. " +
        "Your account has been temporarily limited. Verify your identity within 24 hours at " +
        "http://paypa1-verification.tk/login/verify to avoid permanent suspension.\n\n" +
        "Click here immediately to update your credit card and login credentials."
    },
    phishing_bec: {
      subject: "Suspicious sign-in attempt on your Microsoft 365 Account",
      sender: "alerts@micros0ft-auth.xyz",
      body:
        "Warning: Someone tried to sign in to your corporate mailbox from an unrecognized IP. " +
        "Confirm your password immediately via http://192.168.45.22/m365/recover or visit " +
        "https://bit.ly/3xAuthVerify within 12 hours to prevent account deactivation."
    },
    safe_github: {
      subject: "GitHub Pull Request #418 Merged",
      sender: "notifications@github.com",
      body:
        "Merged #418 into main: Fix pagination offset in analytics endpoint. " +
        "All 42 unit tests and linter checks passed in CI.\n\n" +
        "View the commit diff at https://github.com/acme-tech/platform/pull/418"
    },
    safe_bank: {
      subject: "Chase Statement Ready for Account Ending in 4419",
      sender: "no-reply@alertsp.chase.com",
      body:
        "Your monthly credit card statement for November is now available online. " +
        "Your minimum payment of $35.00 is due on December 18. Sign in through the official " +
        "Chase app or https://www.chase.com to view details."
    }
  };

  const URL_PRESETS = {
    suspicious:
      "http://paypa1-verification.tk/login/verify\n" +
      "http://192.168.45.22/chase/auth\n" +
      "https://bit.ly/3xDhlFee\n" +
      "https://xn--microsft-b2a.xyz/owa/signin",
    mixed:
      "https://www.amazon.com/orders\n" +
      "http://fedex-parcel-notice.ml/redeliver\n" +
      "https://github.com/settings/security\n" +
      "https://tinyurl.com/apple-unlock-id-91",
    legitimate:
      "https://www.microsoft.com/en-us/security\n" +
      "https://accounts.google.com\n" +
      "https://www.chase.com"
  };

  // -------------------------------------------------------------------------
  // Configurable Backend URL Helpers
  // -------------------------------------------------------------------------
  function normalizeBaseUrl(rawUrl) {
    return String(rawUrl || "").trim().replace(/\/+$/, "");
  }

  function applyQueryApiOverride() {
    try {
      const params = new URLSearchParams(window.location.search);
      const apiParam = params.get("api");
      if (apiParam) {
        const normalized = normalizeBaseUrl(apiParam);
        if (/^https?:\/\//i.test(normalized)) {
          localStorage.setItem(API_STORAGE_KEY, normalized);
        }
      }
    } catch (_err) {
      // Ignore storage/URL parsing errors in restricted environments
    }
  }

  function getApiBaseUrl() {
    try {
      const saved = localStorage.getItem(API_STORAGE_KEY);
      if (saved && saved.trim()) {
        return normalizeBaseUrl(saved);
      }
    } catch (_err) {
      // Ignore localStorage access errors
    }
    const configured = window.PHISHGUARD_CONFIG?.apiBaseUrl;
    return normalizeBaseUrl(configured);
  }

  function buildApiUrl(path) {
    const base = getApiBaseUrl();
    const normalizedPath = path.startsWith("/") ? path : `/${path}`;
    return base ? `${base}${normalizedPath}` : normalizedPath;
  }

  function setBackendStatus(isOnline, detailText = "") {
    const pill = document.getElementById("backendStatusPill");
    const textEl = document.getElementById("backendStatusText");
    const offlineBanner = document.getElementById("backendOfflineBanner");
    const offlineLabel = document.getElementById("offlineApiUrlLabel");

    if (pill && textEl) {
      pill.classList.remove("status-checking", "status-offline");
      if (isOnline) {
        textEl.textContent = "ML Backend Connected";
      } else {
        pill.classList.add("status-offline");
        textEl.textContent = "ML Backend Offline";
      }
    }

    if (offlineBanner) {
      offlineBanner.classList.toggle("hidden", isOnline);
    }
    if (offlineLabel) {
      offlineLabel.textContent = detailText || getApiBaseUrl() || "same-origin";
    }
  }

  // -------------------------------------------------------------------------
  // General Helpers
  // -------------------------------------------------------------------------
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function showToast(message, variant = "info") {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast toast-${variant}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3400);
  }

  async function apiRequest(path, options = {}) {
    const targetUrl = buildApiUrl(path);
    let response;
    try {
      response = await fetch(targetUrl, {
        headers: { "Content-Type": "application/json", ...(options.headers || {}) },
        ...options
      });
    } catch (_networkErr) {
      setBackendStatus(false, getApiBaseUrl() || "same-origin");
      throw new Error(
        `Unable to reach the ML backend at ${targetUrl}. Configure your Render backend URL via "Backend API".`
      );
    }

    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      setBackendStatus(false, getApiBaseUrl() || "same-origin");
      throw new Error(
        `Backend API returned non-JSON response (HTTP ${response.status}). Set your Render Flask backend URL via "Backend API".`
      );
    }

    const data = await response.json().catch(() => null);
    if (!data || typeof data !== "object") {
      setBackendStatus(false, getApiBaseUrl() || "same-origin");
      throw new Error("Invalid JSON response from ML backend.");
    }

    if (!response.ok) {
      setBackendStatus(true);
      throw new Error(data.error || `Request failed with status ${response.status}`);
    }

    setBackendStatus(true);
    return data;
  }

  function classificationBadge(prediction) {
    const isPhishing = String(prediction).toLowerCase() === "phishing";
    return `<span class="pill-badge ${isPhishing ? "badge-danger" : "badge-safe"}">${escapeHtml(prediction)}</span>`;
  }

  function riskBadge(level) {
    const map = {
      Critical: "badge-danger",
      High: "badge-danger",
      Medium: "badge-warning",
      Low: "badge-safe"
    };
    return `<span class="pill-badge ${map[level] || "badge-blue"}">${escapeHtml(level)} Risk</span>`;
  }

  function renderHighlightedEmail(rawText, keywords, urlObjects) {
    const urls = (urlObjects || []).map((u) => u.url).filter(Boolean);
    const terms = [];
    urls.forEach((u) => terms.push({ text: u, cls: "hl-url" }));
    (keywords || []).forEach((k) => terms.push({ text: k, cls: "hl-keyword" }));

    if (terms.length === 0) {
      return escapeHtml(rawText);
    }

    terms.sort((a, b) => b.text.length - a.text.length);
    const urlSet = new Set(urls.map((u) => u.toLowerCase()));
    const combinedPattern = new RegExp(
      "(" + terms.map((t) => escapeRegex(t.text)).join("|") + ")",
      "gi"
    );

    const parts = String(rawText).split(combinedPattern);
    return parts
      .map((part) => {
        if (!part) return "";
        const lower = part.toLowerCase();
        if (urlSet.has(lower)) {
          return `<mark class="hl-url">${escapeHtml(part)}</mark>`;
        }
        const isKw = (keywords || []).some((k) => k.toLowerCase() === lower);
        if (isKw) {
          return `<mark class="hl-keyword">${escapeHtml(part)}</mark>`;
        }
        return escapeHtml(part);
      })
      .join("");
  }

  function renderUrlCards(urlDetails, container) {
    if (!container) return;
    if (!urlDetails || urlDetails.length === 0) {
      container.innerHTML = `<div class="muted-text">No URLs detected in the provided content.</div>`;
      return;
    }

    container.innerHTML = urlDetails
      .map((item) => {
        const badges = [
          item.https_available
            ? `<span class="pill-badge badge-safe">HTTPS</span>`
            : `<span class="pill-badge badge-danger">No HTTPS</span>`,
          item.is_ip_url ? `<span class="pill-badge badge-danger">IP Address URL</span>` : "",
          item.is_shortener ? `<span class="pill-badge badge-warning">URL Shortener</span>` : "",
          item.suspicious_domain ? `<span class="pill-badge badge-danger">Suspicious Domain</span>` : ""
        ]
          .filter(Boolean)
          .join("");

        const flagsHtml =
          item.flags && item.flags.length > 0
            ? `<ul class="url-flags-list">${item.flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
            : `<div class="muted-text">No suspicious structural patterns detected.</div>`;

        return `
          <div class="url-card">
            <div class="url-card-header">
              <div class="url-string">${escapeHtml(item.url)}</div>
              ${riskBadge(item.risk_level)}
            </div>
            <div class="url-badges-row">
              ${badges}
              <span class="pill-badge badge-blue">Host: ${escapeHtml(item.hostname)}</span>
              <span class="pill-badge badge-cyan">Risk Score: ${escapeHtml(item.risk_score)}/100</span>
            </div>
            ${flagsHtml}
          </div>
        `;
      })
      .join("");
  }

  // -------------------------------------------------------------------------
  // Canvas Charts (Zero External Dependencies)
  // -------------------------------------------------------------------------
  function setupCanvas(canvas, logicalW, logicalH) {
    const dpr = window.devicePixelRatio || 1;
    canvas.width = logicalW * dpr;
    canvas.height = logicalH * dpr;
    canvas.style.width = `${logicalW}px`;
    canvas.style.maxWidth = "100%";
    canvas.style.height = "auto";
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    return ctx;
  }

  function drawCanvasOfflineState(canvas, logicalW, logicalH, message) {
    if (!canvas) return;
    const ctx = setupCanvas(canvas, logicalW, logicalH);
    ctx.clearRect(0, 0, logicalW, logicalH);
    ctx.strokeStyle = "rgba(245, 158, 11, 0.35)";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.roundRect(24, 34, logicalW - 48, logicalH - 68, 12);
    ctx.stroke();

    ctx.fillStyle = "#fde68a";
    ctx.font = "700 14px Inter, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("ML Backend Unavailable", logicalW / 2, logicalH / 2 - 8);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 12px Inter, sans-serif";
    ctx.fillText(message, logicalW / 2, logicalH / 2 + 16);
  }

  function drawDistributionChart(canvas, phishingCount, safeCount) {
    if (!canvas) return;
    const W = 420;
    const H = 240;
    const ctx = setupCanvas(canvas, W, H);
    ctx.clearRect(0, 0, W, H);

    const total = phishingCount + safeCount;
    const cx = 125;
    const cy = 120;
    const radius = 78;
    const inner = 48;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = "#1e293b";
      ctx.lineWidth = 28;
      ctx.stroke();

      ctx.fillStyle = "#94a3b8";
      ctx.font = "600 13px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("No Scans Yet", cx, cy + 5);
    } else {
      const phishAngle = (phishingCount / total) * Math.PI * 2;
      const start = -Math.PI / 2;

      if (phishingCount > 0) {
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, radius, start, start + phishAngle);
        ctx.closePath();
        ctx.fillStyle = "#f43f5e";
        ctx.fill();
      }

      if (safeCount > 0) {
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, radius, start + phishAngle, start + Math.PI * 2);
        ctx.closePath();
        ctx.fillStyle = "#10b981";
        ctx.fill();
      }

      ctx.beginPath();
      ctx.arc(cx, cy, inner, 0, Math.PI * 2);
      ctx.fillStyle = "#0e172a";
      ctx.fill();

      ctx.fillStyle = "#e2e8f0";
      ctx.font = "700 22px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(String(total), cx, cy + 3);
      ctx.fillStyle = "#94a3b8";
      ctx.font = "600 11px Inter, sans-serif";
      ctx.fillText("ANALYZED", cx, cy + 20);
    }

    const lx = 240;
    const items = [
      { label: "Phishing", val: phishingCount, color: "#f43f5e" },
      { label: "Safe", val: safeCount, color: "#10b981" }
    ];
    items.forEach((item, idx) => {
      const y = 92 + idx * 48;
      ctx.fillStyle = item.color;
      ctx.fillRect(lx, y - 10, 14, 14);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "600 14px Inter, sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(item.label, lx + 24, y + 2);
      ctx.fillStyle = "#94a3b8";
      ctx.font = "700 13px Consolas, monospace";
      const pct = total > 0 ? ((item.val / total) * 100).toFixed(1) : "0.0";
      ctx.fillText(`${item.val} (${pct}%)`, lx + 24, y + 20);
    });
  }

  function drawConfusionMatrixChart(canvas, matrix) {
    if (!canvas || !matrix || matrix.length !== 2) return;
    const W = 460;
    const H = 290;
    const ctx = setupCanvas(canvas, W, H);
    ctx.clearRect(0, 0, W, H);

    const tn = matrix[0][0];
    const fp = matrix[0][1];
    const fn = matrix[1][0];
    const tp = matrix[1][1];
    const maxVal = Math.max(tn, fp, fn, tp, 1);

    const startX = 125;
    const startY = 62;
    const cellW = 140;
    const cellH = 92;
    const gap = 10;

    ctx.fillStyle = "#22d3ee";
    ctx.font = "700 12px Inter, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("PREDICTED LABEL", startX + cellW + gap / 2, 22);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "600 12px Inter, sans-serif";
    ctx.fillText("Safe (0)", startX + cellW / 2, 46);
    ctx.fillText("Phishing (1)", startX + cellW + gap + cellW / 2, 46);

    ctx.save();
    ctx.translate(24, startY + cellH + gap / 2);
    ctx.rotate(-Math.PI / 2);
    ctx.fillStyle = "#22d3ee";
    ctx.font = "700 12px Inter, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("ACTUAL LABEL", 0, 0);
    ctx.restore();

    ctx.fillStyle = "#94a3b8";
    ctx.font = "600 12px Inter, sans-serif";
    ctx.textAlign = "right";
    ctx.fillText("Safe (0)", startX - 12, startY + cellH / 2 + 4);
    ctx.fillText("Phishing (1)", startX - 12, startY + cellH + gap + cellH / 2 + 4);

    const cells = [
      { r: 0, c: 0, val: tn, tag: "TN", base: [16, 185, 129] },
      { r: 0, c: 1, val: fp, tag: "FP", base: [245, 158, 11] },
      { r: 1, c: 0, val: fn, tag: "FN", base: [244, 63, 94] },
      { r: 1, c: 1, val: tp, tag: "TP", base: [34, 211, 238] }
    ];

    cells.forEach((cell) => {
      const x = startX + cell.c * (cellW + gap);
      const y = startY + cell.r * (cellH + gap);
      const alpha = 0.16 + 0.52 * (cell.val / maxVal);
      ctx.fillStyle = `rgba(${cell.base[0]}, ${cell.base[1]}, ${cell.base[2]}, ${alpha.toFixed(2)})`;
      ctx.strokeStyle = `rgba(${cell.base[0]}, ${cell.base[1]}, ${cell.base[2]}, 0.75)`;
      ctx.lineWidth = 1.5;

      ctx.beginPath();
      ctx.roundRect(x, y, cellW, cellH, 10);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#e2e8f0";
      ctx.font = "800 28px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(String(cell.val), x + cellW / 2, y + 48);

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "600 11px Inter, sans-serif";
      ctx.fillText(cell.tag, x + cellW / 2, y + 72);
    });
  }

  // -------------------------------------------------------------------------
  // Page Initializers (Unified Single-Page App)
  // -------------------------------------------------------------------------
  const SECTION_META = {
    dashboard: {
      heading: "Threat Operations Dashboard",
      subheading: "Live detection metrics from SQLite history & Scikit-learn evaluation",
      hash: "#dashboard"
    },
    scanner: {
      heading: "Email Threat Scanner",
      subheading: "Analyze email text, suspicious keywords, and embedded URLs using the trained ML classifier",
      hash: "#scanner"
    },
    url_analyzer: {
      heading: "Static URL Threat Analyzer",
      subheading: "Inspect URLs for IP hosts, URL shorteners, missing HTTPS, homographs, and brand impersonation",
      hash: "#url-analyzer"
    },
    performance: {
      heading: "ML Model Performance & Evaluation",
      subheading: "Actual Scikit-learn metrics evaluated on the held-out stratified test split",
      hash: "#performance"
    },
    history: {
      heading: "Email Analysis History",
      subheading: "SQLite-persisted log of every email scanned through the detection engine",
      hash: "#history"
    },
    about: {
      heading: "About PhishGuard AI",
      subheading: "College Cybersecurity Internship Project — Machine Learning Phishing Email Detection System",
      hash: "#about"
    }
  };

  const HASH_TO_SECTION = {
    "#dashboard": "dashboard",
    "#scanner": "scanner",
    "#url-analyzer": "url_analyzer",
    "#performance": "performance",
    "#history": "history",
    "#about": "about"
  };

  let refreshDashboardFn = async () => {};
  let refreshPerformanceFn = async () => {};
  let refreshHistoryFn = async () => {};

  async function initDashboard() {
    async function loadDashboard() {
      try {
        const data = await apiRequest("/api/dashboard");
        document.getElementById("dashTotalEmails").textContent = data.total_emails;
        document.getElementById("dashPhishingCount").textContent = data.phishing_detected;
        document.getElementById("dashSafeCount").textContent = data.safe_detected;
        document.getElementById("dashModelAccuracy").textContent = `${Number(data.model_accuracy).toFixed(2)}%`;
        document.getElementById("dashAlgorithmBadge").textContent = data.algorithm;
        document.getElementById("dashDatasetInfo").textContent = `${data.dataset_size} training corpus emails`;

        const total = data.total_emails || 0;
        const phishPct = total > 0 ? ((data.phishing_detected / total) * 100).toFixed(1) : "0.0";
        const safePct = total > 0 ? ((data.safe_detected / total) * 100).toFixed(1) : "0.0";
        document.getElementById("dashPhishingRate").textContent = `${phishPct}% of scanned emails`;
        document.getElementById("dashSafeRate").textContent = `${safePct}% of scanned emails`;

        drawDistributionChart(
          document.getElementById("dashboardDistributionChart"),
          data.phishing_detected,
          data.safe_detected
        );

        const tbody = document.getElementById("dashRecentHistoryBody");
        if (!data.recent_history || data.recent_history.length === 0) {
          tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No emails scanned yet. Open the Email Scanner to analyze your first message.</td></tr>`;
          return;
        }

        tbody.innerHTML = data.recent_history
          .map(
            (row) => `
            <tr>
              <td>${classificationBadge(row.prediction)}</td>
              <td class="subject-cell" title="${escapeHtml(row.subject)}">${escapeHtml(row.subject)}</td>
              <td class="mono-text">${escapeHtml(row.sender)}</td>
              <td class="mono-text">${Number(row.confidence).toFixed(1)}%</td>
              <td class="mono-text">${row.url_count} (${row.suspicious_url_count} flagged)</td>
              <td class="muted-text">${escapeHtml(row.analyzed_at)}</td>
            </tr>
          `
          )
          .join("");
      } catch (_err) {
        document.getElementById("dashTotalEmails").textContent = "--";
        document.getElementById("dashPhishingCount").textContent = "--";
        document.getElementById("dashSafeCount").textContent = "--";
        document.getElementById("dashModelAccuracy").textContent = "--%";
        document.getElementById("dashAlgorithmBadge").textContent = "Offline";
        document.getElementById("dashDatasetInfo").textContent = "Backend unavailable";
        document.getElementById("dashPhishingRate").textContent = "Backend unavailable";
        document.getElementById("dashSafeRate").textContent = "Backend unavailable";

        drawCanvasOfflineState(
          document.getElementById("dashboardDistributionChart"),
          420,
          240,
          "Connect your Render Flask URL to view live stats"
        );

        document.getElementById("dashRecentHistoryBody").innerHTML =
          `<tr><td colspan="6" class="empty-cell">ML backend unavailable. Configure your Render API URL to load live SQLite scan history.</td></tr>`;
      }
    }

    refreshDashboardFn = loadDashboard;
    document.getElementById("refreshDashboardBtn")?.addEventListener("click", loadDashboard);
    await loadDashboard();
  }

  function initScanner() {
    const form = document.getElementById("emailScanForm");
    if (!form) return;

    const subjectEl = document.getElementById("emailSubject");
    const senderEl = document.getElementById("emailSender");
    const bodyEl = document.getElementById("emailBody");
    const errorBox = document.getElementById("scannerErrorBox");
    const submitBtn = document.getElementById("analyzeEmailBtn");
    const spinner = document.getElementById("analyzeSpinner");
    const btnText = document.getElementById("analyzeBtnText");
    const clearBtn = document.getElementById("clearEmailBtn");

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = EMAIL_PRESETS[btn.dataset.preset];
        if (!preset) return;
        subjectEl.value = preset.subject;
        senderEl.value = preset.sender;
        bodyEl.value = preset.body;
        errorBox.classList.add("hidden");
      });
    });

    clearBtn?.addEventListener("click", () => {
      subjectEl.value = "";
      senderEl.value = "";
      bodyEl.value = "";
      errorBox.classList.add("hidden");
      document.getElementById("scanResultContent").classList.add("hidden");
      document.getElementById("scanEmptyState").classList.remove("hidden");
      document.getElementById("scanTimestamp").textContent = "Awaiting submission";
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");

      const subject = subjectEl.value.trim();
      const sender = senderEl.value.trim();
      const body = bodyEl.value.trim();

      if (!body) {
        errorBox.textContent = "Please enter the email body content before running analysis.";
        errorBox.classList.remove("hidden");
        return;
      }

      submitBtn.disabled = true;
      spinner.classList.remove("hidden");
      btnText.textContent = "Analyzing...";

      try {
        const res = await apiRequest("/api/analyze", {
          method: "POST",
          body: JSON.stringify({ subject, sender, body })
        });

        document.getElementById("scanEmptyState").classList.add("hidden");
        document.getElementById("scanResultContent").classList.remove("hidden");
        document.getElementById("scanTimestamp").textContent = res.analyzed_at;

        const banner = document.getElementById("verdictBanner");
        banner.className = `verdict-banner ${res.is_phishing ? "verdict-phishing" : "verdict-safe"}`;
        document.getElementById("verdictLabel").textContent = res.is_phishing
          ? "PHISHING DETECTED"
          : "SAFE / LEGITIMATE";
        document.getElementById("verdictLabel").className = `verdict-title ${
          res.is_phishing ? "text-danger" : "text-safe"
        }`;
        document.getElementById("confidenceValue").textContent = `${Number(res.confidence).toFixed(2)}%`;

        document.getElementById("phishProbText").textContent = `${Number(res.phishing_probability).toFixed(2)}%`;
        document.getElementById("safeProbText").textContent = `${Number(res.safe_probability).toFixed(2)}%`;
        document.getElementById("phishProbFill").style.width = `${res.phishing_probability}%`;

        document.getElementById("metricKeywordCount").textContent = res.keywords.total_matches;
        document.getElementById("metricUrlCount").textContent = res.url_analysis.total_urls;
        document.getElementById("metricSuspiciousUrlCount").textContent = res.url_analysis.suspicious_count;
        document.getElementById("metricSenderDomain").textContent = res.textual_features.sender_domain;

        const previewEl = document.getElementById("highlightedPreview");
        const fullDisplay = `Subject: ${subject || "(None)"}\nFrom: ${sender || "(None)"}\n\n${body}`;
        previewEl.innerHTML = renderHighlightedEmail(
          fullDisplay,
          res.keywords.keywords,
          res.url_analysis.urls
        );

        const kwContainer = document.getElementById("keywordsContainer");
        if (res.keywords.keywords.length === 0) {
          kwContainer.innerHTML = `<span class="muted-text">No high-risk phishing keywords matched.</span>`;
        } else {
          kwContainer.innerHTML = res.keywords.keywords
            .map((kw) => `<span class="tag-item text-warning">${escapeHtml(kw)}</span>`)
            .join("");
        }

        renderUrlCards(res.url_analysis.urls, document.getElementById("emailUrlsContainer"));
        showToast(
          `Email classified as ${res.prediction} (${res.confidence}% confidence)`,
          res.is_phishing ? "danger" : "safe"
        );
        refreshDashboardFn();
        refreshHistoryFn();
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
        spinner.classList.add("hidden");
        btnText.textContent = "Analyze Email";
      }
    });
  }

  function initUrlAnalyzer() {
    const form = document.getElementById("urlAnalyzeForm");
    if (!form) return;

    const inputEl = document.getElementById("urlInput");
    const errorBox = document.getElementById("urlErrorBox");
    const submitBtn = document.getElementById("analyzeUrlBtn");
    const spinner = document.getElementById("urlSpinner");
    const btnText = document.getElementById("urlBtnText");
    const clearBtn = document.getElementById("clearUrlBtn");
    const resultSection = document.getElementById("urlResultSection");

    document.querySelectorAll("[data-url-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        inputEl.value = URL_PRESETS[btn.dataset.urlPreset] || "";
        errorBox.classList.add("hidden");
      });
    });

    clearBtn?.addEventListener("click", () => {
      inputEl.value = "";
      errorBox.classList.add("hidden");
      resultSection.classList.add("hidden");
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");

      const urlText = inputEl.value.trim();
      if (!urlText) {
        errorBox.textContent = "Please enter at least one URL to analyze.";
        errorBox.classList.remove("hidden");
        return;
      }

      submitBtn.disabled = true;
      spinner.classList.remove("hidden");
      btnText.textContent = "Inspecting...";

      try {
        const res = await apiRequest("/api/analyze-url", {
          method: "POST",
          body: JSON.stringify({ url: urlText })
        });

        resultSection.classList.remove("hidden");
        document.getElementById("urlTotalCount").textContent = res.total_urls;
        document.getElementById("urlSuspiciousCount").textContent = res.suspicious_count;
        document.getElementById("urlIpCount").textContent = res.ip_url_count;
        document.getElementById("urlShortenerCount").textContent = res.shortener_count;
        document.getElementById("urlNonHttpsCount").textContent = res.non_https_count;
        document.getElementById("urlSuspiciousDomainCount").textContent = res.suspicious_domain_count;

        renderUrlCards(res.urls, document.getElementById("urlResultsList"));
        showToast(`Analyzed ${res.total_urls} URL(s) statically`, "safe");
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
        spinner.classList.add("hidden");
        btnText.textContent = "Analyze URLs";
      }
    });
  }

  async function initPerformance() {
    async function loadPerformance() {
      try {
        const m = await apiRequest("/api/model-performance");

        document.getElementById("perfAlgorithm").textContent = m.algorithm;
        document.getElementById("perfVectorizer").textContent = m.vectorizer;
        document.getElementById("perfSplitInfo").textContent =
          `${m.dataset.clean_records} clean (${m.split.train_size} train / ${m.split.test_size} test)`;
        document.getElementById("perfVocabSize").textContent = `${m.split.vocabulary_size} features`;

        document.getElementById("perfAccuracy").textContent = `${(m.accuracy * 100).toFixed(2)}%`;
        document.getElementById("perfPrecision").textContent = `${(m.precision * 100).toFixed(2)}%`;
        document.getElementById("perfRecall").textContent = `${(m.recall * 100).toFixed(2)}%`;
        document.getElementById("perfF1").textContent = `${(m.f1_score * 100).toFixed(2)}%`;

        document.getElementById("cmTN").textContent = m.confusion_matrix.true_negative;
        document.getElementById("cmFP").textContent = m.confusion_matrix.false_positive;
        document.getElementById("cmFN").textContent = m.confusion_matrix.false_negative;
        document.getElementById("cmTP").textContent = m.confusion_matrix.true_positive;

        drawConfusionMatrixChart(
          document.getElementById("confusionMatrixChart"),
          m.confusion_matrix.matrix
        );

        const reportBody = document.getElementById("classificationReportBody");
        const order = ["Safe", "Phishing", "macro avg", "weighted avg"];
        reportBody.innerHTML = order
          .filter((k) => m.classification_report[k])
          .map((key) => {
            const r = m.classification_report[key];
            return `
              <tr>
                <td><strong>${escapeHtml(key)}</strong></td>
                <td class="mono-text">${(r.precision * 100).toFixed(2)}%</td>
                <td class="mono-text">${(r.recall * 100).toFixed(2)}%</td>
                <td class="mono-text">${(r.f1_score * 100).toFixed(2)}%</td>
                <td class="mono-text">${r.support}</td>
              </tr>
            `;
          })
          .join("");

        document.getElementById("datasetSummaryList").innerHTML = `
          <div class="kv-row"><span>Source CSV</span><strong>${escapeHtml(m.dataset_file)}</strong></div>
          <div class="kv-row"><span>Raw Records</span><strong>${m.dataset.raw_records}</strong></div>
          <div class="kv-row"><span>Duplicates Removed</span><strong>${m.dataset.duplicates_removed}</strong></div>
          <div class="kv-row"><span>Missing / Invalid Removed</span><strong>${m.dataset.missing_or_invalid_removed}</strong></div>
          <div class="kv-row"><span>Phishing / Safe Balance</span><strong>${m.dataset.phishing_records} / ${m.dataset.safe_records}</strong></div>
        `;

        const base = m.comparison_baseline;
        document.getElementById("baselineComparisonBox").innerHTML = `
          <div class="kv-row"><span>Comparison Model</span><strong>${escapeHtml(base.algorithm)}</strong></div>
          <div class="kv-row"><span>Baseline Accuracy</span><strong>${(base.accuracy * 100).toFixed(2)}%</strong></div>
          <div class="kv-row"><span>Baseline Precision</span><strong>${(base.precision * 100).toFixed(2)}%</strong></div>
          <div class="kv-row"><span>Baseline Recall / F1</span><strong>${(base.recall * 100).toFixed(2)}% / ${(base.f1_score * 100).toFixed(2)}%</strong></div>
        `;

        document.getElementById("topPhishingFeatures").innerHTML = (m.top_features.phishing || [])
          .map((f) => `<span class="tag-item text-danger">${escapeHtml(f.term)} (+${f.weight})</span>`)
          .join("");
        document.getElementById("topSafeFeatures").innerHTML = (m.top_features.safe || [])
          .map((f) => `<span class="tag-item text-safe">${escapeHtml(f.term)} (-${f.weight})</span>`)
          .join("");
      } catch (_err) {
        document.getElementById("perfAlgorithm").textContent = "Unavailable";
        document.getElementById("perfVectorizer").textContent = "Unavailable";
        document.getElementById("perfSplitInfo").textContent = "Backend offline";
        document.getElementById("perfVocabSize").textContent = "--";

        document.getElementById("perfAccuracy").textContent = "--%";
        document.getElementById("perfPrecision").textContent = "--%";
        document.getElementById("perfRecall").textContent = "--%";
        document.getElementById("perfF1").textContent = "--%";

        document.getElementById("cmTN").textContent = "--";
        document.getElementById("cmFP").textContent = "--";
        document.getElementById("cmFN").textContent = "--";
        document.getElementById("cmTP").textContent = "--";

        drawCanvasOfflineState(
          document.getElementById("confusionMatrixChart"),
          460,
          290,
          "Real model evaluation metrics require a live backend"
        );

        document.getElementById("classificationReportBody").innerHTML =
          `<tr><td colspan="5" class="empty-cell">ML backend unavailable. No simulated evaluation metrics are shown.</td></tr>`;
        document.getElementById("datasetSummaryList").innerHTML =
          `<div class="muted-text">Backend unavailable.</div>`;
        document.getElementById("baselineComparisonBox").innerHTML =
          `<div class="muted-text">Backend unavailable.</div>`;
        document.getElementById("topPhishingFeatures").innerHTML =
          `<span class="muted-text">Backend unavailable.</span>`;
        document.getElementById("topSafeFeatures").innerHTML =
          `<span class="muted-text">Backend unavailable.</span>`;
      }
    }

    refreshPerformanceFn = loadPerformance;
    await loadPerformance();
  }

  async function initHistory() {
    const tbody = document.getElementById("historyTableBody");
    if (!tbody) return;

    const searchInput = document.getElementById("historySearchInput");
    const filterSelect = document.getElementById("historyFilterSelect");
    const modal = document.getElementById("historyDetailModal");
    const modalBody = document.getElementById("modalBody");
    let loadedRecords = [];

    async function loadHistory() {
      try {
        const params = new URLSearchParams();
        if (filterSelect.value) params.set("filter", filterSelect.value);
        if (searchInput.value.trim()) params.set("q", searchInput.value.trim());

        const data = await apiRequest(`/api/history?${params.toString()}`);
        loadedRecords = data.records || [];

        if (loadedRecords.length === 0) {
          tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No matching analysis records found.</td></tr>`;
          return;
        }

        tbody.innerHTML = loadedRecords
          .map(
            (row, idx) => `
            <tr>
              <td class="mono-text">#${row.id}</td>
              <td>${classificationBadge(row.prediction)}</td>
              <td class="mono-text">${Number(row.confidence).toFixed(1)}%</td>
              <td class="subject-cell" title="${escapeHtml(row.subject)}">${escapeHtml(row.subject)}</td>
              <td class="mono-text">${escapeHtml(row.sender)}</td>
              <td class="mono-text">${row.url_count} (${row.suspicious_url_count} flagged)</td>
              <td class="muted-text">${escapeHtml(row.analyzed_at)}</td>
              <td><button type="button" class="btn btn-outline btn-sm" data-inspect-idx="${idx}">View</button></td>
            </tr>
          `
          )
          .join("");
      } catch (_err) {
        loadedRecords = [];
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">ML backend unavailable. Configure your Render API URL to load SQLite history.</td></tr>`;
      }
    }

    tbody.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-inspect-idx]");
      if (!btn) return;
      const rec = loadedRecords[Number(btn.dataset.inspectIdx)];
      if (!rec) return;

      modalBody.innerHTML = `
        <div class="kv-row"><span>Classification</span>${classificationBadge(rec.prediction)}</div>
        <div class="kv-row"><span>Confidence</span><strong>${Number(rec.confidence).toFixed(2)}%</strong></div>
        <div class="kv-row"><span>Subject</span><strong>${escapeHtml(rec.subject)}</strong></div>
        <div class="kv-row"><span>Sender</span><span class="mono-text">${escapeHtml(rec.sender)}</span></div>
        <div class="kv-row"><span>Timestamp</span><span>${escapeHtml(rec.analyzed_at)}</span></div>
        <div>
          <div class="form-label">Email Body Preview</div>
          <div class="highlighted-preview">${escapeHtml(rec.body_preview)}</div>
        </div>
        <div>
          <div class="form-label">Matched Keywords (${rec.keywords.length})</div>
          <div class="tags-wrap">
            ${
              rec.keywords.length
                ? rec.keywords.map((k) => `<span class="tag-item text-warning">${escapeHtml(k)}</span>`).join("")
                : `<span class="muted-text">None</span>`
            }
          </div>
        </div>
        <div>
          <div class="form-label">Extracted URLs (${rec.urls.length})</div>
          <div class="tags-wrap">
            ${
              rec.urls.length
                ? rec.urls.map((u) => `<span class="tag-item text-cyan">${escapeHtml(u)}</span>`).join("")
                : `<span class="muted-text">None</span>`
            }
          </div>
        </div>
      `;
      modal.classList.remove("hidden");
    });

    document.getElementById("closeModalBtn")?.addEventListener("click", () => {
      modal.classList.add("hidden");
    });
    modal?.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.add("hidden");
    });

    document.getElementById("refreshHistoryBtn")?.addEventListener("click", loadHistory);
    filterSelect.addEventListener("change", loadHistory);
    searchInput.addEventListener("input", loadHistory);

    document.getElementById("clearHistoryBtn")?.addEventListener("click", async () => {
      if (!window.confirm("Clear all stored email analysis history from SQLite?")) return;
      try {
        const res = await apiRequest("/api/history", { method: "DELETE" });
        showToast(`Cleared ${res.deleted_count} record(s) from history.`, "safe");
        await loadHistory();
        await refreshDashboardFn();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    refreshHistoryFn = loadHistory;
    await loadHistory();
  }

  // -------------------------------------------------------------------------
  // Backend Configuration Modal Controller
  // -------------------------------------------------------------------------
  function initBackendConfigModal() {
    const modal = document.getElementById("backendConfigModal");
    if (!modal) return;

    const form = document.getElementById("backendConfigForm");
    const input = document.getElementById("backendApiUrlInput");
    const errorBox = document.getElementById("backendConfigError");
    const closeBtn = document.getElementById("closeBackendModalBtn");
    const resetBtn = document.getElementById("resetBackendUrlBtn");
    const saveBtn = document.getElementById("saveBackendConfigBtn");
    const saveSpinner = document.getElementById("backendConfigSpinner");
    const saveText = document.getElementById("saveBackendConfigText");
    const retryBtn = document.getElementById("retryBackendBtn");

    function openModal() {
      errorBox.classList.add("hidden");
      input.value = getApiBaseUrl();
      modal.classList.remove("hidden");
      setTimeout(() => input.focus(), 20);
    }

    function closeModal() {
      modal.classList.add("hidden");
    }

    async function testAndRefreshAll() {
      await apiRequest("/api/dashboard");
      await Promise.all([refreshDashboardFn(), refreshPerformanceFn(), refreshHistoryFn()]);
    }

    document.getElementById("backendConfigBtn")?.addEventListener("click", openModal);
    document.getElementById("openBackendConfigSidebarBtn")?.addEventListener("click", openModal);
    document.getElementById("offlineConfigureBtn")?.addEventListener("click", openModal);
    retryBtn?.addEventListener("click", async () => {
      retryBtn.disabled = true;
      retryBtn.textContent = "Reconnecting...";
      try {
        await testAndRefreshAll();
        showToast("Connected to ML backend successfully.", "safe");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        retryBtn.disabled = false;
        retryBtn.textContent = "Retry Connection";
      }
    });
    closeBtn?.addEventListener("click", closeModal);
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeModal();
    });

    resetBtn?.addEventListener("click", async () => {
      try {
        localStorage.removeItem(API_STORAGE_KEY);
      } catch (_err) {
        // Ignore
      }
      input.value = normalizeBaseUrl(window.PHISHGUARD_CONFIG?.apiBaseUrl || "");
      errorBox.classList.add("hidden");
      try {
        await testAndRefreshAll();
        closeModal();
        showToast("Backend URL reset to default and connected.", "safe");
      } catch (err) {
        errorBox.textContent = `Reset to default URL, but connection test failed: ${err.message}`;
        errorBox.classList.remove("hidden");
      }
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errorBox.classList.add("hidden");
      const entered = normalizeBaseUrl(input.value);

      if (entered && !/^https?:\/\/[a-zA-Z0-9.-]+(?::\d+)?(?:\/.*)?$/i.test(entered)) {
        errorBox.textContent = "Please enter a valid http:// or https:// backend URL (or leave empty for same-origin).";
        errorBox.classList.remove("hidden");
        return;
      }

      try {
        if (entered) {
          localStorage.setItem(API_STORAGE_KEY, entered);
        } else {
          localStorage.removeItem(API_STORAGE_KEY);
        }
      } catch (_err) {
        // Ignore storage error
      }

      if (saveBtn) saveBtn.disabled = true;
      if (saveSpinner) saveSpinner.classList.remove("hidden");
      if (saveText) saveText.textContent = "Testing...";

      try {
        await testAndRefreshAll();
        closeModal();
        showToast("Connected to ML backend successfully.", "safe");
      } catch (err) {
        errorBox.textContent = `Saved URL, but connection test failed: ${err.message}`;
        errorBox.classList.remove("hidden");
        await Promise.all([refreshDashboardFn(), refreshPerformanceFn(), refreshHistoryFn()]);
      } finally {
        if (saveBtn) saveBtn.disabled = false;
        if (saveSpinner) saveSpinner.classList.add("hidden");
        if (saveText) saveText.textContent = "Save & Connect";
      }
    });
  }

  // -------------------------------------------------------------------------
  // Bootstrap Navigation & Unified Single-Page Controller
  // -------------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    applyQueryApiOverride();

    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    const toggleBtn = document.getElementById("menuToggleBtn");
    const spaRoot = document.getElementById("spaRoot");
    const viewModeToggleBtn = document.getElementById("viewModeToggleBtn");
    const topbarHeading = document.getElementById("topbarHeading");
    const topbarSubheading = document.getElementById("topbarSubheading");

    let allInOneMode = false;

    function closeSidebar() {
      sidebar?.classList.remove("open");
      backdrop?.classList.remove("open");
    }

    toggleBtn?.addEventListener("click", () => {
      sidebar?.classList.toggle("open");
      backdrop?.classList.toggle("open");
    });
    backdrop?.addEventListener("click", closeSidebar);

    function activateSection(sectionName, updateHash = true) {
      const targetName = SECTION_META[sectionName] ? sectionName : "dashboard";
      const meta = SECTION_META[targetName];

      document.querySelectorAll(".spa-section").forEach((sec) => {
        if (allInOneMode || sec.dataset.section === targetName) {
          sec.classList.remove("spa-hidden");
        } else {
          sec.classList.add("spa-hidden");
        }
      });

      document.querySelectorAll(".sidebar-nav .nav-link").forEach((link) => {
        link.classList.toggle("active", link.dataset.navSection === targetName);
      });

      if (allInOneMode) {
        topbarHeading.textContent = "PhishGuard AI — All-in-One Console";
        topbarSubheading.textContent = "Dashboard, Email Scanner, URL Analyzer, Model Performance, History & About in one view";
        const targetEl = document.querySelector(`.spa-section[data-section="${targetName}"]`);
        targetEl?.scrollIntoView({ behavior: "smooth", block: "start" });
      } else {
        topbarHeading.textContent = meta.heading;
        topbarSubheading.textContent = meta.subheading;
      }

      if (updateHash && window.location.hash !== meta.hash) {
        if (window.history?.replaceState) {
          window.history.replaceState({}, "", meta.hash);
        } else {
          window.location.hash = meta.hash;
        }
      }

      if (targetName === "dashboard") refreshDashboardFn();
      if (targetName === "performance") refreshPerformanceFn();
      if (targetName === "history") refreshHistoryFn();
      closeSidebar();
    }

    document.addEventListener("click", (e) => {
      const navTrigger = e.target.closest("[data-nav-section]");
      if (!navTrigger) return;
      e.preventDefault();
      activateSection(navTrigger.dataset.navSection, true);
    });

    window.addEventListener("hashchange", () => {
      const fromHash = HASH_TO_SECTION[window.location.hash.toLowerCase()];
      if (fromHash) activateSection(fromHash, false);
    });

    viewModeToggleBtn?.addEventListener("click", () => {
      allInOneMode = !allInOneMode;
      spaRoot?.classList.toggle("spa-all-mode", allInOneMode);
      viewModeToggleBtn.textContent = allInOneMode ? "Tabbed Console View" : "View All in One";
      const activeNav = document.querySelector(".sidebar-nav .nav-link.active");
      activateSection(activeNav?.dataset.navSection || "dashboard", false);
    });

    const initialFromHash = HASH_TO_SECTION[window.location.hash.toLowerCase()];
    const initialSection = initialFromHash || spaRoot?.dataset.initialSection || "dashboard";
    activateSection(initialSection, false);

    initBackendConfigModal();
    initDashboard();
    initScanner();
    initUrlAnalyzer();
    initPerformance();
    initHistory();
  });
})();
