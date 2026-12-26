/* AegisDLP — İstemci Etkileşim Katmanı */

const state = {
  highlights: {},
  incidents: [],
  incidentFilter: "ALL",
  searchTimer: null,
};

const el = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/* Sayacı akıcı animasyonla güncelle */
function animateCounter(node, target) {
  const start = Number(node.dataset.val || 0);
  const end = Number(target || 0);
  node.dataset.val = String(end);
  if (start === end) {
    node.textContent = String(end);
    return;
  }
  const duration = 350;
  const startTime = performance.now();
  function step(now) {
    const t = Math.min((now - startTime) / duration, 1);
    const eased = 1 - Math.pow(1 - t, 3);
    node.textContent = String(Math.round(start + (end - start) * eased));
    if (t < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

async function loadHealth() {
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    const ok = data.status === "ok" && data.ml_model_loaded;
    el("healthText").textContent = ok
      ? "Motor Aktif • ML Model Hazır"
      : "Motor Aktif • ML Yüklenmedi";
  } catch {
    el("healthText").textContent = "Bağlantı Hatası";
  }
}

async function loadStats() {
  try {
    const res = await fetch("/api/stats");
    const st = await res.json();
    animateCounter(el("kpiTotal"), st.total_scanned);
    animateCounter(el("kpiAllow"), st.decision_distribution?.ALLOW ?? 0);
    animateCounter(el("kpiReview"), st.decision_distribution?.REVIEW ?? 0);
    animateCounter(el("kpiQuarantine"), st.decision_distribution?.QUARANTINE ?? 0);
  } catch {
    // Sessiz geç
  }
}

async function loadFiles(query = "") {
  const list = el("fileList");
  const qs = new URLSearchParams({ limit: "36" });
  if (query) qs.set("q", query);
  try {
    const res = await fetch(`/api/files?${qs.toString()}`);
    const data = await res.json();
    state.highlights = data.highlights || {};
    el("kpiFilesMeta").textContent = `${data.total_available} sentetik doküman hazır`;

    if (!data.files.length) {
      list.innerHTML = `<div class="empty-muted">Eşleşen sentetik dosya bulunamadı.</div>`;
      return;
    }

    list.innerHTML = data.files
      .map((name) => {
        const dot = name.lastIndexOf(".");
        const ext = dot >= 0 ? name.slice(dot) : "";
        return `
          <button type="button" class="file-item" data-file="${escapeHtml(name)}">
            <span>${escapeHtml(name)}</span>
            <span class="file-ext">${escapeHtml(ext)}</span>
          </button>
        `;
      })
      .join("");

    list.querySelectorAll(".file-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        el("filenameInput").value = btn.dataset.file;
        runScan(btn.dataset.file);
      });
    });
  } catch {
    list.innerHTML = `<div class="empty-muted">Dosya listesi alınamadı.</div>`;
  }
}

async function runScan(filename) {
  const trimmed = String(filename || "").trim();
  if (!trimmed) return;

  const btn = el("scanSubmitBtn");
  const applyQuarantine = el("quarantineToggle").checked;
  btn.disabled = true;
  btn.querySelector(".btn-label").textContent = "Taranıyor...";

  try {
    const res = await fetch(`/api/scan?apply_quarantine=${applyQuarantine ? "true" : "false"}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename: trimmed }),
    });
    const data = await res.json();

    if (!res.ok) {
      renderBlocked(res.status, data);
    } else {
      renderResult(data);
      await Promise.all([loadStats(), loadIncidents(), loadQuarantineLog()]);
      if (data.quarantined) {
        loadFiles(el("fileSearchInput").value.trim());
      }
    }
  } catch {
    renderBlocked(500, {
      error_code: "NETWORK_ERROR",
      detail: "Sunucu ile bağlantı kurulamadı.",
    });
  } finally {
    btn.disabled = false;
    btn.querySelector(".btn-label").textContent = "Analiz Et";
  }
}

function renderBlocked(status, data) {
  el("resultEmpty").classList.add("hidden");
  el("resultContent").classList.add("hidden");
  el("blockedView").classList.remove("hidden");

  el("blockedCode").textContent = `${status} • ${data.error_code || "VALIDATION_ERROR"}`;
  el("blockedTitle").textContent =
    status === 403
      ? "Güvenlik Duvarı İsteği Engelledi"
      : status === 404
        ? "Dosya Bulunamadı"
        : "Dosya Doğrulama Hatası";
  el("blockedMessage").textContent = data.detail || "İstek güvenli biçimde reddedildi.";
  el("blockedMeta").textContent = `HTTP ${status} • Kontrollü hata yanıtı — sistem yolu veya hassas veri sızdırılmadı`;
}

function renderResult(data) {
  el("resultEmpty").classList.add("hidden");
  el("blockedView").classList.add("hidden");
  el("resultContent").classList.remove("hidden");

  const score = Number(data.risk_score || 0);
  const level = data.risk_level || "LOW";
  const decision = data.decision || "ALLOW";

  // SVG dairesel risk göstergesi (çevre = 2 * pi * 88 ≈ 552.9)
  const circumference = 553;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;
  const progress = el("gaugeProgress");
  const gradId = level === "HIGH" ? "gaugeHigh" : level === "MEDIUM" ? "gaugeMed" : "gaugeLow";
  progress.style.stroke = `url(#${gradId})`;
  progress.style.strokeDashoffset = String(offset);

  const levelColor =
    level === "HIGH" ? "var(--rose)" : level === "MEDIUM" ? "var(--amber)" : "var(--emerald)";
  el("resScore").textContent = String(score);
  el("resScore").style.color = levelColor;
  el("resLevel").textContent = level;
  el("resLevel").style.color = levelColor;

  const badge = el("resDecisionBadge");
  badge.textContent = decision;
  badge.className = `decision-badge badge-${decision}`;

  el("resFilename").textContent = data.filename;
  el("resMetaChips").innerHTML = `
    <span class="meta-chip">${escapeHtml(data.file_type)}</span>
    <span class="meta-chip">${escapeHtml(data.file_size)} byte</span>
    <span class="meta-chip">Kural: ${escapeHtml(data.rule_based_label)}</span>
    <span class="meta-chip">${formatTime(data.timestamp)}</span>
  `;

  const mlPred = data.ml_prediction || "N/A";
  const mlProb =
    typeof data.ml_sensitive_probability === "number"
      ? `%${(data.ml_sensitive_probability * 100).toFixed(1)} SENSITIVE olasılığı`
      : "Model kapalı";
  el("resMlPred").textContent = mlPred;
  el("resMlPred").style.color = mlPred === "SENSITIVE" ? "var(--rose)" : "var(--emerald)";
  el("resMlProb").textContent = mlProb;

  const agrees = mlPred === data.rule_based_label;
  el("resAgreement").textContent =
    mlPred === "N/A"
      ? "-"
      : agrees
        ? "✓ Kural motoruyla uyumlu"
        : "⚡ Kural motorundan farklı tahmin!";
  el("resAgreement").style.color = agrees ? "var(--cyan)" : "var(--amber)";

  el("resReason").textContent = data.reason || "";

  const qBanner = el("resQuarantineBanner");
  if (data.quarantined) {
    qBanner.classList.remove("hidden");
    qBanner.textContent = `⬢ Dosya karantinaya taşındı → ${data.quarantine_path}`;
  } else if (data.quarantine_error) {
    qBanner.classList.remove("hidden");
    qBanner.textContent = `⚠ Karantina uyarısı: ${data.quarantine_error}`;
  } else {
    qBanner.classList.add("hidden");
  }

  // Skor kırılımı barları
  const bd = data.score_breakdown || {};
  const perRule = bd.per_rule_points || {};
  const rows = Object.entries(perRule).map(([k, v]) => ({
    label: k,
    val: Number(v),
    cls: v >= 40 ? "fill-danger" : v >= 20 ? "fill-warn" : "",
  }));
  if (bd.co_occurrence_bonus) {
    rows.push({ label: "Birlikte Bulunma Bonusu", val: Number(bd.co_occurrence_bonus), cls: "fill-warn" });
  }
  if (bd.keyword_amplifier) {
    rows.push({ label: "Gizlilik Çarpanı", val: Number(bd.keyword_amplifier), cls: "fill-danger" });
  }

  el("resRawTotal").textContent = `Ham: ${bd.raw_total ?? 0} → Nihai: ${score}`;
  el("resBreakdown").innerHTML = rows.length
    ? rows
        .map(
          (r) => `
        <div class="bar-row">
          <span>${escapeHtml(r.label)}</span>
          <div class="bar-track"><div class="bar-fill ${r.cls}" style="width:${Math.min(100, (r.val / 80) * 100)}%"></div></div>
          <span class="bar-val">+${r.val}</span>
        </div>
      `
        )
        .join("")
    : `<div class="empty-muted" style="padding:8px 0;">Risk puanı ekleyen hiçbir bulgu yok (0 puan).</div>`;

  // Maskeli bulgular
  const findings = data.findings || [];
  el("resFindingsCount").textContent = `${findings.length} kural`;
  el("resFindings").innerHTML = findings.length
    ? findings
        .map(
          (f) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="finding-title mono">${escapeHtml(f.rule_id)} · ${escapeHtml(f.type)} (${escapeHtml(f.count)}x)</span>
            <span class="sev-tag sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
          </div>
          <p class="finding-reason">${escapeHtml(f.reason)}</p>
          <div class="mask-pills">
            ${(f.masked_samples || [])
              .map((m) => `<span class="mask-pill">${escapeHtml(m)}</span>`)
              .join("")}
          </div>
        </div>
      `
        )
        .join("")
    : `<div class="empty-muted" style="padding:10px 0;">Doküman temiz — hassas veri örüntüsü tespit edilmedi.</div>`;
}

async function loadIncidents() {
  try {
    const res = await fetch("/api/incidents");
    const data = await res.json();
    state.incidents = data.incidents || [];
    el("incidentBadge").textContent = String(state.incidents.length);
    renderIncidents();
  } catch {
    // Sessiz geç
  }
}

function renderIncidents() {
  const body = el("incidentsBody");
  const filtered =
    state.incidentFilter === "ALL"
      ? state.incidents
      : state.incidents.filter((item) => item.decision === state.incidentFilter);

  if (!filtered.length) {
    body.innerHTML = `<tr><td colspan="6" class="empty-cell">Bu filtreye uyan olay kaydı bulunmuyor.</td></tr>`;
    return;
  }

  body.innerHTML = filtered
    .slice()
    .reverse()
    .map(
      (inc) => `
      <tr>
        <td class="mono">${escapeHtml(inc.filename)}</td>
        <td class="mono"><strong>${escapeHtml(inc.risk_score)}</strong></td>
        <td><span class="decision-badge badge-${escapeHtml(inc.decision)}">${escapeHtml(inc.decision)}</span></td>
        <td>${(inc.detected_types || []).map((t) => `<span class="meta-chip">${escapeHtml(t)}</span>`).join(" ")}</td>
        <td class="mono">${escapeHtml(inc.ml_prediction || "-")}</td>
        <td class="mono">${formatTime(inc.timestamp)}</td>
      </tr>
    `
    )
    .join("");
}

async function loadQuarantineLog() {
  try {
    const res = await fetch("/api/quarantine-log");
    const data = await res.json();
    el("quarantineBadge").textContent = String(data.total_entries || 0);
    const body = el("quarantineBody");
    if (!data.entries.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">Henüz karantinaya taşınmış dosya yok. Otomatik karantina anahtarını açıp yüksek riskli bir dosya tarayabilirsin.</td></tr>`;
      return;
    }
    body.innerHTML = data.entries
      .map(
        (e) => `
        <tr>
          <td class="mono">${escapeHtml(e.original_filename)}</td>
          <td class="mono">${escapeHtml(e.quarantined_filename)}</td>
          <td class="mono"><strong>${escapeHtml(e.risk_score)}</strong></td>
          <td>${(e.triggered_rules || []).map((r) => `<span class="meta-chip">${escapeHtml(r)}</span>`).join(" ")}</td>
          <td style="color:var(--text-dim);font-size:0.76rem;">${escapeHtml(e.reason)}</td>
          <td class="mono">${formatTime(e.timestamp)}</td>
        </tr>
      `
      )
      .join("");
  } catch {
    // Sessiz geç
  }
}

async function loadAnalytics() {
  const container = el("analyticsContainer");
  try {
    const res = await fetch("/api/analytics");
    const data = await res.json();
    const ps = data.pandas_summary;
    const ml = data.ml_metrics;
    const comp = data.comparison;
    const fp = data.false_positives || [];

    if (!ps || !ml || !comp) {
      container.innerHTML = `<div class="glass-card panel-pad empty-muted">Raporlar henüz oluşturulmamış. Önce <code>python main.py</code> çalıştırın.</div>`;
      return;
    }

    const rf = ml.random_forest_metrics;
    const dt = ml.decision_tree_metrics;
    const rb = comp.rule_based_metrics;
    const topFeatures = (ml.feature_importance || []).slice(0, 8);
    const maxImp = Math.max(...topFeatures.map((f) => f.importance), 0.01);
    const maxRule = Math.max(...ps.top_triggered_rules.map((r) => r.triggered_document_count), 1);

    container.innerHTML = `
      <div class="glass-card panel-pad span-2">
        <div class="section-head">
          <div>
            <h2>Model &amp; Rule-Based Performans Karşılaştırması</h2>
            <p class="panel-sub">Aynı ayrık test kümesi (${comp.test_document_count} doküman) • Uyum oranı: <strong>%${comp.agreement_rate_pct}</strong> (${comp.disagreement_count} uyuşmazlık)</p>
          </div>
          <span class="mono-tag">Sızıntısız Split ✓</span>
        </div>
        <div class="metric-cards">
          ${renderModelCard("Random Forest (Ana)", rf, true, "En İyi")}
          ${renderModelCard("Decision Tree (Temel)", dt, false, "Yorumlanabilir")}
          ${renderModelCard("Rule-Based (risk ≥ 30)", rb, false, "Kural Tabanlı")}
        </div>
      </div>

      <div class="glass-card panel-pad">
        <div class="section-head"><h2>En Önemli 8 Özellik</h2><span class="mono-tag">Feature Importance</span></div>
        <div class="breakdown-bars">
          ${topFeatures
            .map(
              (f) => `
            <div class="bar-row">
              <span class="mono" style="font-size:0.72rem;">${escapeHtml(f.feature)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(f.importance / maxImp) * 100}%"></div></div>
              <span class="bar-val">${f.importance.toFixed(3)}</span>
            </div>
          `
            )
            .join("")}
        </div>
      </div>

      <div class="glass-card panel-pad">
        <div class="section-head"><h2>En Sık Tetiklenen Kurallar</h2><span class="mono-tag">${ps.total_documents_analyzed} doküman</span></div>
        <div class="breakdown-bars">
          ${ps.top_triggered_rules
            .map(
              (r) => `
            <div class="bar-row">
              <span class="mono" style="font-size:0.72rem;">${escapeHtml(r.rule_id)} · ${escapeHtml(r.rule_name.replace("_DETECTION", ""))}</span>
              <div class="bar-track"><div class="bar-fill fill-warn" style="width:${(r.triggered_document_count / maxRule) * 100}%"></div></div>
              <span class="bar-val">${r.triggered_document_count}</span>
            </div>
          `
            )
            .join("")}
        </div>
      </div>

      <div class="glass-card panel-pad">
        <div class="section-head"><h2>Rule-Based vs ML Uyuşmazlıkları</h2><span class="mono-tag">${comp.disagreement_count} kayıt</span></div>
        <div class="disagree-list">
          ${(comp.disagreement_examples || [])
            .slice(0, 4)
            .map(
              (d) => `
            <div class="disagree-card">
              <div class="finding-head">
                <span class="mono" style="font-size:0.75rem;">${escapeHtml(d.filename)}</span>
                <span class="meta-chip">Gerçek: <strong>${escapeHtml(d.true_label)}</strong></span>
              </div>
              <p>${escapeHtml(d.explanation)}</p>
            </div>
          `
            )
            .join("")}
        </div>
      </div>

      <div class="glass-card panel-pad">
        <div class="section-head"><h2>False Positive İyileştirmeleri</h2><span class="mono-tag">${fp.length} vaka</span></div>
        <div class="fp-list">
          ${fp
            .map(
              (item) => `
            <div class="fp-card">
              <div class="finding-head">
                <span class="mono" style="font-size:0.76rem;">${escapeHtml(item.case_id)} · ${escapeHtml(item.category)}</span>
                <span class="sev-tag sev-LOW">${item.naive_count} → ${item.improved_count}</span>
              </div>
              <p class="mono" style="font-size:0.72rem;color:var(--text);">"${escapeHtml(item.sample_text)}"</p>
              <p>${escapeHtml(item.improvement)}</p>
            </div>
          `
            )
            .join("")}
        </div>
      </div>

      <div class="glass-card panel-pad span-2">
        <div class="section-head"><h2>Üretilen Analiz Grafikleri</h2><span class="mono-tag">output/*.png</span></div>
        <div class="chart-gallery">
          <div class="chart-thumb"><img src="/output-charts/pandas_analysis_dashboard.png" alt="Pandas Analiz Özeti" /></div>
          <div class="chart-thumb"><img src="/output-charts/confusion_matrix_comparison.png" alt="Confusion Matrix Karşılaştırması" /></div>
          <div class="chart-thumb"><img src="/output-charts/feature_importance.png" alt="Feature Importance Grafiği" /></div>
        </div>
      </div>
    `;
  } catch {
    container.innerHTML = `<div class="glass-card panel-pad empty-muted">Analiz verileri yüklenemedi.</div>`;
  }
}

function renderModelCard(title, metrics, winner, tag) {
  return `
    <div class="model-card ${winner ? "winner" : ""}">
      <h4>
        <span>${escapeHtml(title)}</span>
        <span class="sev-tag ${winner ? "sev-LOW" : "sev-MEDIUM"}">${escapeHtml(tag)}</span>
      </h4>
      <div class="mini-metrics">
        <div class="mini-metric"><span>Accuracy</span><strong>${metrics.accuracy.toFixed(4)}</strong></div>
        <div class="mini-metric"><span>Precision</span><strong>${metrics.precision.toFixed(4)}</strong></div>
        <div class="mini-metric"><span>Recall</span><strong>${metrics.recall.toFixed(4)}</strong></div>
        <div class="mini-metric"><span>F1 Score</span><strong>${metrics.f1.toFixed(4)}</strong></div>
      </div>
    </div>
  `;
}

/* Sekme ve Olay Dinleyicileri */
function bindEvents() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      el(`panel-${btn.dataset.tab}`).classList.add("active");
    });
  });

  el("scanForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(el("filenameInput").value);
  });

  el("fileSearchInput").addEventListener("input", (e) => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(() => loadFiles(e.target.value.trim()), 200);
  });

  document.querySelectorAll(".scenario-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const literal = chip.dataset.literal;
      const scenarioKey = chip.dataset.scenario;
      const target = literal || state.highlights[scenarioKey];
      if (!target) return;
      el("filenameInput").value = target;
      runScan(target);
    });
  });

  document.querySelectorAll("[data-inc-filter]").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("[data-inc-filter]").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.incidentFilter = pill.dataset.incFilter;
      renderIncidents();
    });
  });

  el("refreshQuarantineBtn").addEventListener("click", loadQuarantineLog);
}

/* Başlat */
bindEvents();
loadHealth();
loadStats();
loadFiles();
loadIncidents();
loadQuarantineLog();
loadAnalytics();
