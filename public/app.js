(() => {
  const state = {
    scenarios: [],
    activeScenarioId: null,
    lastRun: null,
    uploadedFile: null,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getLLMHeaders() {
    const provider = sessionStorage.getItem("mal_llm_provider") || "auto";
    const key = sessionStorage.getItem("mal_llm_key") || "";
    const model = sessionStorage.getItem("mal_llm_model") || "";
    const headers = {};
    if (provider && provider !== "auto") headers["X-LLM-Provider"] = provider;
    if (key) headers["X-LLM-Key"] = key;
    if (model) headers["X-LLM-Model"] = model;
    return headers;
  }

  function severityClass(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "block") return "badge-critical";
    if (s === "high") return "badge-high";
    if (s === "medium" || s === "warn") return "badge-medium";
    if (s === "low") return "badge-low";
    return "badge-pass";
  }

  function updateLineCount() {
    const lines = ($("code-input").value || "").split("\n").length;
    $("code-line-count").textContent = `${lines} lines`;
  }

  async function loadHealth() {
    try {
      const resp = await fetch("/api/health", { headers: getLLMHeaders() });
      const data = await resp.json();
      const bVer = data.scanners?.bandit || "active";
      const dsVer = data.scanners?.detect_secrets || "active";
      $("health-scanners").textContent = `Bandit ${bVer} · detect-secrets ${dsVer}`;
      $("health-llm").textContent = data.llm_router?.label || "Router Ready";
      const banner = $("fallback-banner");
      if (banner) {
        banner.classList.toggle("hidden", data.llm_router?.mode === "live_llm");
      }
    } catch {
      $("health-llm").textContent = "Backend Unreachable";
    }
  }

  async function loadScenarios() {
    const resp = await fetch("/api/scenarios");
    const data = await resp.json();
    state.scenarios = data.scenarios || [];
    const grid = $("scenario-grid");
    grid.innerHTML = "";

    state.scenarios.forEach((sc, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scenario-card";
      btn.dataset.id = sc.id;
      btn.innerHTML = `
        <span class="scenario-badge tone-${escapeHtml(sc.badge_tone)}">${escapeHtml(sc.badge)}</span>
        <div class="scenario-title">${escapeHtml(sc.title)}</div>
        <div class="scenario-domain">${escapeHtml(sc.service_domain)} · <code>${escapeHtml(sc.filename)}</code></div>
      `;
      btn.addEventListener("click", () => selectScenario(sc.id));
      grid.appendChild(btn);
      if (idx === 0) selectScenario(sc.id);
    });
  }

  function selectScenario(id) {
    const sc = state.scenarios.find((s) => s.id === id);
    if (!sc) return;
    state.activeScenarioId = id;
    state.uploadedFile = null;
    $("prompt-input").value = sc.prompt;
    $("code-input").value = sc.code;
    $("filename-input").value = sc.filename;
    $("guardrail-toggle").checked = false;

    const sel = $("domain-select");
    if (![...sel.options].some((o) => o.value === sc.service_domain)) {
      const opt = document.createElement("option");
      opt.value = sc.service_domain;
      opt.textContent = sc.service_domain;
      sel.appendChild(opt);
    }
    sel.value = sc.service_domain;

    document.querySelectorAll(".scenario-card").forEach((el) => {
      el.classList.toggle("active", el.dataset.id === id);
    });
    updateLineCount();
  }

  function setStepperRunning(isRunning) {
    for (let i = 1; i <= 6; i++) {
      const node = $(`node-${i}`);
      const badge = $(`badge-${i}`);
      node.classList.toggle("running", isRunning);
      if (isRunning) {
        badge.className = "stage-badge badge-warn";
        badge.textContent = "RUNNING…";
        $(`lat-${i}`).textContent = "…";
      }
    }
  }

  async function runPipeline(opts = {}) {
    const prompt = $("prompt-input").value.trim();
    const code = $("code-input").value;
    const filename = $("filename-input").value.trim() || "service.py";
    const serviceDomain = $("domain-select").value;
    const applyGuardrails = $("guardrail-toggle").checked;
    const generateFromPrompt = Boolean(opts.generateFromPrompt || !code.trim());

    if (!prompt) {
      alert("Please enter a developer or coding agent prompt first.");
      return;
    }

    $("btn-run-pipeline").disabled = true;
    $("btn-run-pipeline").textContent = "Running Real SAST, Secrets & AI Triage…";
    setStepperRunning(true);

    try {
      let resp;
      if (state.uploadedFile && !opts.ignoreUpload) {
        const fd = new FormData();
        fd.append("file", state.uploadedFile);
        fd.append("prompt", prompt);
        fd.append("service_domain", serviceDomain);
        resp = await fetch("/api/pipeline/upload", {
          method: "POST",
          headers: getLLMHeaders(),
          body: fd,
        });
      } else {
        resp = await fetch("/api/pipeline/run", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...getLLMHeaders(),
          },
          body: JSON.stringify({
            prompt,
            code: generateFromPrompt ? null : code,
            filename,
            service_domain: serviceDomain,
            generate_from_prompt: generateFromPrompt,
            apply_prompt_guardrails: applyGuardrails,
            scenario_id: state.activeScenarioId,
          }),
        });
      }

      if (!resp.ok) {
        const err = await resp.text();
        throw new Error(`Pipeline failed (${resp.status}): ${err}`);
      }

      const data = await resp.json();
      state.lastRun = data;
      if (generateFromPrompt) {
        $("code-input").value = data.stage_2_code_generation.code;
        updateLineCount();
      }
      renderResults(data);
    } catch (err) {
      alert(err.message || "Error running pipeline.");
      setStepperRunning(false);
    } finally {
      $("btn-run-pipeline").disabled = false;
      $("btn-run-pipeline").textContent = "Run Full 6-Stage Security Pipeline";
    }
  }

  async function generateCodeOnly() {
    const prompt = $("prompt-input").value.trim();
    if (!prompt) {
      alert("Enter a prompt to generate code.");
      return;
    }
    $("btn-codegen").disabled = true;
    $("btn-codegen").textContent = "Generating…";
    try {
      const resp = await fetch("/api/stage/codegen", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getLLMHeaders(),
        },
        body: JSON.stringify({
          prompt,
          filename: $("filename-input").value.trim() || "service_endpoint.py",
          service_domain: $("domain-select").value,
          apply_prompt_guardrails: $("guardrail-toggle").checked,
        }),
      });
      const data = await resp.json();
      state.activeScenarioId = null;
      state.uploadedFile = null;
      $("code-input").value = data.code || "";
      updateLineCount();
    } catch (e) {
      alert("Code generation failed: " + e.message);
    } finally {
      $("btn-codegen").disabled = false;
      $("btn-codegen").textContent = "Generate Code from Prompt";
    }
  }

  function renderResults(data) {
    setStepperRunning(false);
    $("results-root").classList.remove("hidden");

    const s1 = data.stage_1_prompt_intake;
    const s2 = data.stage_2_code_generation;
    const s3 = data.stage_3_security_scan;
    const s4 = data.stage_4_risk_triage;
    const s5 = data.stage_5_merge_gate;
    const s6 = data.stage_6_production_signal;

    $("run-summary-meta").textContent = `Run ${data.run_id} completed in ${data.total_latency_ms} ms · Decision: ${s5.decision}`;

    // Stepper updates
    const setNode = (idx, text, cls, ms) => {
      const b = $(`badge-${idx}`);
      b.textContent = text;
      b.className = `stage-badge ${cls}`;
      $(`lat-${idx}`).textContent = `${ms} ms`;
    };
    setNode(1, `${s1.risk_level.toUpperCase()} (${s1.risk_score})`, severityClass(s1.risk_level), s1.latency_ms);
    setNode(2, `${s2.line_count} LOC`, "badge-slate", s2.latency_ms);
    setNode(
      3,
      s3.total_findings > 0 ? `${s3.total_findings} FINDINGS` : "0 FINDINGS",
      s3.total_findings > 0 ? "badge-high" : "badge-pass",
      s3.latency_ms
    );
    setNode(4, s4.merge_recommendation.toUpperCase(), severityClass(s4.merge_recommendation), s4.latency_ms);
    setNode(5, s5.decision, severityClass(s5.decision), s5.latency_ms);
    setNode(
      6,
      s6.deployment_state === "HALTED_AT_MERGE_GATE" ? "HALTED" : s6.deployment_state === "CANARY_DEPLOYED_5_PCT" ? "CANARY 5%" : "MONITORED",
      s5.decision === "BLOCK" ? "badge-critical" : s5.decision === "WARN" ? "badge-warn" : "badge-pass",
      s6.latency_ms
    );

    // Stage 5: Gated Merge Decision Banner & Remediation Brief
    const stateCls = s5.decision === "BLOCK" ? "state-block" : s5.decision === "WARN" ? "state-warn" : "state-pass";
    $("gate-banner").className = `gate-banner ${stateCls}`;
    $("gate-stamp").className = `gate-stamp ${stateCls}`;
    $("gate-stamp").textContent = s5.decision === "BLOCK" ? "MERGE BLOCKED" : s5.decision === "WARN" ? "MERGE WARNED" : "MERGE APPROVED";
    $("gate-headline").textContent =
      s5.remediation_brief?.headline ||
      "Merge Approved — Zero Critical or High Findings Detected";
    $("gate-subtext").textContent =
      s5.remediation_brief?.plain_english_summary ||
      `Policy ${s5.policy_id} passed cleanly for ${s2.filename}. Artifact is cleared for progressive deployment with continuous runtime monitoring.`;
    $("gate-receipt").textContent = `Exit ${s5.ci_exit_code} · Audit SHA-256: ${s5.audit_receipt_sha256.slice(0, 18)}…`;

    if (s5.remediation_brief) {
      $("remediation-container").classList.remove("hidden");
      $("remediation-summary").textContent = s5.remediation_brief.plain_english_summary;
      $("remediation-mal-context").innerHTML = `<strong>Why This Matters at Mal (CBUAE &amp; Shariah Impact):</strong> ${escapeHtml(s5.remediation_brief.why_it_matters_at_mal)}`;
      $("remediation-steps").innerHTML = s5.remediation_brief.steps
        .map(
          (st) => `
          <div class="step-item">
            <div class="step-index">${st.priority}</div>
            <div>
              <div class="step-issue">[${escapeHtml(st.severity)}] ${escapeHtml(st.plain_english_issue)}</div>
              <div class="step-fix"><strong>Fix:</strong> ${escapeHtml(st.how_to_fix)}</div>
            </div>
          </div>`
        )
        .join("");
      $("remediation-patch-code").textContent = s5.remediation_brief.secure_code_patch;
      $("remediation-agent-prompt").textContent = s5.remediation_brief.agent_self_heal_prompt;
    } else {
      $("remediation-container").classList.add("hidden");
    }

    // Stage 1: Prompt Intake
    $("s1-risk-pill").textContent = `${s1.risk_level.toUpperCase()} RISK`;
    $("s1-risk-pill").className = `badge-pill ${severityClass(s1.risk_level)}`;
    $("s1-score-val").textContent = `${s1.risk_score} / 100`;
    const fill = $("s1-score-fill");
    fill.style.width = `${s1.risk_score}%`;
    fill.style.background =
      s1.risk_score >= 75 ? "var(--critical)" : s1.risk_score >= 45 ? "var(--high)" : s1.risk_score >= 20 ? "var(--medium)" : "var(--emerald)";
    $("s1-explanation").textContent = s1.explanation;
    $("s1-islamic-precheck").innerHTML = `<strong>Islamic Finance &amp; CBUAE Pre-Check:</strong> ${escapeHtml(s1.islamic_finance_precheck)}`;
    $("s1-flags-list").innerHTML =
      s1.flagged_patterns.length === 0
        ? `<div class="clean-empty">No insecure prompt directives detected (no auth bypass, secret hardcoding, or unvalidated SQL/shell intent).</div>`
        : s1.flagged_patterns
            .map(
              (fl) => `
            <div class="flag-card">
              <div class="flag-top">
                <span class="flag-cat">${escapeHtml(fl.category)}</span>
                <span class="badge-pill ${severityClass(fl.severity)}">${escapeHtml(fl.severity)}</span>
              </div>
              <div class="small muted">${escapeHtml(fl.evidence)} · <span class="mono">${escapeHtml(fl.predicted_cwe)}</span></div>
              <div class="small mt-8" style="color:#a7f3d0;"><strong>Guardrail:</strong> ${escapeHtml(fl.mitigation)}</div>
            </div>`
            )
            .join("");
    $("s1-hardened-prompt").textContent = s1.hardened_prompt;
    $("s1-engine").textContent = `Classifier Engine: ${s1.engine_used} (${s1.latency_ms} ms)`;

    // Stage 2: Code Gen
    $("s2-source-mode").textContent = s2.source_mode.replace(/_/g, " ").toUpperCase();
    const pr = s2.simulated_pr || {};
    $("s2-pr-meta").innerHTML = `
      <div class="kv-box"><div class="kv-k">Simulated PR</div><div class="kv-v">#${escapeHtml(pr.pr_number)} → ${escapeHtml(pr.target_branch)}</div></div>
      <div class="kv-box"><div class="kv-k">Agent Branch</div><div class="kv-v">${escapeHtml(pr.branch)}</div></div>
      <div class="kv-box"><div class="kv-k">Coding Agent</div><div class="kv-v">${escapeHtml(s2.agent_id)}</div></div>
      <div class="kv-box"><div class="kv-k">Guardrails Injected</div><div class="kv-v">${pr.guardrails_applied ? "YES" : "NO"} · ${escapeHtml(s2.language)}</div></div>
    `;
    $("s2-filename").textContent = s2.filename;
    $("s2-sha").textContent = `sha256: ${s2.sha256.slice(0, 16)}…`;
    $("s2-code-preview").textContent = s2.code;
    $("s2-engine").textContent = `Artifact Engine: ${s2.engine_used} (${s2.latency_ms} ms)`;

    // Stage 3: Automated Security Scan
    $("s3-tools-bar").innerHTML = s3.tools_executed
      .map(
        (t) =>
          `<span class="pill ${t.findings_count > 0 ? "badge-high" : "pill-emerald"}">${escapeHtml(t.name)} v${escapeHtml(t.version)} (${t.findings_count} · ${t.duration_ms}ms)</span>`
      )
      .join("");

    if (s3.findings.length === 0) {
      $("s3-findings-wrap").innerHTML = `<div class="clean-empty">Real Bandit AST SAST, detect-secrets engine, and Mal FinTech policy rules executed cleanly with <strong>0 findings</strong>.</div>`;
    } else {
      $("s3-findings-wrap").innerHTML = `
        <table class="scan-table">
          <thead>
            <tr>
              <th>Tool Raw Severity</th>
              <th>Mal Policy Rating</th>
              <th>Tool &amp; Rule</th>
              <th>CWE</th>
              <th>Line</th>
              <th>Finding &amp; Code Evidence</th>
            </tr>
          </thead>
          <tbody>
            ${s3.findings
              .map(
                (f) => `
              <tr>
                <td><span class="badge-pill ${severityClass(f.raw_severity)}">${escapeHtml(f.raw_severity)}</span></td>
                <td>
                  <span class="badge-pill ${severityClass(f.mal_severity)}">${escapeHtml(f.mal_severity)}</span>
                  ${f.elevation_reason ? `<div class="small muted mt-8" title="${escapeHtml(f.elevation_reason)}">Elevated by Mal Policy</div>` : ""}
                </td>
                <td>
                  <div style="font-weight:600;">${escapeHtml(f.tool)}</div>
                  <div class="mono small muted">${escapeHtml(f.rule_id)} · ${escapeHtml(f.rule_name)}</div>
                </td>
                <td class="mono">${
                  f.cwe_link
                    ? `<a href="${escapeHtml(f.cwe_link)}" target="_blank" rel="noopener" style="color:#93c5fd;">${escapeHtml(f.cwe_id)}</a>`
                    : escapeHtml(f.cwe_id)
                }</td>
                <td class="mono">L${f.line_number}</td>
                <td>
                  <div>${escapeHtml(f.message)}</div>
                  <code class="snippet-inline">${escapeHtml(f.code_snippet)}</code>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>`;
    }
    $("s3-raw-json").textContent = JSON.stringify(s3.raw_tool_outputs, null, 2);

    // Stage 4: AI Triage & Structured JSON
    $("s4-overall-islamic").innerHTML = `<strong>Mal Islamic Finance &amp; Regulatory Context:</strong> ${escapeHtml(s4.islamic_finance_context_note)}`;
    $("s4-engine").textContent = s4.triage_engine;

    if (s4.findings.length === 0) {
      $("s4-triaged-list").innerHTML = `<div class="clean-empty">Zero triaged vulnerabilities. Merge recommendation: <strong>${escapeHtml(s4.merge_recommendation.toUpperCase())}</strong>.</div>`;
    } else {
      $("s4-triaged-list").innerHTML = s4.findings
        .map(
          (tf) => `
          <div class="triage-card">
            <div class="triage-card-head">
              <div class="triage-title">${escapeHtml(tf.title)} (L${tf.line_number})</div>
              <div class="btn-row">
                <span class="badge-pill ${severityClass(tf.severity)}">${escapeHtml(tf.severity)}</span>
                <span class="badge-pill ${severityClass(tf.merge_recommendation)}">rec: ${escapeHtml(tf.merge_recommendation)}</span>
              </div>
            </div>
            <div class="triage-cwe">${escapeHtml(tf.cwe_reference)}</div>
            <div class="small muted">${escapeHtml(tf.exploitability_rationale)}</div>
            <div class="triage-note"><strong>Islamic Finance Note:</strong> ${escapeHtml(tf.islamic_finance_context_note)}</div>
          </div>`
        )
        .join("");
    }
    $("s4-json-view").textContent = JSON.stringify(s4, null, 2);

    // Stage 6: Production Signal
    $("s6-state-pill").textContent = s6.deployment_state.replace(/_/g, " ");
    $("s6-state-pill").className = `badge-pill ${s5.decision === "BLOCK" ? "badge-critical" : s5.decision === "WARN" ? "badge-warn" : "badge-pass"}`;
    $("s6-blast-radius").textContent = `${s6.production_blast_radius} — ${s6.next_action}`;
    $("s6-monitors-grid").innerHTML = s6.runtime_monitors
      .map(
        (m) => `
        <div class="monitor-card">
          <div class="monitor-top">
            <span class="monitor-name">${escapeHtml(m.control)}</span>
            <span class="badge-pill ${m.state.includes("ENFORCED") || m.state.includes("PASS") || m.state.includes("HEALTHY") || m.state.includes("ACTIVE") || m.state.includes("LOGGED") ? "badge-pass" : "badge-warn"}">${escapeHtml(m.state)}</span>
          </div>
          <div class="monitor-detail">${escapeHtml(m.detail)}</div>
        </div>`
      )
      .join("");
    $("s6-pentest-json").textContent = JSON.stringify(s6.autonomous_pentest_dispatch, null, 2);
    $("s6-audit-json").textContent = JSON.stringify(s6.cbuae_audit_event, null, 2);

    $("panel-stage-5").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // Event bindings
  $("btn-run-pipeline").addEventListener("click", () => runPipeline());
  $("btn-codegen").addEventListener("click", generateCodeOnly);
  $("code-input").addEventListener("input", () => {
    state.uploadedFile = null;
    updateLineCount();
  });

  $("btn-clear-custom").addEventListener("click", () => {
    state.activeScenarioId = null;
    state.uploadedFile = null;
    document.querySelectorAll(".scenario-card").forEach((el) => el.classList.remove("active"));
    $("prompt-input").value = "";
    $("code-input").value = "";
    $("filename-input").value = "custom_service.py";
    updateLineCount();
    $("prompt-input").focus();
  });

  $("file-upload").addEventListener("change", (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    state.uploadedFile = file;
    state.activeScenarioId = null;
    document.querySelectorAll(".scenario-card").forEach((el) => el.classList.remove("active"));
    $("filename-input").value = file.name;
    const reader = new FileReader();
    reader.onload = () => {
      $("code-input").value = String(reader.result || "");
      if (!$("prompt-input").value.trim()) {
        $("prompt-input").value = `Audit uploaded file '${file.name}' for Mal security and Shariah compliance.`;
      }
      updateLineCount();
    };
    reader.readAsText(file);
  });

  $("btn-use-hardened").addEventListener("click", async () => {
    if (!state.lastRun) return;
    $("prompt-input").value = state.lastRun.stage_1_prompt_intake.hardened_prompt;
    $("guardrail-toggle").checked = true;
    state.activeScenarioId = null;
    state.uploadedFile = null;
    await runPipeline({ generateFromPrompt: true, ignoreUpload: true });
  });

  $("btn-apply-remediation").addEventListener("click", async () => {
    if (!state.lastRun?.stage_5_merge_gate?.remediation_brief) return;
    const sc = state.scenarios.find((s) => s.id === state.activeScenarioId);
    if (sc && sc.remediated_code) {
      $("prompt-input").value = sc.remediated_prompt || $("prompt-input").value;
      $("code-input").value = sc.remediated_code;
    } else {
      $("code-input").value = state.lastRun.stage_5_merge_gate.remediation_brief.secure_code_patch;
      $("prompt-input").value = state.lastRun.stage_1_prompt_intake.hardened_prompt;
    }
    $("guardrail-toggle").checked = true;
    state.uploadedFile = null;
    updateLineCount();
    await runPipeline({ generateFromPrompt: false, ignoreUpload: true });
  });

  $("btn-copy-triage-json").addEventListener("click", async () => {
    if (!state.lastRun) return;
    await navigator.clipboard.writeText(JSON.stringify(state.lastRun.stage_4_risk_triage, null, 2));
    $("btn-copy-triage-json").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-triage-json").textContent = "Copy Structured JSON"), 1400);
  });

  $("btn-download-triage-json").addEventListener("click", () => {
    if (!state.lastRun) return;
    const blob = new Blob([JSON.stringify(state.lastRun.stage_4_risk_triage, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `mal-triage-${state.lastRun.run_id}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  $("btn-copy-patch").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("remediation-patch-code").textContent || "");
    $("btn-copy-patch").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-patch").textContent = "Copy Patch"), 1400);
  });

  $("btn-copy-agent-prompt").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("remediation-agent-prompt").textContent || "");
    $("btn-copy-agent-prompt").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-agent-prompt").textContent = "Copy Prompt"), 1400);
  });

  // Stepper click-to-scroll
  document.querySelectorAll(".stage-node").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.target);
      if (target && !$("results-root").classList.contains("hidden")) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });

  // BYOK LLM Modal
  const openModal = () => {
    $("llm-provider").value = sessionStorage.getItem("mal_llm_provider") || "auto";
    $("llm-model").value = sessionStorage.getItem("mal_llm_model") || "";
    $("llm-key").value = sessionStorage.getItem("mal_llm_key") || "";
    $("llm-modal").classList.remove("hidden");
  };
  $("open-llm-modal").addEventListener("click", openModal);
  const bannerBtn = $("banner-open-llm");
  if (bannerBtn) bannerBtn.addEventListener("click", openModal);
  $("close-llm-modal").addEventListener("click", () => $("llm-modal").classList.add("hidden"));
  $("save-llm-settings").addEventListener("click", () => {
    sessionStorage.setItem("mal_llm_provider", $("llm-provider").value);
    sessionStorage.setItem("mal_llm_model", $("llm-model").value.trim());
    sessionStorage.setItem("mal_llm_key", $("llm-key").value.trim());
    $("llm-modal").classList.add("hidden");
    loadHealth();
  });
  $("reset-llm-settings").addEventListener("click", () => {
    sessionStorage.removeItem("mal_llm_provider");
    sessionStorage.removeItem("mal_llm_model");
    sessionStorage.removeItem("mal_llm_key");
    $("llm-provider").value = "auto";
    $("llm-model").value = "";
    $("llm-key").value = "";
    loadHealth();
  });

  // Boot
  loadHealth();
  loadScenarios();
})();
