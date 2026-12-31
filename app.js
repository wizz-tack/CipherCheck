"use strict";

/**
 * CipherCheck v2.1.1 — UI controller.
 *
 * Does not call storage, logging, or network APIs.
 * Relies on CipherCheckCore (crypto-core.js) and CipherCheckI18n (i18n.js).
 */

(() => {
  const core = globalThis.CipherCheckCore;
  const i18n = globalThis.CipherCheckI18n;
  const SVG_NS = "http://www.w3.org/2000/svg";

  let currentLang = "en";
  let lastGenStatusKey = "";
  let lastGenStatusTone = "";
  let lastGeneratedMeta = null;

  function tr(key) {
    return i18n.t(currentLang, key);
  }

  // DOM references — Analyzer
  const form = document.getElementById("analyzer-form");
  const input = document.getElementById("password-input");
  const toggleBtn = document.getElementById("toggle-visibility");
  const visibilityIcon = document.getElementById("visibility-icon");
  const clearBtn = document.getElementById("clear-btn");
  const ratingBadge = document.getElementById("rating-badge");
  const strengthSummary = document.getElementById("strength-summary");
  const scoreReadout = document.getElementById("score-readout");
  const progressbar = document.getElementById("strength-progressbar");
  const meterFill = document.getElementById("meter-fill");
  const metricLength = document.getElementById("metric-length");
  const metricLengthNote = document.getElementById("metric-length-note");
  const metricPool = document.getElementById("metric-pool");
  const metricPoolNote = document.getElementById("metric-pool-note");
  const metricRawEntropy = document.getElementById("metric-raw-entropy");
  const metricHeuristic = document.getElementById("metric-heuristic");
  const metricScore = document.getElementById("metric-score");
  const metricScoreNote = document.getElementById("metric-score-note");
  const entropyFormula = document.getElementById("entropy-formula");
  const heuristicInline = document.getElementById("heuristic-inline");
  const entropyBarFill = document.getElementById("entropy-bar-fill");
  const entropyMismatchAlert = document.getElementById("entropy-mismatch-alert");
  const feedbackList = document.getElementById("feedback-list");
  const sampleChips = document.querySelectorAll(".sample-chip[data-sample]");
  const sampleRandomBtn = document.getElementById("sample-random-btn");

  // DOM references — Generator
  const genOutput = document.getElementById("gen-output");
  const genToggleBtn = document.getElementById("gen-toggle-visibility");
  const genVisibilityIcon = document.getElementById("gen-visibility-icon");
  const genBtn = document.getElementById("gen-btn");
  const genCopyBtn = document.getElementById("gen-copy-btn");
  const genClearClipBtn = document.getElementById("gen-clear-clip-btn");
  const genUseBtn = document.getElementById("gen-use-btn");
  const genStatus = document.getElementById("gen-status");
  const genLengthRange = document.getElementById("gen-length-range");
  const genLengthNumber = document.getElementById("gen-length-number");

  // Configuration Preview Metrics
  const genPoolReadout = document.getElementById("gen-pool-readout");
  const genExactCountReadout = document.getElementById("gen-exact-count-readout");
  const genExactCountFull = document.getElementById("gen-exact-count-full");
  const genExactEntropyReadout = document.getElementById("gen-exact-entropy-readout");
  const genUnconstrainedReadout = document.getElementById("gen-unconstrained-readout");
  const genAcceptRateReadout = document.getElementById("gen-accept-rate-readout");

  // Active Generated Password Metrics
  const genActiveEmpty = document.getElementById("gen-active-empty");
  const genActivePills = document.getElementById("gen-active-pills");
  const genActiveLength = document.getElementById("gen-active-length");
  const genActivePool = document.getElementById("gen-active-pool");
  const genActiveEntropy = document.getElementById("gen-active-entropy");
  const genActiveAttempts = document.getElementById("gen-active-attempts");

  const optLower = document.getElementById("opt-lower");
  const optUpper = document.getElementById("opt-upper");
  const optDigits = document.getElementById("opt-digits");
  const optSymbols = document.getElementById("opt-symbols");
  const optSpaces = document.getElementById("opt-spaces");
  const optAmbiguous = document.getElementById("opt-ambiguous");

  // DOM references — Language Switcher
  const langEnBtn = document.getElementById("lang-en");
  const langLoBtn = document.getElementById("lang-lo");

  const checkItems = {};
  document.querySelectorAll("[data-check]").forEach((el) => {
    checkItems[el.dataset.check] = el;
  });

  const ALL_TIER_CLASSES = [
    "tier-idle",
    "tier-very-weak",
    "tier-weak",
    "tier-fair",
    "tier-strong",
    "tier-very-strong",
  ];

  function setTierClass(element, tierClass) {
    element.classList.remove(...ALL_TIER_CLASSES);
    element.classList.add(tierClass);
  }

  function setCheckState(key, state) {
    const el = checkItems[key];
    if (!el) return;
    el.classList.remove("state-idle", "state-pass", "state-fail", "state-warn");
    el.classList.add(`state-${state}`);
  }

  function renderEyeIcon(svgEl, showingPassword) {
    const mk = (tag, attrs) => {
      const node = document.createElementNS(SVG_NS, tag);
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, v);
      }
      return node;
    };

    if (showingPassword) {
      svgEl.replaceChildren(
        mk("path", { d: "M10.7 5.7A9.4 9.4 0 0 1 12 5.5c6.2 0 9.8 6.5 9.8 6.5a18.2 18.2 0 0 1-3.2 4.1" }),
        mk("path", { d: "M6.6 6.7A18.2 18.2 0 0 0 2.2 12s3.6 6.5 9.8 6.5a9.4 9.4 0 0 0 5.4-1.7" }),
        mk("path", { d: "M9.9 9.9a3 3 0 0 0 4.2 4.2" }),
        mk("line", { x1: "3", y1: "3", x2: "21", y2: "21" })
      );
    } else {
      svgEl.replaceChildren(
        mk("path", { d: "M2.2 12S5.8 5.5 12 5.5 21.8 12 21.8 12 18.2 18.5 12 18.5 2.2 12 2.2 12z" }),
        mk("circle", { cx: "12", cy: "12", r: "3" })
      );
    }
  }

  function setFieldVisibility(fieldEl, btnEl, iconEl, visible) {
    fieldEl.type = visible ? "text" : "password";
    const label = visible ? tr("hidePassword") : tr("showPassword");
    btnEl.setAttribute("aria-pressed", String(visible));
    btnEl.setAttribute("aria-label", label);
    btnEl.setAttribute("title", label);
    renderEyeIcon(iconEl, visible);
  }

  function renderFeedback(items) {
    feedbackList.replaceChildren();
    for (const item of items) {
      const li = document.createElement("li");
      li.className = "feedback-item";
      if (item.tone === "good") {
        li.classList.add("feedback-good");
      } else if (item.tone === "critical") {
        li.classList.add("feedback-critical");
      } else if (item.tone === "warn") {
        li.classList.add("feedback-warn");
      }
      li.textContent = tr(item.key);
      feedbackList.appendChild(li);
    }
  }

  function updateAnalyzerUI() {
    const result = core.analyzePassword(input.value);
    clearBtn.hidden = result.isEmpty;

    const ratingText = result.isEmpty ? tr("awaitingInput") : tr(result.ratingKey);
    ratingBadge.textContent = ratingText;
    setTierClass(ratingBadge, result.tierClass);

    scoreReadout.textContent = `${result.score} / ${result.maxScore}`;
    progressbar.setAttribute("aria-valuenow", String(result.score));
    progressbar.setAttribute("aria-valuetext", ratingText);

    if (result.isEmpty) {
      strengthSummary.textContent = tr("summaryEmpty");
      meterFill.style.width = "0%";
    } else {
      strengthSummary.textContent = `${tr("summaryPrefix")} ${ratingText}`;
      const pct = result.score === 0 ? 10 : Math.round((result.score / result.maxScore) * 100);
      meterFill.style.width = `${pct}%`;
    }
    setTierClass(meterFill, result.tierClass);

    metricLength.textContent = result.wasTruncated
      ? `${result.length}+`
      : String(result.length);
    if (result.isEmpty) {
      metricLengthNote.textContent = tr("metricLengthEmpty");
    } else if (result.length >= 16) {
      metricLengthNote.textContent = tr("metricLengthExcellent");
    } else if (result.length >= 12) {
      metricLengthNote.textContent = tr("metricLengthGood");
    } else if (result.length >= 8) {
      metricLengthNote.textContent = tr("metricLengthMin");
    } else {
      metricLengthNote.textContent = tr("metricLengthShort");
    }

    metricPool.textContent = String(result.poolSize);
    if (result.isEmpty) {
      metricPoolNote.textContent = tr("metricPoolEmpty");
    } else {
      const activeSets = [
        result.categories.hasLower ? "a-z" : null,
        result.categories.hasUpper ? "A-Z" : null,
        result.categories.hasDigit ? "0-9" : null,
        result.categories.hasSymbol ? "sym" : null,
        result.categories.hasSpace ? "space" : null,
        result.categories.hasNonAscii ? "uni" : null,
      ].filter(Boolean);
      metricPoolNote.textContent = activeSets.join(" · ");
    }

    metricRawEntropy.textContent = result.rawEntropyBits.toFixed(1);
    metricHeuristic.textContent = `~${Math.round(result.heuristicIndex)}`;
    metricScore.textContent = String(result.score);

    const hasPatternPenalty =
      result.hasRepeats || result.hasChunks || result.hasSeq || result.hasDates;
    metricScoreNote.textContent = result.isEmpty
      ? tr("metricScoreEmpty")
      : result.isCommon
      ? tr("metricScoreCommon")
      : result.hasPhrase
      ? tr("metricScorePhrase")
      : hasPatternPenalty
      ? tr("metricScorePenalized")
      : tr("metricScoreClean");

    const bitsUnit = tr("metricBitsUnit");
    const estUnit = tr("metricHeuristicUnit");
    entropyFormula.textContent =
      `L × log2(pool) = ${result.length} × log2(${result.poolSize}) = ${result.rawEntropyBits.toFixed(1)} ${bitsUnit}`;
    heuristicInline.textContent = `~${Math.round(result.heuristicIndex)} ${estUnit}`;

    const heuristicPct = Math.min(100, (result.heuristicIndex / 128) * 100);
    entropyBarFill.style.width = `${result.isEmpty ? 0 : heuristicPct}%`;
    setTierClass(entropyBarFill, result.tierClass);

    const hasMisleadingEntropy =
      !result.isEmpty &&
      result.rawEntropyBits >= 60 &&
      (result.isCommon || result.hasPhrase || hasPatternPenalty);
    entropyMismatchAlert.hidden = !hasMisleadingEntropy;

    if (result.isEmpty) {
      Object.keys(checkItems).forEach((key) => setCheckState(key, "idle"));
    } else {
      setCheckState("length12", result.length >= 12 ? "pass" : "fail");
      setCheckState("length16", result.length >= 16 ? "pass" : "warn");
      setCheckState("lower", result.categories.hasLower ? "pass" : "warn");
      setCheckState("upper", result.categories.hasUpper ? "pass" : "warn");
      setCheckState("digit", result.categories.hasDigit ? "pass" : "warn");
      setCheckState("symbol", result.categories.hasSymbol ? "pass" : "warn");
      setCheckState("space", result.categories.hasSpace ? "pass" : "warn");
      setCheckState("notCommon", result.isCommon ? "fail" : "pass");
      setCheckState("noPhrase", result.hasPhrase ? "fail" : "pass");
      setCheckState("noRepeats", result.hasRepeats ? "fail" : "pass");
      setCheckState("noChunks", result.hasChunks ? "fail" : "pass");
      setCheckState("noSequences", result.hasSeq ? "fail" : "pass");
      setCheckState("noDates", result.hasDates ? "fail" : "pass");
    }

    renderFeedback(result.feedbackKeys);
  }

  function getGeneratorOptions() {
    const raw = Number(genLengthNumber.value);
    const length = Number.isFinite(raw)
      ? Math.max(core.MIN_GEN_LENGTH, Math.min(core.MAX_GEN_LENGTH, Math.floor(raw)))
      : 20;
    return {
      length,
      lower: optLower.checked,
      upper: optUpper.checked,
      digits: optDigits.checked,
      symbols: optSymbols.checked,
      spaces: optSpaces.checked,
      excludeAmbiguous: optAmbiguous.checked,
    };
  }

  function setGenStatus(key, tone = "") {
    lastGenStatusKey = key;
    lastGenStatusTone = tone;
    genStatus.classList.remove("is-error", "is-warn");
    if (tone === "error") genStatus.classList.add("is-error");
    if (tone === "warn") genStatus.classList.add("is-warn");
    genStatus.textContent = key ? tr(key) : "";
  }

  function renderActiveGeneratedMetrics() {
    if (!lastGeneratedMeta) {
      genActiveEmpty.hidden = false;
      genActivePills.hidden = true;
      genActiveLength.textContent = "—";
      genActivePool.textContent = "—";
      genActiveEntropy.textContent = "—";
      genActiveAttempts.textContent = "—";
      return;
    }

    const bitsUnit = tr("metricBitsUnit");
    genActiveEmpty.hidden = true;
    genActivePills.hidden = false;
    genActiveLength.textContent = `${lastGeneratedMeta.length} ${tr("metricChars")}`;
    genActivePool.textContent = String(lastGeneratedMeta.poolSize);
    genActiveEntropy.textContent = `≈ ${lastGeneratedMeta.constrainedEntropyBits.toFixed(2)} ${bitsUnit}`;
    genActiveAttempts.textContent = String(lastGeneratedMeta.attempts);
  }

  function updateGeneratorPreviewMeta() {
    const opts = getGeneratorOptions();
    const metrics = core.calculateGeneratorMetrics(opts);
    const bitsUnit = tr("metricBitsUnit");

    genPoolReadout.textContent = String(metrics.poolSize);
    if (metrics.exactValidCount === "0") {
      genExactCountReadout.textContent = "0";
      genExactCountFull.textContent = "0";
    } else {
      genExactCountReadout.textContent =
        `${metrics.exactValidCountCompact} (${metrics.exactValidCountDigits} ${tr("genExactCountDigitsSuffix")})`;
      genExactCountFull.textContent = metrics.exactValidCount;
    }

    genExactEntropyReadout.textContent = `≈ ${metrics.constrainedEntropyBits.toFixed(2)} ${bitsUnit}`;
    genUnconstrainedReadout.textContent = `≈ ${metrics.unconstrainedEntropyBits.toFixed(2)} ${bitsUnit}`;
    const acceptPct = metrics.acceptanceProbability * 100;
    genAcceptRateReadout.textContent = metrics.poolSize > 0
      ? `${acceptPct >= 1 ? acceptPct.toFixed(1) : acceptPct.toFixed(2)}%`
      : "0%";
  }

  /**
   * Invalidate stale generated password whenever generator settings change so
   * displayed output always matches current controls.
   */
  function invalidateGeneratedOutput() {
    const hadPassword = genOutput.value.length > 0 || lastGeneratedMeta !== null;
    genOutput.value = "";
    lastGeneratedMeta = null;
    genCopyBtn.disabled = true;
    genUseBtn.disabled = true;
    genCopyBtn.textContent = tr("genCopyBtn");
    renderActiveGeneratedMetrics();
    if (hadPassword) {
      setGenStatus("genSettingsChangedStatus", "warn");
    } else if (lastGenStatusTone === "error") {
      setGenStatus("");
    }
  }

  function mapGeneratorError(err) {
    const msg = err && err.message ? err.message : "";
    if (msg === "NO_CHARSET_SELECTED") return "genErrorNoCharset";
    if (msg === "LENGTH_TOO_SHORT_FOR_SETS") return "genErrorLengthTooShort";
    if (msg === "REJECTION_LIMIT_EXCEEDED") return "genErrorRejectionLimit";
    return "genErrorNoCrypto";
  }

  function handleGenerate() {
    try {
      const opts = getGeneratorOptions();
      genLengthRange.value = String(opts.length);
      genLengthNumber.value = String(opts.length);
      const generated = core.generatePassword(opts);
      genOutput.value = generated.password;
      lastGeneratedMeta = {
        length: generated.length,
        poolSize: generated.poolSize,
        constrainedEntropyBits: generated.constrainedEntropyBits,
        attempts: generated.attempts,
      };
      genCopyBtn.disabled = false;
      genUseBtn.disabled = false;
      genCopyBtn.textContent = tr("genCopyBtn");
      updateGeneratorPreviewMeta();
      renderActiveGeneratedMetrics();
      setGenStatus("genGeneratedStatus");
    } catch (err) {
      invalidateGeneratedOutput();
      setGenStatus(mapGeneratorError(err), "error");
    }
  }

  function handleRandomSample() {
    try {
      const generated = core.generatePassword({
        length: 16,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
        spaces: false,
        excludeAmbiguous: false,
      });
      input.value = generated.password;
      updateAnalyzerUI();
      setGenStatus("genRandomSampleStatus");
      input.focus();
    } catch (err) {
      setGenStatus(mapGeneratorError(err), "error");
    }
  }

  async function handleCopy() {
    const value = genOutput.value;
    if (!value) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(value);
        genCopyBtn.textContent = tr("genCopiedBtn");
        genClearClipBtn.hidden = false;
        setGenStatus("genCopiedStatus", "warn");
      } else {
        setGenStatus("genCopyFailed", "error");
      }
    } catch {
      setGenStatus("genCopyFailed", "error");
    }
  }

  async function handleClearClipboard() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText("");
        genClearClipBtn.hidden = true;
        genCopyBtn.textContent = tr("genCopyBtn");
        setGenStatus("genClipboardCleared");
      } else {
        setGenStatus("genClipboardClearFailed", "error");
      }
    } catch {
      setGenStatus("genClipboardClearFailed", "error");
    }
  }

  function handleSendToAnalyzer() {
    if (!genOutput.value) return;
    input.value = genOutput.value;
    updateAnalyzerUI();
    setGenStatus("genSentStatus");
    input.focus();
  }

  function clearAnalyzerInput() {
    input.value = "";
    updateAnalyzerUI();
    input.focus();
  }

  function applyLanguage(lang) {
    currentLang = i18n.SUPPORTED_LANGS.includes(lang) ? lang : "en";
    document.documentElement.lang = currentLang;
    document.title = tr("pageTitle");

    langEnBtn.classList.toggle("is-active", currentLang === "en");
    langEnBtn.setAttribute("aria-pressed", String(currentLang === "en"));
    langLoBtn.classList.toggle("is-active", currentLang === "lo");
    langLoBtn.setAttribute("aria-pressed", String(currentLang === "lo"));

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = tr(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.setAttribute("placeholder", tr(el.dataset.i18nPlaceholder));
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
      el.setAttribute("aria-label", tr(el.dataset.i18nAriaLabel));
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      el.setAttribute("title", tr(el.dataset.i18nTitle));
    });

    setFieldVisibility(input, toggleBtn, visibilityIcon, input.type === "text");
    setFieldVisibility(genOutput, genToggleBtn, genVisibilityIcon, genOutput.type === "text");
    updateAnalyzerUI();
    updateGeneratorPreviewMeta();
    renderActiveGeneratedMetrics();
    if (lastGenStatusKey) {
      setGenStatus(lastGenStatusKey, lastGenStatusTone);
    }
  }

  // Event listeners — Analyzer
  form.addEventListener("submit", (event) => {
    event.preventDefault();
  });

  input.addEventListener("input", () => {
    const chars = Array.from(input.value);
    if (chars.length > core.MAX_ANALYSIS_LENGTH) {
      input.value = chars.slice(0, core.MAX_ANALYSIS_LENGTH).join("");
    }
    updateAnalyzerUI();
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && input.value.length > 0) {
      clearAnalyzerInput();
    }
  });

  toggleBtn.addEventListener("click", () => {
    setFieldVisibility(input, toggleBtn, visibilityIcon, input.type === "password");
    input.focus();
  });

  clearBtn.addEventListener("click", clearAnalyzerInput);

  sampleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      input.value = chip.dataset.sample || "";
      updateAnalyzerUI();
      input.focus();
    });
  });

  sampleRandomBtn.addEventListener("click", handleRandomSample);

  // Event listeners — Generator (any setting change clears stale output)
  genLengthRange.addEventListener("input", () => {
    genLengthNumber.value = genLengthRange.value;
    updateGeneratorPreviewMeta();
    invalidateGeneratedOutput();
  });

  genLengthNumber.addEventListener("input", () => {
    const raw = Number(genLengthNumber.value);
    if (Number.isFinite(raw)) {
      const clamped = Math.max(core.MIN_GEN_LENGTH, Math.min(core.MAX_GEN_LENGTH, Math.floor(raw)));
      genLengthRange.value = String(clamped);
    }
    updateGeneratorPreviewMeta();
    invalidateGeneratedOutput();
  });

  genLengthNumber.addEventListener("change", () => {
    const opts = getGeneratorOptions();
    genLengthNumber.value = String(opts.length);
    genLengthRange.value = String(opts.length);
    updateGeneratorPreviewMeta();
    invalidateGeneratedOutput();
  });

  [optLower, optUpper, optDigits, optSymbols, optSpaces, optAmbiguous].forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      updateGeneratorPreviewMeta();
      invalidateGeneratedOutput();
    });
  });

  genToggleBtn.addEventListener("click", () => {
    setFieldVisibility(genOutput, genToggleBtn, genVisibilityIcon, genOutput.type === "password");
    genToggleBtn.focus();
  });

  genBtn.addEventListener("click", handleGenerate);
  genCopyBtn.addEventListener("click", handleCopy);
  genClearClipBtn.addEventListener("click", handleClearClipboard);
  genUseBtn.addEventListener("click", handleSendToAnalyzer);

  // Event listeners — Language switcher
  langEnBtn.addEventListener("click", () => applyLanguage("en"));
  langLoBtn.addEventListener("click", () => applyLanguage("lo"));

  // Remove DOM references to sensitive strings on exit / bfcache navigation.
  window.addEventListener("pagehide", () => {
    input.value = "";
    genOutput.value = "";
    lastGeneratedMeta = null;
    genCopyBtn.disabled = true;
    genUseBtn.disabled = true;
    genClearClipBtn.hidden = true;
    renderActiveGeneratedMetrics();
    setFieldVisibility(input, toggleBtn, visibilityIcon, false);
    setFieldVisibility(genOutput, genToggleBtn, genVisibilityIcon, false);
  });

  // Initial render (enforce disabled actions with no stale output on soft reload)
  invalidateGeneratedOutput();
  applyLanguage("en");
})();
