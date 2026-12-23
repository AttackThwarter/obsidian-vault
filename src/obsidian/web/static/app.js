(() => {
  const tokenMeta = document.querySelector('meta[name="obsidian-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute("content") : "";

  let appState = {
    lang: "fa",
    status: null,
    activePipeline: [],
  };

  const I18N = {
    fa: {
      subtitle: "رمزنگاری فوق‌محرمانه پساکوانتومی",
      nav_dashboard: "داشبورد امنیتی",
      nav_standalone: "رمزنگاری مستقل",
      nav_backup: "بکاپ و بازیابی",
      nav_identities: "هویت‌های PQC و کلود",
      nav_settings: "الگوریتم‌ها و تنظیمات",
      panic_btn: "پاک‌سازی اضطراری RAM (Panic)",
      airgap_on: "حالت Air-Gap: فعال (قفل شبکه)",
      airgap_off: "حالت Air-Gap: خاموش",
      stat_shield: "سپر ضدجرم‌شناسی (Anti-Forensics)",
      stat_shield_hint: "غیرفعال‌سازی Core Dump و Traceback امن",
      stat_pqc: "معماری پساکوانتومی NIST",
      stat_pqc_hint: "استاندارد FIPS 203 و FIPS 204 (سطح ۵ کوانتومی)",
      stat_identities: "هویت‌های PQC ذخیره‌شده",
      stat_identities_hint: "کلید خصوصی همیشه رمزنگاری‌شده با Argon2id",
      active_cascade_title: "زنجیره رمزنگاری فعال (Multi-Layer Cascade)",
      active_cascade_hint: "هر لایه کلید ۲۵۶ بیتی کاملاً مستقل مشتق‌شده از HKDF-SHA512 و Context Binding اختصاصی دارد.",
      registered_algos_title: "الگوریتم‌های ثبت‌شده در رجیستری (پلاگین‌پذیر)",
      st_enc_title: "رمزنگاری مستقل (فایل یا پوشه ← .obsvault)",
      st_dec_title: "رمزگشایی مستقل (.obsvault ← فایل/پوشه)",
      bk_title: "پشتیبان‌گیری امن (لوکال / گوگل درایو)",
      rs_title: "بازیابی و بررسی یکپارچگی Snapshot",
      id_gen_title: "تولید هویت پساکوانتومی جدید (ML-KEM-1024 + ML-DSA-87)",
      id_list_title: "هویت‌های موجود",
      gd_title: "ویزارد اتصال امن Google Drive (رمزنگاری‌شده)",
      gd_hint: "محتوای فایل credentials.json کنسول گوگل خود را وارد کنید. توکن‌ها هرگز متنی ذخیره نمی‌شوند و با Argon2id + AEAD قفل می‌شوند.",
      cfg_pipeline_title: "چیدمان لایه‌های رمزنگاری (افزودن / حذف / تغییر ترتیب)",
      cfg_pipeline_hint: "ترتیب لایه‌ها از بالا به پایین هنگام رمزنگاری اعمال و هنگام رمزگشایی معکوس باز می‌شوند.",
      cfg_params_title: "تنظیمات Argon2id، چانک‌بندی و قفل خودکار",
      btn_encrypt: "شروع رمزنگاری فوق‌محرمانه",
      btn_decrypt: "احراز اصالت و رمزگشایی",
      btn_backup: "ایجاد Snapshot رمزنگاری‌شده",
      btn_restore: "بازیابی کامل",
      btn_list_snaps: "لیست Snapshotها",
      btn_verify: "بررسی سلامت (Verify)",
      btn_keygen: "تولید جفت‌کلید پساکوانتومی",
      btn_save_gd: "ذخیره رمزنگاری‌شده پروفایل",
      btn_save_cfg: "ذخیره تنظیمات در config.yaml",
    },
    en: {
      subtitle: "Paranoid-Grade Post-Quantum Security",
      nav_dashboard: "Security Dashboard",
      nav_standalone: "Standalone Crypto",
      nav_backup: "Backup & Restore",
      nav_identities: "PQC Identities & Cloud",
      nav_settings: "Algorithms & Settings",
      panic_btn: "Emergency RAM Wipe (Panic)",
      airgap_on: "Air-Gap Mode: ACTIVE",
      airgap_off: "Air-Gap Mode: OFF",
      stat_shield: "Anti-Forensics Shield",
      stat_shield_hint: "Core dumps disabled & secure exception hook",
      stat_pqc: "NIST Post-Quantum Suite",
      stat_pqc_hint: "FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87",
      stat_identities: "Stored PQC Identities",
      stat_identities_hint: "Private keys encrypted at rest with Argon2id",
      active_cascade_title: "Active Multi-Layer Cipher Cascade",
      active_cascade_hint: "Each layer derives an independent 256-bit key via HKDF-SHA512 with Context Binding.",
      registered_algos_title: "Registered Cipher Plugins (AlgorithmRegistry)",
      st_enc_title: "Standalone Encrypt (File or Folder → .obsvault)",
      st_dec_title: "Standalone Decrypt (.obsvault → File/Folder)",
      bk_title: "Secure Backup (Local / Google Drive)",
      rs_title: "Restore & Verify Snapshot",
      id_gen_title: "Generate Post-Quantum Identity (ML-KEM-1024 + ML-DSA-87)",
      id_list_title: "Existing Identities",
      gd_title: "Google Drive Encrypted Credentials Wizard",
      gd_hint: "Paste your Google Cloud credentials.json. OAuth tokens are never stored in plaintext; always encrypted in .obscred.",
      cfg_pipeline_title: "Cipher Cascade Pipeline Builder (Add / Remove / Reorder)",
      cfg_pipeline_hint: "Layers are applied top-to-bottom on encryption and reversed on decryption.",
      cfg_params_title: "Argon2id Hardness, Padding & Auto-Lock",
      btn_encrypt: "Encrypt Now",
      btn_decrypt: "Verify & Decrypt",
      btn_backup: "Create Encrypted Snapshot",
      btn_restore: "Restore Snapshot",
      btn_list_snaps: "List Snapshots",
      btn_verify: "Verify Integrity",
      btn_keygen: "Generate PQC Keypair",
      btn_save_gd: "Save Encrypted Profile",
      btn_save_cfg: "Save Settings to config.yaml",
    },
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function toast(msg, isError = false) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.style.borderColor = isError ? "#ef4444" : "#10b981";
    t.classList.remove("hidden");
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.add("hidden"), 5000);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        "X-Obsidian-Token": TOKEN,
        ...(options.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `HTTP ${res.status}`);
    }
    return data;
  }

  function applyLanguage(lang) {
    appState.lang = lang;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.getAttribute("data-i18n");
      if (dict[k]) node.textContent = dict[k];
    });
    if (appState.status) renderStatus(appState.status);
  }

  function renderPipelineEditor(allAlgos) {
    const container = document.getElementById("pipeline-editor");
    container.replaceChildren();
    const active = appState.activePipeline;

    active.forEach((name, idx) => {
      const row = el("div", "pipe-row");

      const label = el("div");
      label.appendChild(el("strong", "", `#${idx + 1}`));
      label.appendChild(document.createTextNode(` ${name}`));

      const actions = el("div", "pipe-actions");
      const upBtn = el("button", "btn btn-ghost btn-sm", "↑");
      upBtn.type = "button";
      upBtn.onclick = () => {
        if (idx > 0) {
          [active[idx - 1], active[idx]] = [active[idx], active[idx - 1]];
          renderPipelineEditor(allAlgos);
        }
      };

      const downBtn = el("button", "btn btn-ghost btn-sm", "↓");
      downBtn.type = "button";
      downBtn.onclick = () => {
        if (idx < active.length - 1) {
          [active[idx + 1], active[idx]] = [active[idx], active[idx + 1]];
          renderPipelineEditor(allAlgos);
        }
      };

      const remBtn = el("button", "btn btn-danger btn-sm", "✕");
      remBtn.type = "button";
      remBtn.onclick = () => {
        if (active.length <= 1) {
          toast("At least 1 encryption layer is required.", true);
          return;
        }
        active.splice(idx, 1);
        renderPipelineEditor(allAlgos);
      };

      actions.append(upBtn, downBtn, remBtn);
      row.append(label, actions);
      container.appendChild(row);
    });

    const inactive = allAlgos.filter((a) => !active.includes(a.name));
    if (inactive.length > 0) {
      const addWrap = el("div", "btn-row");
      addWrap.style.marginTop = "0.5rem";
      inactive.forEach((a) => {
        const b = el("button", "btn btn-outline btn-sm", `+ ${a.name}`);
        b.type = "button";
        b.onclick = () => {
          appState.activePipeline.push(a.name);
          renderPipelineEditor(allAlgos);
        };
        addWrap.appendChild(b);
      });
      container.appendChild(addWrap);
    }
  }

  function populateSelect(sel, items, emptyLabel, prependNoneLabel = null) {
    sel.replaceChildren();
    if (prependNoneLabel !== null) {
      const opt = el("option", "", prependNoneLabel);
      opt.value = "";
      sel.appendChild(opt);
    }
    if (!items.length && prependNoneLabel === null) {
      const opt = el("option", "", emptyLabel);
      opt.value = "";
      sel.appendChild(opt);
      return;
    }
    items.forEach(({ value, label }) => {
      const opt = el("option", "", label);
      opt.value = value;
      sel.appendChild(opt);
    });
  }

  function renderStatus(st) {
    appState.status = st;
    appState.activePipeline = [...st.config.crypto.pipeline];

    const shieldPill = document.getElementById("pill-shield");
    shieldPill.textContent = st.shield_active ? "Shield: ACTIVE" : "Shield: OFF";
    shieldPill.className = "pill " + (st.shield_active ? "ok" : "warn");

    const airPill = document.getElementById("pill-airgap");
    airPill.textContent = st.air_gapped ? "Air-Gap: LOCKED" : "Air-Gap: OFF";
    airPill.className = "pill " + (st.air_gapped ? "ok" : "");

    const airBtn = document.getElementById("btn-airgap");
    airBtn.textContent = st.air_gapped ? I18N[appState.lang].airgap_on : I18N[appState.lang].airgap_off;

    document.getElementById("pill-ram").textContent = `RAM Buffers: ${st.active_secure_buffers}`;
    document.getElementById("dash-shield").textContent = st.shield_active ? "ACTIVE ✓" : "INACTIVE";
    document.getElementById("dash-id-count").textContent = String(st.identities.length);

    // Active pipeline chips
    const pipeEl = document.getElementById("dash-pipeline");
    pipeEl.replaceChildren();
    st.config.crypto.pipeline.forEach((name, i) => {
      if (i > 0) {
        pipeEl.appendChild(document.createTextNode(" "));
        pipeEl.appendChild(el("span", "", "→"));
        pipeEl.appendChild(document.createTextNode(" "));
      }
      pipeEl.appendChild(el("span", "chip", `${i + 1}. ${name}`));
    });

    // Registered algorithms
    const algosEl = document.getElementById("dash-algos");
    algosEl.replaceChildren();
    st.algorithms.forEach((a) => {
      const item = el("div", "algo-item");
      item.append(
        el("div", "name", `${a.name} (${a.key_size_bits}-bit)`),
        el("div", "std", a.standard),
        el("div", "desc", a.description)
      );
      algosEl.appendChild(item);
    });

    // Populate identity dropdowns safely
    const idItems = st.identities.map((id) => ({
      value: id.name,
      label: `${id.name} (${String(id.fingerprint).slice(0, 10)}…)`,
    }));
    document.querySelectorAll(".identity-select").forEach((sel) => {
      populateSelect(sel, idItems, "— No PQC Identity —");
    });
    document.querySelectorAll(".identity-select-optional").forEach((sel) => {
      populateSelect(sel, idItems, "", "— None (Password-Only) —");
    });

    // Populate identities list safely
    const idList = document.getElementById("identities-list");
    idList.replaceChildren();
    if (!st.identities.length) {
      idList.appendChild(el("div", "muted", "No Post-Quantum identities created yet."));
    } else {
      st.identities.forEach((id) => {
        const item = el("div", "list-item");
        const title = el("div");
        title.appendChild(el("strong", "", id.name));
        title.appendChild(document.createTextNode(` — ${id.kem_algorithm} + ${id.sig_algorithm}`));
        item.append(
          title,
          el("div", "mono", `Fingerprint: ${id.fingerprint}`),
          el("div", "mono", `Public: ${id.public_path}`)
        );
        idList.appendChild(item);
      });
    }

    // Populate GDrive profiles safely
    const gdItems = st.gdrive_profiles.map((p) => ({ value: p, label: p }));
    document.querySelectorAll(".gdrive-select").forEach((sel) => {
      populateSelect(sel, gdItems, "— No Drive Profile —");
    });

    // Populate config form
    const cf = document.getElementById("form-config");
    cf.memory_cost_kib.value = st.config.kdf.memory_cost_kib;
    cf.time_cost.value = st.config.kdf.time_cost;
    cf.parallelism.value = st.config.kdf.parallelism;
    cf.compression.value = st.config.backup.compression;
    cf.padding_block_size.value = st.config.crypto.padding_block_size;
    cf.auto_lock_minutes.value = st.config.security.auto_lock_minutes;

    renderPipelineEditor(st.algorithms);
  }

  async function refreshStatus() {
    try {
      const st = await api("/api/status");
      renderStatus(st);
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function pollJob(jobId, boxEl) {
    boxEl.classList.remove("hidden");
    while (true) {
      const job = await api(`/api/jobs/${jobId}`);
      const pct = Math.min(100, Math.max(0, Math.round((job.current / Math.max(1, job.total)) * 100)));

      boxEl.replaceChildren();
      const header = el("div");
      header.appendChild(el("strong", "", String(job.status).toUpperCase()));
      header.appendChild(document.createTextNode(` — ${job.message} (${pct}%)`));

      const barBg = el("div", "bar-bg");
      const barFill = el("div", "bar-fill");
      barFill.style.width = `${pct}%`;
      barBg.appendChild(barFill);

      boxEl.append(header, barBg);
      if (job.result) {
        boxEl.appendChild(el("pre", "mono", JSON.stringify(job.result, null, 2)));
      }

      if (job.status === "completed") {
        toast("Operation completed successfully!");
        refreshStatus();
        return;
      }
      if (job.status === "failed") {
        toast(job.error || "Operation failed", true);
        return;
      }
      await new Promise((r) => setTimeout(r, 400));
    }
  }

  // Navigation
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      document.getElementById("page-title").textContent = btn.textContent;
    };
  });

  // Language toggle
  document.getElementById("btn-lang").onclick = () => {
    applyLanguage(appState.lang === "fa" ? "en" : "fa");
  };

  // Panic Wipe
  document.getElementById("btn-panic").onclick = async () => {
    document.querySelectorAll('input[type="password"]').forEach((inp) => {
      inp.value = "";
    });
    try {
      const res = await api("/api/security/panic", { method: "POST" });
      toast(`PANIC WIPE: ${res.wiped_buffers} RAM buffer(s) zeroed & password fields cleared!`);
      refreshStatus();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Air-Gap toggle
  document.getElementById("btn-airgap").onclick = async () => {
    const next = !(appState.status && appState.status.air_gapped);
    try {
      await api("/api/security/airgap", {
        method: "POST",
        body: JSON.stringify({ enabled: next }),
      });
      toast(next ? "Air-Gapped Mode ENABLED (all outbound network blocked)" : "Air-Gapped Mode disabled");
      refreshStatus();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Storage type toggles
  function wireStorageToggle(selectId, localWrapId, gdWrapId) {
    const sel = document.getElementById(selectId);
    sel.onchange = () => {
      const isLocal = sel.value === "local";
      document.getElementById(localWrapId).classList.toggle("hidden", !isLocal);
      document.getElementById(gdWrapId).classList.toggle("hidden", isLocal);
    };
  }
  wireStorageToggle("bk-storage-type", "bk-local-wrap", "bk-gdrive-wrap");
  wireStorageToggle("rs-storage-type", "rs-local-wrap", "rs-gdrive-wrap");

  // Standalone Encrypt
  document.getElementById("form-st-encrypt").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/standalone/encrypt", {
        method: "POST",
        body: JSON.stringify({
          source_path: f.source_path.value,
          output_file: f.output_file.value,
          mode: f.mode.value,
          identity_name: f.identity_name.value || null,
          password: f.password.value,
          enable_padding: f.enable_padding.checked,
          sign_with_private: f.sign_with_private.checked,
          shred_source: f.shred_source.checked,
        }),
      });
      pollJob(res.job_id, document.getElementById("prog-st-enc"));
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Standalone Decrypt
  document.getElementById("form-st-decrypt").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/standalone/decrypt", {
        method: "POST",
        body: JSON.stringify({
          vault_file: f.vault_file.value,
          output_path: f.output_path.value,
          identity_name: f.identity_name.value || null,
          password: f.password.value,
        }),
      });
      pollJob(res.job_id, document.getElementById("prog-st-dec"));
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Backup
  document.getElementById("form-backup").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/backup", {
        method: "POST",
        body: JSON.stringify({
          source_path: f.source_path.value,
          storage_type: f.storage_type.value,
          local_dir: f.local_dir.value || null,
          gdrive_profile: f.gdrive_profile.value || null,
          gdrive_folder: f.gdrive_folder.value,
          snapshot_mode: f.snapshot_mode.value,
          mode: f.mode.value,
          identity_name: f.identity_name.value || null,
          password: f.password.value,
          enable_padding: f.enable_padding.checked,
          sign_with_private: f.sign_with_private.checked,
        }),
      });
      pollJob(res.job_id, document.getElementById("prog-backup"));
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Restore
  document.getElementById("form-restore").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/restore", {
        method: "POST",
        body: JSON.stringify({
          storage_type: f.storage_type.value,
          local_dir: f.local_dir.value || null,
          gdrive_profile: f.gdrive_profile.value || null,
          gdrive_folder: f.gdrive_folder.value,
          snapshot_id: f.snapshot_id.value || null,
          output_path: f.output_path.value,
          identity_name: f.identity_name.value || null,
          password: f.password.value,
        }),
      });
      pollJob(res.job_id, document.getElementById("prog-restore"));
    } catch (err) {
      toast(err.message, true);
    }
  };

  // List Snapshots (XSS-safe DOM rendering)
  document.getElementById("btn-list-snaps").onclick = async () => {
    const f = document.getElementById("form-restore");
    try {
      const res = await api("/api/snapshots/list", {
        method: "POST",
        body: JSON.stringify({
          storage_type: f.storage_type.value,
          local_dir: f.local_dir.value || null,
          gdrive_profile: f.gdrive_profile.value || null,
          gdrive_folder: f.gdrive_folder.value,
          password: f.password.value || null,
        }),
      });
      const list = document.getElementById("snap-list");
      list.replaceChildren();
      if (!res.snapshots.length) {
        list.appendChild(el("div", "muted", "No snapshots found."));
      } else {
        res.snapshots.forEach((sid) => {
          const item = el("div", "list-item mono", sid);
          item.style.cursor = "pointer";
          item.onclick = () => {
            document.getElementById("rs-snap-id").value = sid;
          };
          list.appendChild(item);
        });
      }
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Verify Snapshot
  document.getElementById("btn-verify-snap").onclick = async () => {
    const f = document.getElementById("form-restore");
    try {
      const res = await api("/api/snapshots/verify", {
        method: "POST",
        body: JSON.stringify({
          storage_type: f.storage_type.value,
          local_dir: f.local_dir.value || null,
          gdrive_profile: f.gdrive_profile.value || null,
          gdrive_folder: f.gdrive_folder.value,
          snapshot_id: f.snapshot_id.value || null,
          identity_name: f.identity_name.value || null,
          password: f.password.value || null,
        }),
      });
      toast(`VERIFIED ✓ Snapshot ${res.snapshot_id} (${res.checked_blobs} blobs intact, PQC signed: ${res.pqc_signed})`);
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Keygen
  document.getElementById("form-keygen").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/identities/generate", {
        method: "POST",
        body: JSON.stringify({ name: f.name.value, password: f.password.value }),
      });
      toast(`Identity '${res.name}' generated! Fingerprint: ${res.fingerprint}`);
      f.reset();
      refreshStatus();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Google Drive Credentials
  document.getElementById("form-gdrive").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api("/api/gdrive/credentials", {
        method: "POST",
        body: JSON.stringify({
          profile_name: f.profile_name.value,
          client_config_json: f.client_config_json.value,
          password: f.password.value,
          run_oauth: f.run_oauth.checked,
        }),
      });
      toast(`Encrypted Drive profile '${res.profile}' saved.`);
      f.reset();
      refreshStatus();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Config Save
  document.getElementById("form-config").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      await api("/api/config", {
        method: "PUT",
        body: JSON.stringify({
          pipeline: appState.activePipeline,
          memory_cost_kib: Number(f.memory_cost_kib.value),
          time_cost: Number(f.time_cost.value),
          parallelism: Number(f.parallelism.value),
          compression: f.compression.value,
          padding_block_size: Number(f.padding_block_size.value),
          auto_lock_minutes: Number(f.auto_lock_minutes.value),
          language: appState.lang,
        }),
      });
      toast("Configuration saved to config.yaml");
      refreshStatus();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Initial load
  applyLanguage("fa");
  refreshStatus();
})();
