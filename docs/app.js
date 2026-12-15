/* ==========================================================================
   KashOS Interactive Showcase Controller
   ========================================================================== */

(() => {
  const html = document.documentElement;
  const themeBtn = document.getElementById("themeToggle");
  const scrollBar = document.getElementById("scrollProgress");
  const heroTilt = document.getElementById("heroDeviceTilt");

  // 1. Theme Switch (Light / Dark)
  const savedTheme = localStorage.getItem("kashos_theme") || "light";
  if (savedTheme === "dark") html.setAttribute("data-theme", "dark");
  const syncThemeIcon = () => {
    if (!themeBtn) return;
    themeBtn.textContent = html.getAttribute("data-theme") === "dark" ? "☀️" : "🌙";
  };
  syncThemeIcon();
  themeBtn?.addEventListener("click", () => {
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    if (next === "dark") html.setAttribute("data-theme", "dark");
    else html.removeAttribute("data-theme");
    localStorage.setItem("kashos_theme", next);
    syncThemeIcon();
  });

  // 2. Material Tactile Ripple on Buttons
  document.querySelectorAll(".btn, .mat-tab").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      const circle = document.createElement("span");
      const d = Math.max(btn.clientWidth, btn.clientHeight);
      const r = btn.getBoundingClientRect();
      circle.style.width = circle.style.height = `${d}px`;
      circle.style.left = `${e.clientX - r.left - d / 2}px`;
      circle.style.top = `${e.clientY - r.top - d / 2}px`;
      circle.className = "ripple-span";
      btn.querySelectorAll(".ripple-span").forEach((s) => s.remove());
      btn.appendChild(circle);
    });
  });

  // 3. Scroll Progress + Scroll-Rolling 3D Tilt Effects
  const stack3d = document.getElementById("stack3d");
  const stackLayers = Array.from(document.querySelectorAll(".stack-layer"));
  const rollSteps = Array.from(document.querySelectorAll(".roll-step-card"));
  const archSection = document.getElementById("architecture-roll");

  const setActiveStack = (idx) => {
    stackLayers.forEach((el, i) => el.classList.toggle("is-active", i === idx));
    rollSteps.forEach((el, i) => el.classList.toggle("is-active", i === idx));
    if (stack3d) {
      const tilt = (idx - 1.5) * 4;
      stack3d.style.transform = `rotateY(${tilt}deg) rotateX(${(1.5 - idx) * 2.5}deg)`;
    }
  };

  rollSteps.forEach((card, idx) => {
    card.addEventListener("click", () => setActiveStack(idx));
  });

  const onScroll = () => {
    const maxScroll = Math.max(1, document.body.scrollHeight - window.innerHeight);
    const pct = Math.min(100, Math.max(0, (window.scrollY / maxScroll) * 100));
    if (scrollBar) scrollBar.style.width = `${pct}%`;

    // Hero subtle scroll-rolling 3D perspective
    if (heroTilt) {
      const y = Math.min(window.scrollY, 650);
      const rx = (y / 650) * 11;
      const ry = -(y / 650) * 8;
      const tz = -(y / 650) * 28;
      heroTilt.style.transform = `rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateZ(${tz.toFixed(1)}px)`;
    }

    // Active architecture layer sync on scroll
    if (archSection) {
      let bestIdx = 0;
      let bestDist = Infinity;
      const anchorY = window.innerHeight * 0.42;
      rollSteps.forEach((step, idx) => {
        const rect = step.getBoundingClientRect();
        const dist = Math.abs(rect.top + rect.height / 2 - anchorY);
        if (dist < bestDist) {
          bestDist = dist;
          bestIdx = idx;
        }
      });
      setActiveStack(bestIdx);
    }
  };

  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // 4. Intersection Reveal + Smooth Frame-Latency Bars Animation
  const revealObs = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("visible");
          entry.target.querySelectorAll(".bar-fill[data-width]").forEach((bar) => {
            bar.style.width = bar.getAttribute("data-width");
          });
        }
      });
    },
    { threshold: 0.05, rootMargin: "0px 0px -20px 0px" }
  );

  document.querySelectorAll(".reveal").forEach((el) => revealObs.observe(el));

  // 5. Interactive KashFS Ciphertext Self-Healing Visualizer (H-1..H-4)
  const chunkGrid = document.getElementById("kashfsChunkGrid");
  const kfsStatus = document.getElementById("kashfsStatusText");
  let corruptIndices = new Set();

  const renderChunks = (healedSet = new Set()) => {
    if (!chunkGrid) return;
    chunkGrid.innerHTML = "";
    for (let i = 0; i < 16; i++) {
      const isParity = i >= 14; // 2 RS parity chunks over 14 ciphertext chunks (1/8 overhead model)
      const div = document.createElement("div");
      div.className = "chunk-cell" + (isParity ? " parity" : "");
      if (corruptIndices.has(i)) div.classList.add("corrupt");
      if (healedSet.has(i)) div.classList.add("healed");
      div.textContent = isParity ? `P${i - 13}` : `C${i}`;
      div.title = isParity
        ? "Reed-Solomon post-encryption parity chunk"
        : "AEAD XChaCha20-Poly1305 encrypted data chunk";
      chunkGrid.appendChild(div);
    }
  };
  renderChunks();

  document.getElementById("btnInject2")?.addEventListener("click", () => {
    corruptIndices = new Set([3, 10]);
    renderChunks();
    kfsStatus.innerHTML =
      "<strong style='color:var(--amber)'>Detected 2 bit-flipped chunks (C3, C10)</strong> via AEAD Poly1305 + BLAKE3 Merkle check (<= RS parity budget of 2). Click <b>Run Scrubber</b> to repair ciphertext.";
  });

  document.getElementById("btnInject4")?.addEventListener("click", () => {
    corruptIndices = new Set([1, 5, 8, 12]);
    renderChunks();
    kfsStatus.innerHTML =
      "<strong style='color:var(--rose)'>Detected 4 corrupted chunks (C1, C5, C8, C12)</strong> exceeding RS parity threshold (N=4 > 2).";
  });

  document.getElementById("btnRunScrub")?.addEventListener("click", () => {
    if (corruptIndices.size === 0) {
      kfsStatus.innerHTML =
        "<strong style='color:var(--mint)'>MERKLE VERIFY PASS:</strong> All 14 ciphertext + 2 parity chunks match LBA 2040 root without touching plaintext.";
      return;
    }
    if (corruptIndices.size <= 2) {
      const repaired = new Set(corruptIndices);
      corruptIndices.clear();
      renderChunks(repaired);
      kfsStatus.innerHTML =
        "<strong style='color:var(--mint)'>REED-SOLOMON RECOVERED:</strong> Ciphertext reconstructed directly from post-encrypt parity; zero plaintext exposed to scrubber.";
    } else {
      kfsStatus.innerHTML =
        "<strong style='color:var(--rose)'>FAIL-CLOSED ERROR:</strong> Corruption exceeds parity capacity (N > 2). Volume refuses malformed plaintext and halts mount cleanly.";
    }
  });

  // 6. Neomorphic Hardware Gate & CNode Capability Playground
  const gateLog = document.getElementById("gateLogOutput");
  const swNet = document.getElementById("swNetGate");
  const swUsb = document.getElementById("swUsbGate");
  const swLock = document.getElementById("swLockdown");

  const updateGateLog = () => {
    const netOn = swNet?.classList.contains("on");
    const usbOn = swUsb?.classList.contains("on");
    const lockOn = swLock?.classList.contains("on");
    if (!gateLog) return;
    if (lockOn) {
      gateLog.innerHTML =
        "[refmon-pd] <b>LOCKDOWN ASSERTED</b>: EP_FRAME_TX deleted, TCB suspended, USB Airlock DENY_ALL, key slots zeroed -> 0xCF9 reset ready.";
      return;
    }
    gateLog.innerHTML =
      `[refmon-pd] net-pd: <b>${netOn ? "GRANTED (random MAC, 0 DHCP opt 12/61)" : "REVOKED (EP_FRAME_TX deleted)"}</b> · ` +
      `usb-pd: <b>${usbOn ? "AIRLOCK HID ALLOWLIST (0409:55aa/8087:0024)" : "DEFAULT-DENY ALL PORTS"}</b>`;
  };

  [swNet, swUsb].forEach((sw) => {
    sw?.addEventListener("click", () => {
      if (swLock?.classList.contains("on")) swLock.classList.remove("on");
      sw.classList.toggle("on");
      updateGateLog();
    });
  });

  swLock?.addEventListener("click", () => {
    const activating = !swLock.classList.contains("on");
    swLock.classList.toggle("on");
    if (activating) {
      swNet?.classList.remove("on");
      swUsb?.classList.remove("on");
    }
    updateGateLog();
  });
  updateGateLog();

  // 7. Sandboxed Apps Inspector
  const appCards = document.querySelectorAll(".app-clay-card");
  const capInspector = document.getElementById("capGraphInspector");
  appCards.forEach((card) => {
    card.addEventListener("click", () => {
      const appId = card.dataset.app;
      const badge = card.dataset.badge;
      const caps = card.dataset.caps;
      if (capInspector) {
        capInspector.innerHTML =
          `<code>[CNode Walk]</code> <b>${appId}.kapp</b> (badge=${badge}) · Reachable: <code>${caps}</code> · Forbidden inter-app IPC edges: <b style="color:var(--mint)">0 (seL4_InvalidCapability)</b>`;
      }
    });
  });

  // 8. VirtualBox Video Theater Playlist (Real R13_1 .. R13_8 captures)
  const videoEl = document.getElementById("theaterVideo");
  const videoCaption = document.getElementById("theaterCaption");
  const playlistBtns = document.querySelectorAll(".playlist-item");

  playlistBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      playlistBtns.forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const src = btn.dataset.src;
      const cap = btn.dataset.cap;
      if (videoEl) {
        videoEl.src = src;
        videoEl.load();
        videoEl.play().catch(() => {});
      }
      if (videoCaption) videoCaption.textContent = cap;
    });
  });

  // 9. Material Filter Tabs for Screenshots
  const filterTabs = document.querySelectorAll(".mat-tab[data-filter]");
  const shotCards = document.querySelectorAll(".shot-card[data-cat]");
  filterTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      filterTabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const f = tab.dataset.filter;
      shotCards.forEach((card) => {
        card.style.display = f === "all" || card.dataset.cat === f ? "block" : "none";
      });
    });
  });

  // 10. Screenshot Lightbox
  const lightbox = document.getElementById("lightbox");
  const lightboxImg = document.getElementById("lightboxImg");
  document.querySelectorAll(".shot-card img, .clay-device-frame img").forEach((img) => {
    img.addEventListener("click", () => {
      if (!lightbox || !lightboxImg) return;
      lightboxImg.src = img.src;
      lightbox.classList.add("open");
    });
  });
  lightbox?.addEventListener("click", () => lightbox.classList.remove("open"));
})();
