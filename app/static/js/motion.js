/* OpsShield V2.0 Kinetic Motion Engine — Offline GSAP v3.13 + Air-Gap Ready */
window.OpsShield = window.OpsShield || {};

(function (ns) {
  const prefersReducedQuery = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  const gsapRef = window.gsap || null;
  if (gsapRef) {
    try {
      const plugins = [];
      if (window.Flip) plugins.push(window.Flip);
      if (window.Observer) plugins.push(window.Observer);
      if (window.TextPlugin) plugins.push(window.TextPlugin);
      if (window.ScrollTrigger) plugins.push(window.ScrollTrigger);
      if (plugins.length) gsapRef.registerPlugin(...plugins);
    } catch (_) {}
  }

  function isReducedMotion() {
    return Boolean(prefersReducedQuery.matches);
  }

  const mm = gsapRef && typeof gsapRef.matchMedia === "function" ? gsapRef.matchMedia() : null;

  /* -------------------------------------------------------------------------
   * 1. Interactive Precision Dot-Lattice Canvas (Theme-Aware & Idle-Paused)
   * ------------------------------------------------------------------------- */
  let ambientState = null;

  function initAmbientCanvas(canvas) {
    if (!canvas || typeof canvas.getContext !== "function") return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const spacing = 26;
    const bloomRadius = 220;
    const lerpFactor = 0.11;

    const state = {
      canvas,
      ctx,
      width: 0,
      height: 0,
      dpr: 1,
      targetX: -9999,
      targetY: -9999,
      currX: -9999,
      currY: -9999,
      pointerActive: false,
      rafId: 0,
      dirty: true,
    };
    ambientState = state;

    function getThemePalette() {
      const dark = document.documentElement.getAttribute("data-theme") !== "light";
      const online = document.documentElement.getAttribute("data-domain") === "online";
      if (online) {
        return dark
          ? {
              baseFill: "rgba(251, 191, 36, 0.14)",
              bloomRgb: "245, 158, 11",
              bloomAlphaMax: 0.56,
              haloRgb: "234, 88, 12",
              haloAlpha: 0.085,
            }
          : {
              baseFill: "rgba(180, 83, 9, 0.095)",
              bloomRgb: "245, 158, 11",
              bloomAlphaMax: 0.36,
              haloRgb: "234, 88, 12",
              haloAlpha: 0.045,
            };
      }
      return dark
        ? {
            baseFill: "rgba(148, 163, 184, 0.14)",
            bloomRgb: "24, 184, 122",
            bloomAlphaMax: 0.54,
            haloRgb: "16, 185, 129",
            haloAlpha: 0.075,
          }
        : {
            baseFill: "rgba(15, 23, 42, 0.085)",
            bloomRgb: "16, 185, 129",
            bloomAlphaMax: 0.34,
            haloRgb: "16, 185, 129",
            haloAlpha: 0.038,
          };
    }

    function resize() {
      state.dpr = Math.min(window.devicePixelRatio || 1, 2);
      state.width = window.innerWidth;
      state.height = window.innerHeight;
      canvas.width = Math.max(1, Math.floor(state.width * state.dpr));
      canvas.height = Math.max(1, Math.floor(state.height * state.dpr));
      canvas.style.width = `${state.width}px`;
      canvas.style.height = `${state.height}px`;
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);
      drawStatic();
    }

    function drawStatic() {
      const pal = getThemePalette();
      ctx.clearRect(0, 0, state.width, state.height);

      // Subtle base lattice dots
      const offsetX = (state.width % spacing) * 0.5;
      const offsetY = (state.height % spacing) * 0.5;

      ctx.fillStyle = pal.baseFill;
      ctx.beginPath();
      for (let y = offsetY; y <= state.height; y += spacing) {
        for (let x = offsetX; x <= state.width; x += spacing) {
          ctx.moveTo(x + 1, y);
          ctx.arc(x, y, 1, 0, Math.PI * 2);
        }
      }
      ctx.fill();

      if (isReducedMotion() || !state.pointerActive) return;

      // Soft radial atmosphere under pointer
      const grad = ctx.createRadialGradient(state.currX, state.currY, 0, state.currX, state.currY, bloomRadius);
      grad.addColorStop(0, `rgba(${pal.haloRgb}, ${pal.haloAlpha})`);
      grad.addColorStop(1, `rgba(${pal.haloRgb}, 0)`);
      ctx.fillStyle = grad;
      ctx.fillRect(
        Math.max(0, state.currX - bloomRadius),
        Math.max(0, state.currY - bloomRadius),
        bloomRadius * 2,
        bloomRadius * 2
      );

      // Illuminated & slightly enlarged dots inside inertia radius
      const startCol = Math.max(0, Math.floor((state.currX - bloomRadius - offsetX) / spacing));
      const endCol = Math.ceil((state.currX + bloomRadius - offsetX) / spacing);
      const startRow = Math.max(0, Math.floor((state.currY - bloomRadius - offsetY) / spacing));
      const endRow = Math.ceil((state.currY + bloomRadius - offsetY) / spacing);
      const rSq = bloomRadius * bloomRadius;

      for (let row = startRow; row <= endRow; row++) {
        const y = offsetY + row * spacing;
        if (y < 0 || y > state.height) continue;
        for (let col = startCol; col <= endCol; col++) {
          const x = offsetX + col * spacing;
          if (x < 0 || x > state.width) continue;
          const dx = x - state.currX;
          const dy = y - state.currY;
          const dSq = dx * dx + dy * dy;
          if (dSq >= rSq) continue;
          const t = 1 - Math.sqrt(dSq) / bloomRadius;
          const eased = t * t;
          const alpha = pal.bloomAlphaMax * eased;
          const radius = 1 + 1.05 * eased;
          ctx.fillStyle = `rgba(${pal.bloomRgb}, ${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(x, y, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    function tick() {
      state.rafId = 0;
      if (document.hidden || isReducedMotion()) {
        drawStatic();
        return;
      }

      const dx = state.targetX - state.currX;
      const dy = state.targetY - state.currY;
      state.currX += dx * lerpFactor;
      state.currY += dy * lerpFactor;

      drawStatic();

      const settled = Math.abs(dx) < 0.35 && Math.abs(dy) < 0.35;
      if (!settled && state.pointerActive) {
        state.rafId = requestAnimationFrame(tick);
      } else {
        state.currX = state.targetX;
        state.currY = state.targetY;
        state.dirty = false;
      }
    }

    function scheduleTick() {
      if (state.rafId || document.hidden || isReducedMotion()) return;
      state.rafId = requestAnimationFrame(tick);
    }

    state.redraw = drawStatic;

    window.addEventListener("resize", resize, { passive: true });
    document.addEventListener(
      "pointermove",
      (ev) => {
        if (isReducedMotion()) return;
        if (!state.pointerActive) {
          state.currX = ev.clientX;
          state.currY = ev.clientY;
          state.pointerActive = true;
        }
        state.targetX = ev.clientX;
        state.targetY = ev.clientY;
        state.dirty = true;
        scheduleTick();
      },
      { passive: true }
    );
    document.addEventListener("pointerleave", () => {
      state.pointerActive = false;
      drawStatic();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && state.rafId) {
        cancelAnimationFrame(state.rafId);
        state.rafId = 0;
      } else if (!document.hidden && state.pointerActive && state.dirty) {
        scheduleTick();
      }
    });

    if (prefersReducedQuery.addEventListener) {
      prefersReducedQuery.addEventListener("change", () => {
        if (isReducedMotion() && state.rafId) {
          cancelAnimationFrame(state.rafId);
          state.rafId = 0;
        }
        drawStatic();
      });
    }

    resize();
  }

  function refreshAmbientTheme() {
    if (ambientState && typeof ambientState.redraw === "function") {
      ambientState.redraw();
    }
  }

  /* -------------------------------------------------------------------------
   * 2. Specular Spotlight & Masked 1px Metallic Border Illumination
   * ------------------------------------------------------------------------- */
  let spotlightBound = false;
  const SPOTLIGHT_SELECTOR =
    ".bento-card, .bento-subcard, .panel, .os-tile, .lane-card, .path-card, .archify-panel, .intel-console, .decision-card, .guard-card, .arch-node";

  function initSpotlightBorders() {
    if (spotlightBound) return;
    spotlightBound = true;

    let rafId = 0;
    let lastEvent = null;
    let activeEl = null;

    document.addEventListener(
      "pointermove",
      (ev) => {
        lastEvent = ev;
        if (rafId) return;
        rafId = requestAnimationFrame(() => {
          rafId = 0;
          const nextEl =
            lastEvent && lastEvent.target && lastEvent.target.closest
              ? lastEvent.target.closest(SPOTLIGHT_SELECTOR)
              : null;

          if (activeEl && activeEl !== nextEl) {
            activeEl.classList.remove("is-spotlit");
          }
          activeEl = nextEl;
          if (!nextEl) return;

          const rect = nextEl.getBoundingClientRect();
          nextEl.style.setProperty("--mx", `${(lastEvent.clientX - rect.left).toFixed(1)}px`);
          nextEl.style.setProperty("--my", `${(lastEvent.clientY - rect.top).toFixed(1)}px`);
          nextEl.classList.add("is-spotlit");
        });
      },
      { passive: true }
    );

    document.addEventListener("pointerleave", () => {
      if (activeEl) {
        activeEl.classList.remove("is-spotlit");
        activeEl = null;
      }
    });
  }

  /* -------------------------------------------------------------------------
   * 3. Shared Sliding Gliding Indicator (Tabs, Mode Switcher, Sidebar Nav)
   * ------------------------------------------------------------------------- */
  function attachSlidingIndicator(container, itemSelector, activeSelector, opts = {}) {
    if (!container) return null;
    const orientation = opts.orientation || "horizontal";

    if (container._slidingIndicator) {
      container._slidingIndicator.update();
      return container._slidingIndicator;
    }

    container.classList.add("has-sliding-indicator");
    if (orientation === "vertical") {
      container.classList.add("sliding-vertical");
    }

    let indicator = container.querySelector(":scope > .sliding-indicator");
    if (!indicator) {
      indicator = document.createElement("span");
      indicator.className = `sliding-indicator ${orientation === "vertical" ? "is-vertical" : "is-horizontal"}`;
      indicator.setAttribute("aria-hidden", "true");
      container.insertBefore(indicator, container.firstChild);
    }

    let initialized = false;

    function update(instant = false) {
      const active = container.querySelector(activeSelector || `${itemSelector}.active`);
      if (!active) {
        indicator.style.opacity = "0";
        return;
      }
      const cRect = container.getBoundingClientRect();
      const aRect = active.getBoundingClientRect();
      if (cRect.width === 0 || aRect.width === 0) return;

      const x = aRect.left - cRect.left + container.scrollLeft;
      const y = aRect.top - cRect.top + container.scrollTop;

      if (!initialized || instant || isReducedMotion()) {
        indicator.classList.add("no-anim");
      }

      indicator.style.width = `${aRect.width.toFixed(1)}px`;
      indicator.style.height = `${aRect.height.toFixed(1)}px`;
      indicator.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0)`;
      indicator.style.opacity = "1";

      if (!initialized || instant) {
        void indicator.offsetWidth;
        requestAnimationFrame(() => indicator.classList.remove("no-anim"));
        initialized = true;
      }
    }

    const handle = { update };
    container._slidingIndicator = handle;

    if (typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(() => update(true));
      ro.observe(container);
      container._slidingIndicatorRO = ro;
    }

    // Wait one paint for layout metrics to stabilize
    requestAnimationFrame(() => update(true));
    return handle;
  }

  function updateSlidingIndicator(container) {
    if (container && container._slidingIndicator) {
      container._slidingIndicator.update(false);
    }
  }

  /* -------------------------------------------------------------------------
   * 4. View Choreography: Staggered Blur-Fade, NumberTicker, Ring & Bars
   * ------------------------------------------------------------------------- */
  function animateCounters(root = document) {
    if (!root || !root.querySelectorAll) return;
    const reduced = isReducedMotion();
    root.querySelectorAll("[data-count]").forEach((el) => {
      const target = Number(el.dataset.count);
      const decimals = Number(el.dataset.decimals || 0);
      if (!Number.isFinite(target)) return;
      if (reduced || target === 0) {
        el.textContent = decimals > 0 ? target.toFixed(decimals) : String(Math.round(target));
        return;
      }
      const duration = 520;
      const start = performance.now();
      const step = (now) => {
        const p = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - p, 3);
        const val = target * eased;
        el.textContent = decimals > 0 ? val.toFixed(decimals) : String(Math.round(val));
        if (p < 1) {
          requestAnimationFrame(step);
        } else {
          el.textContent = decimals > 0 ? target.toFixed(decimals) : String(Math.round(target));
          el.classList.add("tick-settled");
          setTimeout(() => el.classList.remove("tick-settled"), 420);
        }
      };
      requestAnimationFrame(step);
    });
  }

  function choreographView(container) {
    if (!container) return;
    container.classList.remove("bars-revealed");

    const reduced = isReducedMotion();
    const chunks = Array.from(container.querySelectorAll("[data-stagger]"));

    if (gsapRef && !reduced && chunks.length) {
      gsapRef.killTweensOf(chunks);
      gsapRef.fromTo(
        chunks,
        { opacity: 0, y: 12 },
        {
          opacity: 1,
          y: 0,
          duration: 0.42,
          stagger: 0.045,
          ease: "power3.out",
          clearProps: "transform",
        }
      );
      chunks.forEach((el) => el.classList.add("stagger-in"));
    } else {
      chunks.forEach((el, idx) => {
        const explicitIdx = Number(el.dataset.stagger);
        const order = Number.isFinite(explicitIdx) && el.dataset.stagger !== "" ? explicitIdx : Math.min(idx, 6);
        el.style.setProperty("--stagger-idx", String(order));
        el.classList.remove("stagger-in");
        if (!reduced) void el.offsetWidth;
        el.classList.add("stagger-in");
      });
    }

    // Animate Shield Pulse / telemetry SVG progress rings via GSAP
    const rings = Array.from(container.querySelectorAll(".ring-progress[data-target-offset], .shield-ring-progress[data-target-offset]"));
    if (gsapRef && !reduced && rings.length) {
      rings.forEach((circle) => {
        const target = Number(circle.dataset.targetOffset);
        if (Number.isFinite(target)) {
          gsapRef.to(circle, {
            strokeDashoffset: target,
            duration: 0.72,
            ease: "power2.out",
          });
        }
      });
    } else {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          rings.forEach((circle) => {
            circle.style.strokeDashoffset = circle.dataset.targetOffset;
          });
        });
      });
    }

    // Illuminate Blast-Radius chain nodes sequentially when present
    const brNodes = Array.from(container.querySelectorAll(".br-node"));
    if (gsapRef && !reduced && brNodes.length) {
      gsapRef.fromTo(
        brNodes,
        { opacity: 0.25, y: 6, scale: 0.99 },
        { opacity: 1, y: 0, scale: 1, duration: 0.24, stagger: 0.035, ease: "power2.out", clearProps: "transform,opacity" }
      );
    }

    requestAnimationFrame(() => {
      container.classList.add("bars-revealed");
    });

    attachMagneticButtons(container);
    animateCounters(container);
  }

  /* -------------------------------------------------------------------------
   * 4b. GSAP Flip Continuity & Magnetic Tactile Micro-interactions
   * ------------------------------------------------------------------------- */
  function flipTransition(selectorOrEls, mutateFn, opts = {}) {
    const canFlip = Boolean(gsapRef && window.Flip && !isReducedMotion());
    if (!canFlip) {
      if (typeof mutateFn === "function") mutateFn();
      return;
    }
    try {
      const state = window.Flip.getState(selectorOrEls);
      if (typeof mutateFn === "function") mutateFn();
      window.Flip.from(state, {
        duration: opts.duration || 0.42,
        ease: opts.ease || "power3.inOut",
        absolute: opts.absolute !== undefined ? opts.absolute : false,
        nested: true,
        stagger: opts.stagger || 0,
      });
    } catch (_) {
      if (typeof mutateFn === "function") mutateFn();
    }
  }

  function animateCopilotAnswer(container) {
    if (!container) return;
    const items = Array.from(container.querySelectorAll(".copilot-anim"));
    if (!items.length) return;
    if (gsapRef && !isReducedMotion()) {
      gsapRef.killTweensOf(items);
      gsapRef.fromTo(
        items,
        { opacity: 0, y: 10 },
        { opacity: 1, y: 0, duration: 0.32, stagger: 0.04, ease: "power3.out", clearProps: "transform" }
      );
    }
  }

  function attachMagneticButtons(root = document) {
    if (!gsapRef || isReducedMotion()) return;
    const canHover = window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    if (!canHover) return;
    root.querySelectorAll(".btn-magnetic").forEach((btn) => {
      if (btn.dataset.magBound === "1") return;
      btn.dataset.magBound = "1";
      const qx = gsapRef.quickTo(btn, "x", { duration: 0.25, ease: "power2.out" });
      const qy = gsapRef.quickTo(btn, "y", { duration: 0.25, ease: "power2.out" });
      btn.addEventListener("pointermove", (ev) => {
        const r = btn.getBoundingClientRect();
        const dx = ((ev.clientX - (r.left + r.width / 2)) / (r.width / 2)) * 3;
        const dy = ((ev.clientY - (r.top + r.height / 2)) / (r.height / 2)) * 2.5;
        qx(dx);
        qy(dy);
      });
      btn.addEventListener("pointerleave", () => {
        qx(0);
        qy(0);
      });
      btn.addEventListener("pointerdown", () => {
        gsapRef.to(btn, { scale: 0.97, duration: 0.09, ease: "power2.out" });
      });
      btn.addEventListener("pointerup", () => {
        gsapRef.to(btn, { scale: 1, duration: 0.16, ease: "power2.out" });
      });
    });
  }

  if (mm) {
    mm.add("(prefers-reduced-motion: reduce)", () => {
      document.documentElement.classList.add("reduced-motion");
      return () => document.documentElement.classList.remove("reduced-motion");
    });
  }

  /* -------------------------------------------------------------------------
   * 5. Circular View-Transition Theme Iris Wipe (with safe fallback)
   * ------------------------------------------------------------------------- */
  function transitionTheme(nextTheme, triggerEl, applyFn) {
    const canVT = typeof document.startViewTransition === "function" && !isReducedMotion();
    if (!canVT) {
      document.documentElement.classList.add("theme-switching");
      applyFn(nextTheme);
      refreshAmbientTheme();
      void document.documentElement.offsetHeight;
      requestAnimationFrame(() => {
        document.documentElement.classList.remove("theme-switching");
      });
      return;
    }

    let x = window.innerWidth * 0.5;
    let y = window.innerHeight * 0.5;
    if (triggerEl && typeof triggerEl.getBoundingClientRect === "function") {
      const rect = triggerEl.getBoundingClientRect();
      x = rect.left + rect.width * 0.5;
      y = rect.top + rect.height * 0.5;
    }
    const endRadius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y)
    );

    const transition = document.startViewTransition(() => {
      applyFn(nextTheme);
      refreshAmbientTheme();
    });

    transition.ready
      .then(() => {
        document.documentElement.animate(
          {
            clipPath: [
              `circle(0px at ${x}px ${y}px)`,
              `circle(${endRadius}px at ${x}px ${y}px)`,
            ],
          },
          {
            duration: 500,
            easing: "cubic-bezier(0.22, 1, 0.36, 1)",
            pseudoElement: "::view-transition-new(root)",
          }
        );
      })
      .catch(() => {});
  }

  /* -------------------------------------------------------------------------
   * 6. Global Scanning Laser Beam State
   * ------------------------------------------------------------------------- */
  function setScanningState(active) {
    const topbar = document.querySelector(".topbar");
    const brand = document.getElementById("brandHome");
    const bar = document.getElementById("scanProgressBar");
    const flag = Boolean(active);
    if (topbar) topbar.classList.toggle("is-scanning", flag);
    if (brand) brand.classList.toggle("is-scanning", flag);
    if (bar) bar.classList.toggle("is-scanning", flag);
  }

  /* -------------------------------------------------------------------------
   * 7. Smooth Enter/Exit Overlay Closer (Re-open safe via token counter)
   * ------------------------------------------------------------------------- */
  function cancelOverlayClose(backdropEl, surfaceEl) {
    if (backdropEl) {
      backdropEl._closeToken = (backdropEl._closeToken || 0) + 1;
      backdropEl.classList.remove("is-closing");
    }
    if (surfaceEl) {
      surfaceEl.classList.remove("is-closing");
    }
  }

  function closeOverlaySmooth(backdropEl, surfaceEl, durationMs = 160, onAfterClose = null) {
    if (!backdropEl || backdropEl.classList.contains("hidden")) {
      if (typeof onAfterClose === "function") onAfterClose();
      return;
    }
    const token = (backdropEl._closeToken || 0) + 1;
    backdropEl._closeToken = token;

    if (isReducedMotion()) {
      backdropEl.classList.add("hidden");
      backdropEl.classList.remove("is-closing");
      if (surfaceEl) {
        surfaceEl.classList.add("hidden");
        surfaceEl.classList.remove("is-closing");
      }
      if (typeof onAfterClose === "function") onAfterClose();
      return;
    }

    backdropEl.classList.add("is-closing");
    if (surfaceEl) surfaceEl.classList.add("is-closing");

    setTimeout(() => {
      if (backdropEl._closeToken !== token) return;
      backdropEl.classList.add("hidden");
      backdropEl.classList.remove("is-closing");
      if (surfaceEl) {
        surfaceEl.classList.add("hidden");
        surfaceEl.classList.remove("is-closing");
      }
      if (typeof onAfterClose === "function") onAfterClose();
    }, durationMs);
  }

  ns.motion = {
    gsapLoaded: Boolean(gsapRef),
    flipLoaded: Boolean(window.Flip),
    isReducedMotion,
    initAmbientCanvas,
    refreshAmbientTheme,
    initSpotlightBorders,
    attachSlidingIndicator,
    updateSlidingIndicator,
    animateCounters,
    choreographView,
    flipTransition,
    animateCopilotAnswer,
    attachMagneticButtons,
    transitionTheme,
    setScanningState,
    cancelOverlayClose,
    closeOverlaySmooth,
  };
})(window.OpsShield);
