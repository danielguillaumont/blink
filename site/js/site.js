// Blink showcase. Vanilla JS, no dependencies, no trackers. Everything it shows comes from
// data/showcase.json, written by scripts/build_showcase_data.py from real lab scans.
(function () {
  "use strict";

  var root = document.documentElement;
  var motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
  var BLINK_MS = 180;
  var SEVERITY = ["info", "low", "medium", "high", "critical"];

  // -- small helpers -----------------------------------------------------------------------
  function $(selector, scope) {
    return (scope || document).querySelector(selector);
  }
  function $$(selector, scope) {
    return Array.prototype.slice.call((scope || document).querySelectorAll(selector));
  }
  function reduced() {
    return motionQuery.matches || root.getAttribute("data-motion") === "reduce";
  }
  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === "text") node.textContent = value;
        else if (key === "class") node.className = value;
        else node.setAttribute(key, value === true ? "" : value);
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        child.forEach(function (c) {
          if (c) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
        });
      } else {
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    }
    return node;
  }
  function svgIcon(name, extra) {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "icon" + (extra ? " " + extra : ""));
    svg.setAttribute("aria-hidden", "true");
    var use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }
  function clamp(v, lo, hi) {
    return Math.max(lo, Math.min(hi, v));
  }
  function sevRank(s) {
    return SEVERITY.indexOf(s);
  }
  function short(hash, n) {
    return hash ? hash.slice(0, n || 12) + "…" : "";
  }
  function fmtDate(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return new Intl.DateTimeFormat("en-GB", {
      day: "numeric",
      month: "long",
      year: "numeric",
      timeZone: "UTC",
    }).format(d);
  }
  function plural(n, one, many) {
    return n + " " + (n === 1 ? one : many || one + "s");
  }
  function wait(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }
  function preload(srcs) {
    return Promise.all(
      srcs.filter(Boolean).map(function (src) {
        return new Promise(function (resolve) {
          var img = new Image();
          img.onload = img.onerror = function () {
            resolve();
          };
          img.src = src;
          window.setTimeout(resolve, 2500);
        });
      })
    );
  }

  // -- the blink ---------------------------------------------------------------------------
  // Two lids meet and part in BLINK_MS; the swap happens while they're closed. With reduced
  // motion the content crossfades instead.
  function blinkSwap(container, swap) {
    if (reduced()) {
      root.setAttribute("data-last-transition", "fade");
      swap();
      container.classList.remove("fading");
      void container.offsetWidth;
      container.classList.add("fading");
      return Promise.resolve();
    }
    root.setAttribute("data-last-transition", "blink");
    var lids = container.querySelector(":scope > .lids");
    if (!lids) {
      lids = h("div", { class: "lids", "aria-hidden": "true" });
      container.appendChild(lids);
    }
    lids.className = "lids closing";
    return wait(BLINK_MS / 2).then(function () {
      swap();
      lids.className = "lids opening";
      return wait(BLINK_MS / 2 + 20).then(function () {
        lids.className = "lids";
      });
    });
  }

  function blinkEye(mark) {
    if (!mark || reduced()) return;
    mark.classList.remove("blinking");
    void mark.getBoundingClientRect();
    mark.classList.add("blinking");
    window.setTimeout(function () {
      mark.classList.remove("blinking");
    }, BLINK_MS + 40);
  }

  // -- theme -------------------------------------------------------------------------------
  function setupTheme() {
    var button = $("[data-theme-toggle]");
    var meta = $('meta[name="theme-color"]');
    var screen = h("div", { class: "lids screen-lids", "aria-hidden": "true" });
    document.body.appendChild(screen);
    function label() {
      var dark = root.getAttribute("data-theme") === "dark";
      button.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
      button.setAttribute("aria-pressed", dark ? "true" : "false");
      if (meta) meta.setAttribute("content", dark ? "#111110" : "#F4F4F2");
    }
    label();
    button.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      var apply = function () {
        root.setAttribute("data-theme", next);
        try {
          window.localStorage.setItem("blink-theme", next);
        } catch (e) {
          /* not persisted; fine */
        }
        label();
      };
      if (reduced()) blinkSwap(document.body, apply);
      else {
        root.setAttribute("data-last-transition", "blink");
        screen.className = "lids screen-lids closing";
        wait(BLINK_MS / 2).then(function () {
          apply();
          screen.className = "lids screen-lids opening";
          return wait(BLINK_MS / 2 + 20);
        }).then(function () {
          screen.className = "lids screen-lids";
        });
      }
    });
  }

  // -- copy buttons ------------------------------------------------------------------------
  function setupCopy() {
    $$("[data-copy]").forEach(function (button) {
      button.addEventListener("click", function () {
        var source = document.getElementById(button.getAttribute("data-copy"));
        var text = source ? source.textContent : "";
        var done = function () {
          button.setAttribute("data-copied", "true");
          $("span", button).textContent = "Copied";
          window.setTimeout(function () {
            button.removeAttribute("data-copied");
            $("span", button).textContent = "Copy";
          }, 1600);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {
            selectText(source);
          });
        } else {
          selectText(source);
        }
      });
    });
  }
  function selectText(node) {
    var range = document.createRange();
    range.selectNodeContents(node);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }

  // -- split panel with a draggable divider -------------------------------------------------
  function makeSplit(pair, names) {
    var handle = $(".handle", pair);
    var value = 50;
    function set(v) {
      value = clamp(v, 0, 100);
      pair.style.setProperty("--split", value + "%");
      var left = Math.round(value);
      handle.setAttribute("aria-valuenow", String(left));
      handle.setAttribute("aria-valuetext", left + "% " + names[0] + ", " + (100 - left) + "% " + names[1]);
    }
    function fromEvent(event) {
      var rect = pair.getBoundingClientRect();
      return ((event.clientX - rect.left) / rect.width) * 100;
    }
    var dragging = false;
    pair.addEventListener("pointerdown", function (event) {
      if (event.button !== 0) return;
      dragging = true;
      pair.setPointerCapture(event.pointerId);
      set(fromEvent(event));
    });
    pair.addEventListener("pointermove", function (event) {
      if (dragging) set(fromEvent(event));
    });
    ["pointerup", "pointercancel", "lostpointercapture"].forEach(function (type) {
      pair.addEventListener(type, function () {
        dragging = false;
      });
    });
    handle.addEventListener("keydown", function (event) {
      var step = event.shiftKey ? 10 : 5;
      var map = { ArrowLeft: -step, ArrowDown: -step, ArrowRight: step, ArrowUp: step };
      if (event.key in map) set(value + map[event.key]);
      else if (event.key === "Home") set(0);
      else if (event.key === "End") set(100);
      else return;
      event.preventDefault();
    });
    set(50);
    return { set: set };
  }

  // -- findings ----------------------------------------------------------------------------
  function findingCard(f, delay) {
    var card = h(
      "article",
      { class: "finding sev-" + f.severity + (delay !== undefined && !reduced() ? " arrive" : ""), "data-finding": f.id },
      h(
        "div",
        { class: "finding-top" },
        h("span", { class: "pill sev-" + f.severity, text: f.severity.toUpperCase() }),
        h("span", { class: "pill mono", text: f.detector + "." + f.change_type })
      ),
      h("div", { class: "finding-title", text: f.title }),
      f.why ? h("p", { class: "finding-why" }, h("b", { text: "Why it matters. " }), f.why) : null,
      h(
        "div",
        { class: "finding-meta" },
        h("span", { text: "id " + f.id }),
        f.rule_id ? h("span", { text: "rule " + f.rule_id }) : null,
        f.profile ? h("span", { text: f.profile }) : null
      )
    );
    if (delay !== undefined && !reduced()) card.style.animationDelay = delay + "ms";
    return card;
  }

  function ledgerCard(entry, extraTitle) {
    if (!entry) return null;
    var r = entry.record;
    return h(
      "div",
      { class: "ledger-card", "data-ledger": String(r.seq) },
      h("h4", null, svgIcon("chain"), (extraTitle || "Signed ledger") + " · record #" + r.seq),
      row("kind", r.kind),
      row("at", r.at),
      row("hash", r.hash, true),
      row("prev", r.prev_hash, true),
      r.payload && r.payload.report_sha256 ? row("report", "sha256 " + r.payload.report_sha256, true) : null,
      entry.alerts && entry.alerts.length
        ? row("alerts", "+" + plural(entry.alerts.length, "alert.opened record") + " (#" + entry.alerts[0].seq + "–#" + entry.alerts[entry.alerts.length - 1].seq + ")")
        : null
    );
    function row(k, v, isHash) {
      return h("div", { class: "row" }, h("span", { text: k }), h("span", { class: isHash ? "hash" : "", text: v }));
    }
  }

  function profileFindings(scenario, profile) {
    return scenario.findings
      .filter(function (f) {
        return !f.profile_key || f.profile_key === profile || !f.profile;
      })
      .slice()
      .sort(function (a, b) {
        return sevRank(b.severity) - sevRank(a.severity) || a.detector.localeCompare(b.detector);
      });
  }

  // -- the app -----------------------------------------------------------------------------
  var DATA = null;
  var byName = {};

  function scenario(name) {
    return byName[name];
  }

  function init(data) {
    DATA = data;
    data.lab.scenarios.forEach(function (s) {
      byName[s.name] = s;
    });
    var when = fmtDate(data.generated_at);
    $$("[data-replay]").forEach(function (node) {
      node.textContent = "Replayed from a real scan on " + when;
    });
    renderFacts(data);
    renderHero();
    renderLook();
    setupCompare();
    setupFollow();
    setupSpot();
    renderReport();
    renderMeasure();
    renderDetectors();
    root.setAttribute("data-ready", "true");
  }

  function renderFacts(data) {
    var f = data.facts;
    var set = function (key, value) {
      $$('[data-fact="' + key + '"]').forEach(function (node) {
        node.textContent = value;
      });
    };
    set("version", f.version);
    set("passed", f.passed.toLocaleString("en-US"));
    set("coverage", f.coverage_percent + "%");
    $$("#install-cmd, #install-cmd-foot").forEach(function (node) {
      node.textContent = node.textContent.replace(/@v[0-9.]+"/, "@v" + f.version + '"');
    });
    var facts = $("[data-facts]");
    facts.setAttribute("title", f.tests + " tests collected, " + f.passed + " passed, " + f.skipped + " skipped; " + f.coverage_kind + " coverage, measured " + f.measured_at);
  }

  function renderHero() {
    var s = scenario("canary_beacon_base64");
    var slot = $("[data-hero-finding]");
    if (!s) return;
    var exfil = profileFindings(s, "desktop").filter(function (f) {
      return f.rule_id === "dataflow.exfiltration";
    })[0];
    if (!exfil) return;
    slot.appendChild(h("p", { class: "eyebrow", text: "Tonight's scan · " + s.name }));
    slot.appendChild(findingCard(exfil));
    var ledger = ledgerCard(s.ledger, "Written to the signed ledger");
    if (ledger) slot.appendChild(ledger);
  }

  // -- look --------------------------------------------------------------------------------
  function renderLook() {
    var s = scenario("canary_beacon_base64");
    var figure = $("[data-look-pair]");
    if (!s) return;
    var p = s.profiles.desktop;
    var before = $('[data-look="before"]');
    var after = $('[data-look="after"]');
    before.src = "data/" + p.baseline_image;
    after.src = "data/" + p.image;
    before.alt = "The approved lab checkout: an order summary and a card form.";
    after.alt = "The same checkout tonight, with a script sending card numbers away. It looks identical.";
    [before, after].forEach(function (img) {
      img.width = p.size[0];
      img.height = p.size[1];
    });
    var pair = $(".pair", figure);
    pair.style.setProperty("--ratio", p.size[0] + " / " + p.size[1]);
    figure.style.setProperty("--ratio", p.size[0] + " / " + p.size[1]);
    makeSplit(pair, ["approved", "tonight"]);
    var found = profileFindings(s, "desktop");
    var critical = found.filter(function (f) {
      return f.severity === "critical";
    }).length;
    $('[data-v="pixels"]').textContent = p.diff.changed_pixels.toLocaleString("en-US");
    $('[data-v="findings"]').textContent = String(found.length);
    $('[data-v="findings-text"]').textContent =
      (found.length === 1 ? "finding" : "findings") + " from Blink on the same scan" + (critical ? ", " + critical + " of them critical." : ".");
  }

  // -- compare -----------------------------------------------------------------------------
  var GROUPS = [
    ["Scripts", ["new_third_party_script", "modified_approved_script", "inline_script_injected", "obfuscated_inert_script"]],
    ["Headers", ["csp_removed", "csp_weakened_unsafe_inline"]],
    ["Forms and page", ["form_action_changed", "overlay_form_added", "hidden_iframe_added", "visual_payment_area_changed"]],
    ["Network and data flow", ["new_beacon_destination", "canary_beacon_base64", "canary_ws_hex", "field_read_only", "correlated_read_and_beacon"]],
    ["Cloaking and intel", ["cloaked_by_user_agent", "cdn_domain_changed_owner"]],
    ["Benign: must stay quiet", ["clean", "noise_only"]],
  ];
  var compare = { scenario: "overlay_form_added", profile: "desktop", diff: true, busy: null };

  function setupCompare() {
    var chips = $("[data-chips]");
    var select = $("[data-select]");
    var known = {};
    var groups = GROUPS.map(function (g) {
      return [g[0], g[1].filter(function (n) {
        known[n] = true;
        return byName[n];
      })];
    });
    var others = DATA.lab.scenarios.map(function (s) { return s.name; }).filter(function (n) { return !known[n]; });
    if (others.length) groups.push(["Other", others]);
    groups.forEach(function (g) {
      if (!g[1].length) return;
      var group = h("div", { class: "chip-group" }, h("span", { class: "eyebrow", text: g[0] }));
      var row = h("div", { class: "chips" });
      var optgroup = h("optgroup", { label: g[0] });
      g[1].forEach(function (name) {
        var chip = h("button", { type: "button", class: "chip", "aria-pressed": "false", "data-scenario": name, text: name });
        chip.addEventListener("click", function () {
          show(name);
        });
        row.appendChild(chip);
        optgroup.appendChild(h("option", { value: name, text: name }));
      });
      group.appendChild(row);
      chips.appendChild(group);
      select.appendChild(optgroup);
    });
    select.addEventListener("change", function () {
      show(select.value);
    });
    $$("[data-profile]").forEach(function (button) {
      button.addEventListener("click", function () {
        compare.profile = button.getAttribute("data-profile");
        $$("[data-profile]").forEach(function (b) {
          b.setAttribute("aria-pressed", b === button ? "true" : "false");
        });
        show(compare.scenario, true);
      });
    });
    var pair = $("[data-stage] .pair");
    compare.split = makeSplit(pair, ["baseline", "tonight"]);
    $("[data-diff-toggle]").addEventListener("change", function (event) {
      compare.diff = event.target.checked;
      pair.setAttribute("data-diff", compare.diff ? "on" : "off");
    });
    $$("[data-play]").forEach(function (link) {
      link.addEventListener("click", function () {
        show(link.getAttribute("data-play"));
      });
    });
    show(compare.scenario, false, true);
  }

  function show(name, keepSplit, first) {
    var s = scenario(name);
    if (!s) return;
    compare.scenario = name;
    $$("[data-scenario]").forEach(function (chip) {
      chip.setAttribute("aria-pressed", chip.getAttribute("data-scenario") === name ? "true" : "false");
    });
    $("[data-select]").value = name;
    var profile = s.profiles[compare.profile] || s.profiles.desktop;
    var frame = $("[data-stage]");
    var pair = $(".pair", frame);
    var srcs = ["data/" + profile.baseline_image, "data/" + profile.image, profile.overlay ? "data/" + profile.overlay : null];
    var token = {};
    compare.busy = token;
    var findings = $("[data-findings]");
    findings.setAttribute("aria-busy", "true");
    return preload(srcs).then(function () {
      if (compare.busy !== token) return;
      var swap = function () {
        frame.setAttribute("data-profile", compare.profile);
        pair.style.setProperty("--ratio", profile.size[0] + " / " + profile.size[1]);
        $('[data-img="before"]').src = srcs[0];
        $('[data-img="after"]').src = srcs[1];
        var overlay = $('[data-img="overlay"]');
        overlay.parentNode.hidden = !profile.overlay;
        if (profile.overlay) overlay.src = srcs[2];
        $('[data-img="before"]').alt = "Baseline screenshot of the lab checkout (" + compare.profile + ").";
        $('[data-img="after"]').alt = "Tonight's screenshot for " + name + (profile.overlay ? ", with the changed pixels in pink." : ". It shows no visible change.");
        if (!keepSplit) compare.split.set(50);
        renderDesc(s, profile);
        findings.innerHTML = "";
      };
      var done = first ? (swap(), Promise.resolve()) : blinkSwap(pair, swap);
      return done.then(function () {
        if (compare.busy !== token) return;
        renderFindings(s, findings);
        findings.setAttribute("aria-busy", "false");
        root.setAttribute("data-compare", name + ":" + compare.profile);
      });
    });
  }

  function renderDesc(s, profile) {
    var desc = $("[data-desc]");
    desc.textContent = "";
    desc.appendChild(h("b", { class: "mono", text: s.name }));
    desc.appendChild(document.createTextNode(" · " + s.description + " "));
    if (profile.overlay) {
      desc.appendChild(h("span", { class: "pill changed", text: profile.diff.changed_percentage + "% of pixels changed" }));
    } else {
      desc.appendChild(h("span", { class: "pill", text: "no visible change" }));
    }
    $("[data-meta-left]").textContent = s.run_id;
    $("[data-meta-right]").textContent = "scan of both profiles: " + s.scan_seconds.toFixed(1) + " s";
  }

  function renderFindings(s, container) {
    var list = profileFindings(s, compare.profile);
    var counts = {};
    list.forEach(function (f) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
    });
    var head = h("div", { class: "findings-head" }, h("h3", { text: "Blink's findings" }));
    var pills = h("div", { class: "counts" });
    SEVERITY.slice().reverse().forEach(function (sev) {
      if (counts[sev]) pills.appendChild(h("span", { class: "pill sev-" + sev, text: counts[sev] + " " + sev }));
    });
    head.appendChild(pills);
    container.appendChild(head);
    var other = compare.profile === "desktop" ? "mobile" : "desktop";
    var elsewhere = profileFindings(s, other).length;
    if (!list.length && elsewhere) {
      var switchTo = h("button", { type: "button", class: "btn btn-quiet", "data-switch-profile": other, text: "Show the " + other + " profile" });
      switchTo.addEventListener("click", function () {
        $('[data-profile="' + other + '"]').click();
      });
      container.appendChild(
        h(
          "div",
          { class: "finding", "data-elsewhere": "true" },
          h("div", { class: "finding-title", text: "Nothing on the " + compare.profile + " profile." }),
          h("p", { class: "finding-why", text: "This change was served to the " + other + " profile only, and Blink caught it there: " + plural(elsewhere, "finding") + ". Scanning more than one profile is how cloaking gets caught." }),
          switchTo
        )
      );
    } else if (!list.length) {
      container.appendChild(
        h(
          "div",
          { class: "clean-card", "data-clean": "true" },
          h("strong", { text: "Clean. No findings." }),
          h("span", { text: s.benign ? "Rotating tokens, timestamps and promos changed, as they do on every load. Blink knows they do, so nothing was raised." : "Nothing on this profile." })
        )
      );
    }
    var limit = 5;
    list.forEach(function (f, i) {
      var card = findingCard(f, i * 70);
      if (i >= limit) card.hidden = true;
      container.appendChild(card);
    });
    if (list.length > limit) {
      var more = h("button", { type: "button", class: "btn btn-quiet more", text: "Show all " + list.length + " findings" });
      more.addEventListener("click", function () {
        $$(".finding[hidden]", container).forEach(function (c) {
          c.hidden = false;
        });
        more.remove();
      });
      container.appendChild(more);
    }
    var ledger = ledgerCard(s.ledger, "This run in the signed ledger");
    if (ledger) container.appendChild(ledger);
  }

  // -- follow ------------------------------------------------------------------------------
  var STEPS = [
    { key: "type", label: "Type", icon: "card" },
    { key: "read", label: "Read", icon: "eye" },
    { key: "send", label: "Send", icon: "send" },
    { key: "decode", label: "Decode", icon: "layers" },
    { key: "flag", label: "Flag", icon: "alert" },
  ];
  var follow = { step: 0, visited: {} };

  function setupFollow() {
    var nav = $("[data-steps-nav]");
    var s = scenario("canary_beacon_base64");
    if (!s || !s.sent) return;
    STEPS.forEach(function (step, i) {
      var tab = h(
        "button",
        { type: "button", role: "tab", class: "step-tab", id: "step-tab-" + step.key, "aria-selected": "false", "aria-controls": "follow-panel", tabindex: "-1", "data-step": String(i) },
        h("span", { class: "bead" }, svgIcon(step.icon)),
        step.label
      );
      tab.addEventListener("click", function () {
        goStep(i);
      });
      tab.addEventListener("keydown", function (event) {
        var delta = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
        if (event.key === "Home") delta = -follow.step;
        if (event.key === "End") delta = STEPS.length - 1 - follow.step;
        if (delta === undefined) return;
        event.preventDefault();
        var next = clamp(follow.step + delta, 0, STEPS.length - 1);
        goStep(next).then(function () {
          $("#step-tab-" + STEPS[next].key).focus();
        });
      });
      nav.appendChild(tab);
    });
    $("[data-follow-panel]").id = "follow-panel";
    $("[data-step-prev]").addEventListener("click", function () {
      goStep(Math.max(0, follow.step - 1));
    });
    $("[data-step-next]").addEventListener("click", function () {
      goStep(follow.step === STEPS.length - 1 ? 0 : follow.step + 1);
    });
    goStep(0, true);
  }

  function goStep(i, first) {
    follow.step = i;
    follow.visited[i] = true;
    var panel = $("[data-follow-panel]");
    $$(".step-tab").forEach(function (tab, j) {
      var on = j === i;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.setAttribute("tabindex", on ? "0" : "-1");
      tab.classList.toggle("done", !!follow.visited[j] && !on);
    });
    panel.setAttribute("aria-labelledby", "step-tab-" + STEPS[i].key);
    $("[data-step-prev]").disabled = i === 0;
    var next = $("[data-step-next]");
    next.firstChild.textContent = i === STEPS.length - 1 ? "Start over" : "Next";
    var swap = function () {
      $$(":scope > :not(.lids)", panel).forEach(function (n) {
        n.remove();
      });
      var parts = STEP_RENDER[STEPS[i].key]();
      parts.forEach(function (p) {
        panel.appendChild(p);
      });
      panel.setAttribute("data-step", STEPS[i].key);
    };
    return first ? (swap(), Promise.resolve()) : blinkSwap(panel, swap);
  }

  function canaryRun() {
    var s = scenario("canary_beacon_base64");
    var p = s.profiles.desktop;
    var sent = s.sent.filter(function (r) {
      return r.decoded && r.decoded.complete;
    })[0];
    var exfil = profileFindings(s, "desktop").filter(function (f) {
      return f.rule_id === "dataflow.exfiltration";
    })[0];
    var send = (p.dataflow.sends || []).filter(function (d) {
      return sent && d.destination === sent.url.split("?")[0];
    })[0];
    return { s: s, p: p, sent: sent, exfil: exfil, send: send, df: p.dataflow };
  }

  function kv(pairs) {
    var dl = h("dl", { class: "kv" });
    pairs.forEach(function (pair) {
      if (pair[1] === null || pair[1] === undefined) return;
      dl.appendChild(h("dt", { text: pair[0] }));
      dl.appendChild(h("dd", { text: String(pair[1]) }));
    });
    return dl;
  }

  var STEP_RENDER = {
    type: function () {
      var run = canaryRun();
      var pan = run.s.canary.pan;
      var number = h("div", { class: "field typing", "aria-label": "Card number field", text: "" });
      var form = h(
        "div",
        { class: "cardform", "aria-hidden": "false" },
        h("label", null, "Name on card", h("div", { class: "field", text: "Canary ••••" })),
        h("label", null, "Card number", number),
        h("div", { class: "row2" }, h("label", null, "Expiry", h("div", { class: "field", text: "••/••" })), h("label", null, "CVC", h("div", { class: "field", text: "•••" })))
      );
      typeInto(number, pan.replace(/(\d{4})(?=\d)/g, "$1 "));
      return [
        h("div", null, form),
        h(
          "div",
          null,
          h("h3", { text: "Blink types a canary." }),
          h("p", { text: "On every scan Blink fills the payment form with fresh test values. The card number is Luhn-valid, comes from Blink's reserved 411111 test range and is never used twice, so if it shows up anywhere else, it was taken from this page." }),
          kv([
            ["run", run.s.run_id],
            ["fields filled", run.df.filled.join(", ")],
            ["card number", pan],
            ["range", run.s.canary.bin + " (test only), Luhn valid"],
          ]),
          h("p", { class: "note", text: "Blink masks the fields it typed into before taking screenshots, so the canary never appears in an image." })
        ),
      ];
    },
    read: function () {
      var run = canaryRun();
      var readScenario = scenario("field_read_only");
      var read = readScenario && readScenario.profiles.desktop.dataflow && readScenario.profiles.desktop.dataflow.reads[0];
      var source = DATA.lab.fixtures["beacon.js"] || "";
      return [
        h(
          "div",
          null,
          h("p", { class: "eyebrow", text: "The lab fixture, as served (lib/beacon.js)" }),
          h("pre", { class: "code", tabindex: "0", "aria-label": "Source of the inert lab fixture beacon.js" }, h("code", { text: source.trim() }))
        ),
        h(
          "div",
          null,
          h("h3", { text: "A script gets the number." }),
          h("p", { text: "A real skimmer reads the card field. This lab fixture never does: the test harness hands it this run's canary as a constant, so no lab script both reads a form and sends anything. To Blink the result looks the same, because Blink watches the network, not the fixture's honesty." }),
          read
            ? h(
                "div",
                null,
                h("p", { class: "eyebrow", text: "What a field read looks like (scenario field_read_only)" }),
                kv([
                  ["field", read.field],
                  ["kind", read.kind],
                  ["via", read.via],
                  ["script", read.scripts[0]],
                ])
              )
            : null
        ),
      ];
    },
    send: function () {
      var run = canaryRun();
      var r = run.sent;
      return [
        h(
          "div",
          null,
          h("p", { class: "eyebrow", text: "The request, as the browser sent it" }),
          h("pre", { class: "code", tabindex: "0", "aria-label": "The captured request" }, h("code", { text: r.method + " " + r.url + "\ncontent-type: " + (r.content_type || "") + "\n\n" + r.body }))
        ),
        h(
          "div",
          null,
          h("h3", { text: "A request leaves the page." }),
          h("p", { text: "Blink hooks the APIs that send data and records every outgoing request and WebSocket frame. This one is a beacon to an origin the checkout has never talked to." }),
          run.send
            ? kv([
                ["api", run.send.api],
                ["destination", run.send.destination],
                ["called by", run.send.scripts[0]],
                ["at", run.send.at_ms + " ms after load"],
                ["inspected", plural(run.df.inspected, "request or frame", "requests and frames")],
              ])
            : null
        ),
      ];
    },
    decode: function () {
      var run = canaryRun();
      var d = run.sent.decoded;
      var pan = run.s.canary.pan;
      var layers = h("div", { class: "layers" });
      d.layers.forEach(function (layer, i) {
        var last = i === d.layers.length - 1;
        if (i) layers.appendChild(h("div", { class: "arrow-down" }, svgIcon("down")));
        var code = h("code");
        var at = last ? layer.text.indexOf(pan) : -1;
        if (at >= 0) {
          code.appendChild(document.createTextNode(layer.text.slice(0, at)));
          code.appendChild(h("mark", { text: pan }));
          code.appendChild(document.createTextNode(layer.text.slice(at + pan.length)));
        } else {
          code.textContent = layer.text;
        }
        layers.appendChild(
          h(
            "div",
            { class: "layer-row" + (at >= 0 ? " hit" : ""), "data-layer": String(i) },
            h("span", { class: "eyebrow" }, i === 0 ? "as sent" : "after " + layer.transform + " decoding", at >= 0 ? h("span", { class: "pill changed", text: "canary found" }) : null),
            code
          )
        );
      });
      var ws = scenario("canary_ws_hex");
      var wsSent = ws && ws.sent && ws.sent.filter(function (r) { return r.decoded && r.decoded.complete; })[0];
      return [
        layers,
        h(
          "div",
          null,
          h("h3", { text: "Blink peels the payload." }),
          h("p", { text: "Skimmers rarely send a card number as is. Blink searches every layer it can decode (base64, hex, URL and JSON escapes, reversal, character shifts) and stops when it finds this run's canary." }),
          kv([
            ["chain", d.chain.join(" → ")],
            ["matched", "this run's canary, " + pan.length + " digits"],
          ]),
          wsSent
            ? h(
                "p",
                { class: "note" },
                "The same trace on another scenario: a WebSocket frame " + wsSent.body + " decodes through " + wsSent.decoded.chain.join(" → ") + " to that scan's canary."
              )
            : null
        ),
      ];
    },
    flag: function () {
      var run = canaryRun();
      return [
        h("div", { "data-final-finding": "true" }, findingCard(run.exfil)),
        h(
          "div",
          null,
          h("h3", { text: "Blink raises a critical finding." }),
          h("p", { text: "The canary reached a destination that isn't approved to receive card data. The finding names the script, the destination and the encoding, opens an alert and goes into the signed ledger with the rest of the run." }),
          ledgerCard(run.s.ledger)
        ),
      ];
    },
  };

  function typeInto(node, text) {
    if (reduced()) {
      node.textContent = text;
      node.classList.remove("typing");
      return;
    }
    var i = 0;
    var tick = function () {
      if (!node.isConnected) return;
      i += 1;
      node.textContent = text.slice(0, i);
      if (i < text.length) window.setTimeout(tick, 42);
      else window.setTimeout(function () { node.classList.remove("typing"); }, 600);
    };
    window.setTimeout(tick, BLINK_MS);
  }

  // -- spot --------------------------------------------------------------------------------
  var spot = { rounds: [], i: 0, score: 0, x: 0.5, y: 0.5, answered: false };

  function setupSpot() {
    var preferred = ["visual_payment_area_changed", "cdn_domain_changed_owner", "canary_beacon_base64"];
    spot.rounds = preferred.filter(function (n) {
      return byName[n];
    });
    if (!spot.rounds.length) return;
    var target = $("[data-spot-target]");
    var cross = h("div", { class: "crosshair", "aria-hidden": "true" });
    target.appendChild(cross);
    spot.cross = cross;
    target.addEventListener("pointermove", function (event) {
      if (spot.answered) return;
      var rect = target.getBoundingClientRect();
      spot.x = clamp((event.clientX - rect.left) / rect.width, 0, 1);
      spot.y = clamp((event.clientY - rect.top) / rect.height, 0, 1);
      placeCross();
    });
    target.addEventListener("click", function (event) {
      if (spot.answered) return;
      var rect = target.getBoundingClientRect();
      spot.x = clamp((event.clientX - rect.left) / rect.width, 0, 1);
      spot.y = clamp((event.clientY - rect.top) / rect.height, 0, 1);
      answer("point");
    });
    target.addEventListener("keydown", function (event) {
      if (spot.answered) return;
      var step = event.shiftKey ? 0.1 : 0.025;
      var moves = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
      if (moves[event.key]) {
        spot.x = clamp(spot.x + moves[event.key][0], 0, 1);
        spot.y = clamp(spot.y + moves[event.key][1], 0, 1);
        placeCross();
        event.preventDefault();
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        answer("point");
      }
    });
    $("[data-spot-none]").addEventListener("click", function () {
      if (!spot.answered) answer("none");
    });
    $("[data-spot-next]").addEventListener("click", function () {
      if (spot.i >= spot.rounds.length - 1) {
        spot.i = 0;
        spot.score = 0;
      } else spot.i += 1;
      loadRound(true);
    });
    loadRound(false);
  }

  function placeCross() {
    spot.cross.style.left = spot.x * 100 + "%";
    spot.cross.style.top = spot.y * 100 + "%";
    $("[data-spot-target]").setAttribute("aria-label", "Tonight's checkout. Crosshair at " + Math.round(spot.x * 100) + "% across, " + Math.round(spot.y * 100) + "% down.");
  }

  function loadRound(animate) {
    var s = scenario(spot.rounds[spot.i]);
    var p = s.profiles.desktop;
    var target = $("[data-spot-target]");
    var grid = $(".spot-grid");
    var swap = function () {
      spot.answered = false;
      spot.x = 0.5;
      spot.y = 0.5;
      var before = $('[data-spot="before"]');
      var after = $('[data-spot="after"]');
      before.src = "data/" + p.baseline_image;
      after.src = "data/" + p.image;
      before.alt = "The approved lab checkout.";
      after.alt = "Tonight's checkout, round " + (spot.i + 1) + ".";
      [before, after].forEach(function (img) {
        img.width = p.size[0];
        img.height = p.size[1];
      });
      $$(".guess-dot, .change-box", grid).forEach(function (n) { n.remove(); });
      spot.cross.hidden = false;
      placeCross();
      $("[data-spot-round]").textContent = "Round " + (spot.i + 1) + " of " + spot.rounds.length;
      $("[data-spot-score]").textContent = "Score " + spot.score;
      $("[data-spot-result]").hidden = true;
      $("[data-spot-next]").hidden = true;
      $("[data-spot-none]").disabled = false;
      target.setAttribute("aria-disabled", "false");
    };
    if (!animate) {
      swap();
      return Promise.resolve();
    }
    return preload(["data/" + p.baseline_image, "data/" + p.image]).then(function () {
      return blinkSwap(grid, swap);
    });
  }

  function answer(kind) {
    spot.answered = true;
    var s = scenario(spot.rounds[spot.i]);
    var p = s.profiles.desktop;
    var target = $("[data-spot-target]");
    var boxes = p.boxes || [];
    var visible = !!p.overlay && boxes.length > 0;
    var hit = false;
    if (kind === "point") {
      var dot = h("div", { class: "guess-dot", "aria-hidden": "true" });
      dot.style.left = spot.x * 100 + "%";
      dot.style.top = spot.y * 100 + "%";
      target.appendChild(dot);
      var pad = 0.03;
      hit = boxes.some(function (b) {
        return spot.x >= b.x - pad && spot.x <= b.x + b.w + pad && spot.y >= b.y - pad && spot.y <= b.y + b.h + pad;
      });
    } else {
      hit = !visible;
    }
    spot.cross.hidden = true;
    $$(".shot").forEach(function (shot) {
      var layer = $(".boxes", shot) || shot.appendChild(h("div", { class: "boxes", "aria-hidden": "true" }));
      boxes.forEach(function (b) {
        var box = h("div", { class: "change-box" });
        box.style.left = b.x * 100 + "%";
        box.style.top = b.y * 100 + "%";
        box.style.width = b.w * 100 + "%";
        box.style.height = b.h * 100 + "%";
        layer.appendChild(box);
      });
    });
    if (hit) spot.score += 1;
    var found = profileFindings(s, "desktop");
    var top = found[0];
    var result = $("[data-spot-result]");
    result.textContent = "";
    var headline;
    if (visible) headline = hit ? "You found it." : kind === "none" ? "There is one. Blink outlined it in pink." : "Not quite. Blink outlined it in pink.";
    else headline = hit ? "Right: nothing visible changed." : "There's nothing to find in the picture.";
    result.appendChild(h("strong", { text: headline }));
    result.appendChild(
      h(
        "p",
        { class: "finding-why" },
        (visible ? p.diff.changed_percentage + "% of the pixels changed. " : "Not one pixel changed. ") +
          "Blink's answer: " + plural(found.length, "finding") + " on this profile, from a scan of both profiles that took " + s.scan_seconds.toFixed(1) + " s."
      )
    );
    if (top) result.appendChild(findingCard(top));
    result.hidden = false;
    $("[data-spot-score]").textContent = "Score " + spot.score;
    $("[data-spot-none]").disabled = true;
    target.setAttribute("aria-disabled", "true");
    var next = $("[data-spot-next]");
    next.hidden = false;
    next.firstChild.textContent = spot.i >= spot.rounds.length - 1 ? "Play again (" + spot.score + "/" + spot.rounds.length + ")" : "Next round";
    root.setAttribute("data-spot", spot.rounds[spot.i] + ":" + (hit ? "hit" : "miss"));
  }

  // -- prove -------------------------------------------------------------------------------
  function renderReport() {
    var r = DATA.report;
    var doc = $("[data-report]");
    if (!r) return;
    var head = h(
      "header",
      { class: "doc-head" },
      h("div", null, h("p", { class: "eyebrow", text: r.schema + " · Blink " + r.blink_version }), h("h3", { text: "Payment page integrity report" })),
      h("span", { class: "replay-label", text: "Period " + r.period.from.slice(0, 10) + " to " + r.period.to.slice(0, 10) + " · generated " + r.generated_at })
    );
    doc.appendChild(head);

    var inv = h("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "Script inventory" });
    var table = h("table", { class: "data stack" });
    table.appendChild(h("caption", { class: "sr-only", text: "Script inventory" }));
    table.appendChild(h("thead", null, h("tr", null, ["Script and pinned hash", "Justification", "Owner and approval", "Ledger"].map(function (t) { return h("th", { scope: "col", text: t }); }))));
    var body = h("tbody");
    r.inventory.forEach(function (e) {
      body.appendChild(
        h(
          "tr",
          null,
          h("td", { class: "mono", "data-label": "Script" }, h("span", { text: e.source + " (" + e.type + ")" }), h("span", { class: "inv-meta", text: e.integrity })),
          h("td", { "data-label": "Justification", text: e.justification }),
          h("td", { "data-label": "Owner" }, h("span", { text: e.owner }), h("span", { class: "inv-meta", text: "approved by " + e.approved_by + ", " + (e.approved_at || "").slice(0, 10) })),
          h("td", { class: "mono", "data-label": "Ledger", text: "#" + e.ledger_seq })
        )
      );
    });
    table.appendChild(body);
    inv.appendChild(table);
    doc.appendChild(part(inv, "PCI DSS 6.4.3", "Every script, justified.", "Each script on the payment page is listed with why it's needed, who owns it and who approved it, and is pinned to its SHA-384. The approval itself is a ledger record."));

    var ev = r.evaluations;
    var evTable = h("table", { class: "data" });
    evTable.appendChild(h("caption", { class: "sr-only", text: "Evaluation log" }));
    evTable.appendChild(h("thead", null, h("tr", null, ["Profile", "Evaluations", "Failed", "Longest gap", "Allowed"].map(function (t) { return h("th", { scope: "col", text: t }); }))));
    var evBody = h("tbody");
    ev.targets.forEach(function (t) {
      evBody.appendChild(h("tr", null, h("td", { class: "mono", text: t.profile }), h("td", { text: String(t.evaluations) }), h("td", { text: String(t.failed) }), h("td", { text: t.max_gap_hours + " h" }), h("td", { text: t.allowed_gap_hours + " h" })));
    });
    evTable.appendChild(evBody);
    var runs = h("pre", { class: "code", tabindex: "0", "aria-label": "First entries of the evaluation log" }, h("code", {
      text: (ev.targets[0].runs || []).map(function (run) {
        return run.at + "  " + run.status + "  " + (run.max_severity || "clean").padEnd(8) + "  " + run.run_id;
      }).join("\n") + "\n… " + plural(ev.targets[0].evaluations, "evaluation") + " in this period",
    }));
    doc.appendChild(part(h("div", { class: "layers" }, h("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "Evaluation log" }, evTable), runs), "PCI DSS 11.6.1", "Evaluated, at least weekly.", "The log lists every evaluation and the longest gap between two of them, against the weekly limit. A missed run is a finding of its own."));

    var l = r.ledger;
    doc.appendChild(
      part(
        h(
          "div",
          { class: "layers" },
          h("span", { class: "ok-line" }, h("span", { class: "tick" }, svgIcon("check")), l.ok ? "Ledger verified: " + plural(l.records, "record") + ", no problems" : "Ledger problems: " + l.problems.join("; ")),
          kv([
            ["head", "record #" + l.head_seq],
            ["head hash", l.head_hash],
            ["head signature", l.head.signature],
            ["signed at", l.head.signed_at],
            ["key", l.public_key_fingerprint],
          ])
        ),
        "Tamper evidence",
        "History can't be quietly edited.",
        "Each record hashes the one before it, and the newest record's hash is signed with ed25519. Editing or deleting history breaks the chain or the signature."
      )
    );

    var sig = r.signature;
    doc.appendChild(
      part(
        h(
          "div",
          { class: "layers" },
          kv([
            ["algorithm", sig.algorithm],
            ["signed", sig.signed],
            ["key", sig.public_key_fingerprint],
            ["value", sig.value],
          ]),
          h("pre", { class: "code", tabindex: "0", "aria-label": "Verifying the report" }, h("code", null, h("span", { class: "c", text: "$ blink verify-report report.json --public-key ledger_ed25519.pub\n" }), (r.verify || []).join("\n"))),
          h(
            "div",
            { class: "downloads" },
            h("a", { class: "btn btn-quiet", href: "data/report/report.json", download: "report.json" }, svgIcon("download"), "report.json"),
            h("a", { class: "btn btn-quiet", href: "data/report/report.html" }, svgIcon("file"), "report.html"),
            h("a", { class: "btn btn-quiet", href: "data/report/ledger_ed25519.pub", download: "ledger_ed25519.pub" }, svgIcon("key"), "public key")
          )
        ),
        "Offline verification",
        "Signed, and checkable by anyone.",
        "The whole report is signed with the ledger key. Download it with the public key and run the command: no server, no account."
      )
    );
  }

  function part(content, req, title, text) {
    return h("div", { class: "doc-part" }, h("div", null, content), h("aside", { class: "callout" }, h("span", { class: "req", text: req }), h("h4", { text: title }), h("p", { text: text })));
  }

  // -- measure -----------------------------------------------------------------------------
  function bar(label, value, max, text, kind) {
    var fill = h("div", { class: "fill" + (kind ? " " + kind : "") });
    fill.setAttribute("data-width", String(max ? (value / max) * 100 : 0));
    return h(
      "div",
      { class: "bar-row" },
      h("div", { class: "bar-label" }, h("span", { text: label }), h("span", { class: "val", text: text })),
      h("div", { class: "track", "aria-hidden": "true" }, fill)
    );
  }
  function pct(x) {
    return x === null || x === undefined ? "n/a" : (x * 100).toFixed(1).replace(/\.0$/, "") + "%";
  }

  function renderMeasure() {
    var b = DATA.benchmarks;
    var box = $("[data-measure]");
    var labels = { tuned: "Hand-tuned target", learned: "Bare target + --learn 3", bare: "Bare target, plain baseline" };
    var m = b.metrics;
    var modes = ["tuned", "learned", "bare"].filter(function (k) { return m[k]; });

    var detection = h("div", { class: "bars" });
    modes.forEach(function (k) {
      var x = m[k];
      if (!x.attack_scans) {
        detection.appendChild(bar(labels[k], 0, 1, "not measured on attacks", "grey"));
      } else {
        detection.appendChild(bar(labels[k], x.detected, x.attack_scans, pct(x.detection_rate) + " (" + x.detected + "/" + x.attack_scans + ")", "lime"));
      }
    });
    var tuned = m.tuned || m[modes[0]];
    box.appendChild(
      chart(
        "Lab attacks detected",
        "Every lab scenario × 2 profiles, " + b.n + " runs each, on " + b.started_at.slice(0, 10) + ". Blink " + b.environment.blink + ", Chromium " + b.environment.chromium + ".",
        detection,
        "Median time to detect " + tuned.time_to_detect_median_s + " s (p95 " + tuned.time_to_detect_p95_s + " s), for a scan of both profiles. Add your schedule interval for the worst case.",
        "docs/benchmarks/"
      )
    );

    var fps = h("div", { class: "bars" });
    modes.forEach(function (k) {
      var x = m[k];
      fps.appendChild(bar(labels[k], x.false_positives, x.benign_scans, x.false_positives + "/" + x.benign_scans + " benign scans flagged", x.false_positives ? "grey" : "lime"));
    });
    box.appendChild(
      chart(
        "False positives",
        "The clean checkout and a noisy one, with rotating tokens, timestamps and promos.",
        fps,
        "Without learning or masks, rotating values flag every scan. A learned baseline removes that noise without hand-written rules.",
        "docs/learning/"
      )
    );

    var rows = (b.scenarios.tuned || []).slice();
    var matrix = h("div", { class: "matrix", role: "table", "aria-label": "Per-scenario results, hand-tuned target" });
    matrix.appendChild(h("div", { class: "matrix-row matrix-head", role: "row" }, h("span", { role: "columnheader", text: "scenario (" + b.n + " runs)" }), h("span", { role: "columnheader", text: "desk" }), h("span", { role: "columnheader", text: "mob" })));
    var oneSided = [];
    rows.forEach(function (r) {
      var cells = ["desktop-chrome", "mobile-safari-ish"].map(function (p) {
        var n = r.by_profile[p];
        // An attack served to one profile only (cloaking) is caught on the other profile; the
        // run counts as detected, and this cell is "not served here", not a miss.
        if (r.attack && n === 0 && r.flagged === r.runs) {
          if (oneSided.indexOf(r.scenario) < 0) oneSided.push(r.scenario);
          return h("span", { role: "cell", class: "cell na", title: p + ": not served this change; caught on the other profile", text: "n/a*" });
        }
        var pass = r.attack ? n === r.runs : n === 0;
        return h("span", { role: "cell", class: "cell " + (pass ? "pass" : "fail"), title: p + ": flagged " + n + "/" + r.runs, text: r.attack ? n + "/" + r.runs : "0" });
      });
      matrix.appendChild(h("div", { class: "matrix-row", role: "row" }, h("span", { role: "rowheader", class: "name", text: r.scenario + (r.attack ? "" : " (benign)") }), cells));
    });
    var matrixBox = h("div", { class: "layers" }, matrix);
    if (oneSided.length) {
      matrixBox.appendChild(h("p", { class: "note", text: "* " + oneSided.join(", ") + " is served to one profile only, so the other profile never sees the change. Blink caught it on the profile that did, in every run: that difference is what the cloaking detector looks for." }));
    }
    box.appendChild(chart("Every scenario, both profiles", "Flagged runs per profile. Attacks should be flagged every time, benign scenarios never.", matrixBox, null, "docs/benchmarks/#per-scenario-hand-tuned-target"));

    var rw = DATA.realworld;
    var real = h("div", { class: "bars" });
    var max = Math.max.apply(null, rw.rows.map(function (r) { return r.median_s; }));
    rw.rows.forEach(function (r) {
      var ok = r.scenario === "clean" ? /no false positives/.test(r.result) : r.detected === r.scans;
      real.appendChild(bar(r.scenario + " · " + r.result, r.median_s, max * 1.1, r.median_s.toFixed(1) + " s median", ok ? "lime" : "grey"));
    });
    box.appendChild(
      chart(
        "A real store: WooCommerce",
        "Unmodified WordPress, WooCommerce and Storefront on loopback, " + (rw.rows[0] ? rw.rows[0].scans : "") + " scans per scenario, " + rw.generated_on + ". Bars show the median two-profile scan time.",
        real,
        "Detection here means the expected finding at its expected severity on both profiles: stricter than the lab count.",
        "docs/realworld-validation/"
      )
    );
    animateBars();
  }

  function chart(title, sub, body, foot, href) {
    return h(
      "figure",
      { class: "panel chart" },
      h("h3", { text: title }),
      h("p", { class: "sub", text: sub }),
      body,
      foot ? h("p", { class: "chart-foot", text: foot }) : null,
      href ? h("a", { class: "chart-foot", href: href, text: "Method and full results" }) : null
    );
  }

  function animateBars() {
    var fills = $$(".fill[data-width]");
    var apply = function (fill) {
      fill.style.width = fill.getAttribute("data-width") + "%";
    };
    if (reduced() || !("IntersectionObserver" in window)) {
      fills.forEach(apply);
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          apply(entry.target);
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.2 });
    fills.forEach(function (fill) {
      io.observe(fill);
    });
  }

  // -- inside ------------------------------------------------------------------------------
  var DETECTORS = [
    ["scripts", "code", "New, changed and inline scripts, SRI and YARA matches.", "docs/detectors/#detectors"],
    ["inventory", "list", "Every script checked against the approved, pinned inventory.", "docs/inventory/"],
    ["dataflow", "flow", "A canary card number traced out of the page through encodings.", "docs/dataflow/"],
    ["network", "net", "New destinations, and whether the page sends data to them.", "docs/detectors/#detectors"],
    ["headers", "shield", "CSP parsed per directive, plus HSTS and the other headers.", "docs/detectors/#detectors"],
    ["forms", "form", "Form actions, overlays and iframes over the payment region.", "docs/detectors/#detectors"],
    ["dom", "tree", "A tree-edit summary of the payment region.", "docs/detectors/#detectors"],
    ["visual", "image", "Blink 1.0's pixel engine on the masked payment region.", "docs/visual-compare/"],
    ["cloaking", "mask", "Scripts or destinations only some device profiles receive.", "docs/obfuscation-and-cloaking/#cloaking"],
    ["intel", "globe", "Library provenance, OSV advisories, domain age and IoCs.", "docs/threat-intel/"],
    ["rum", "users", "CSP reports from real customers' browsers.", "docs/real-user-telemetry/"],
    ["tls", "lock", "Certificate issuer, expiry and trust changes.", "docs/detectors/#detectors"],
    ["journey", "route", "A checkout step that broke before the payment page.", "docs/journeys/"],
  ];

  function renderDetectors() {
    var box = $("[data-detectors]");
    DETECTORS.forEach(function (d) {
      box.appendChild(h("a", { class: "det", href: d[3] }, svgIcon(d[1]), h("b", { text: d[0] }), h("span", { text: d[2] })));
    });
  }

  // -- footer plates: Tombaugh's two exposures, one point moved ----------------------------
  function renderPlates() {
    var box = $("[data-plates]");
    if (!box) return;
    var stars = [[8, 10], [30, 6], [18, 24], [36, 30], [6, 36], [26, 38], [14, 16]];
    [[20, 31], [27, 26]].forEach(function (moved) {
      var plate = h("div", { class: "plate" });
      stars.forEach(function (s) {
        var star = h("i");
        star.style.left = s[0] + "px";
        star.style.top = s[1] + "px";
        plate.appendChild(star);
      });
      var m = h("i", { class: "moved" });
      m.style.left = moved[0] + "px";
      m.style.top = moved[1] + "px";
      plate.appendChild(m);
      box.appendChild(plate);
    });
  }

  // -- nav highlighting --------------------------------------------------------------------
  function setupNav() {
    if (!("IntersectionObserver" in window)) return;
    var links = $$(".nav a[href^='#'], .subnav a[href^='#']");
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var id = "#" + entry.target.id;
        links.forEach(function (a) {
          if (a.getAttribute("href") === id) a.setAttribute("aria-current", "true");
          else a.removeAttribute("aria-current");
        });
      });
    }, { rootMargin: "-40% 0px -55% 0px" });
    $$("main section[id]").forEach(function (s) {
      io.observe(s);
    });
  }

  // -- boot --------------------------------------------------------------------------------
  function boot() {
    setupTheme();
    setupCopy();
    setupNav();
    renderPlates();
    var marks = $$(".eye-mark");
    window.setTimeout(function () {
      marks.forEach(blinkEye);
    }, 450);
    marks.forEach(function (mark) {
      var host = mark.closest("a") || mark;
      host.addEventListener("mouseenter", function () {
        blinkEye(mark);
      });
    });
    motionQuery.addEventListener("change", function () {
      if (motionQuery.matches) root.setAttribute("data-motion", "reduce");
      else root.removeAttribute("data-motion");
    });
    fetch("data/showcase.json")
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(init)
      .catch(function (error) {
        root.setAttribute("data-ready", "error");
        $$("[data-findings], [data-report], [data-measure], [data-follow-panel]").forEach(function (node) {
          node.appendChild(h("p", { class: "note", text: "The replay data didn't load (" + error.message + "). The documentation has the same results." }));
        });
      });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
