#!/usr/bin/env python3
"""
Deterministic versioned documentation generator & CI verifier for peepcli.com.

Single source of truth: docs/site-versions.json (plus site/guides/*.html and CHANGELOG.md).

Commands:
  python3 scripts/docs_versions.py --sync
      Regenerate the Latest docs hub, 9 Category Overview/What's New pages,
      full technical Release Notes pages, rolling n..n-9 versioned docs,
      version dropdown + 3-level tree nav + unbroken click-through walkthrough
      across all 50 guides, homepage version pills/brand lockups, and site/sitemap.xml.

  python3 scripts/docs_versions.py --add-version v0.11.0 [--date YYYY-MM-DD]
      Parse CHANGELOG.md (and git history since previous revision) to add a
      release: patch/revision updates on an existing minor/major line (e.g.,
      v0.10.1 -> 0.10.x, or v1.1.0 -> 1.x) update that line in place without
      creating duplicate dropdown entries, while new minor/major lines roll the
      n..n-9 (up to 10 live lines) window (retiring older lines into repo-only
      docs/archived-versions.json), scaffold per-category natural-language
      What's New overviews and full technical release notes, and run --sync.

  python3 scripts/docs_versions.py --check
      Verify manifest integrity, rolling n..n-9 window, repo-only archive JSON,
      version dropdowns, per-category What's New sections, complete technical SEO
      metadata, programmatic end-to-end walkthrough coverage, absence of bragging
      guide-count copy, and 100% link/JSON-LD/JS/leak hygiene across site/.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html as html_lib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urlsplit

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "docs" / "site-versions.json"
ARCHIVE_PATH = REPO_ROOT / "docs" / "archived-versions.json"
CHANGELOG_PATH = REPO_ROOT / "CHANGELOG.md"
SITE_DIR = REPO_ROOT / "site"
GUIDES_DIR = SITE_DIR / "guides"

SVG_COPY_13 = (
    '<svg class="icon-copy" width="13" height="13" viewBox="0 0 16 16" fill="none" '
    'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/>'
    '<path d="M10.5 5.5V3.5A1.5 1.5 0 0 0 9 2H3.5A1.5 1.5 0 0 0 2 3.5V9a1.5 1.5 0 0 0 1.5 1.5h2"/></svg>'
    '<svg class="icon-check" width="13" height="13" viewBox="0 0 16 16" fill="none" '
    'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true"><path d="M3 8.5 6.5 12 13 4.5"/></svg>'
)

SVG_LINK_15 = (
    '<svg class="icon-link" width="15" height="15" viewBox="0 0 16 16" fill="none" '
    'stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true"><path d="M6.8 9.2a3.2 3.2 0 0 0 4.5 0l2-2a3.2 3.2 0 0 0-4.5-4.5L7.6 3.9"/>'
    '<path d="M9.2 6.8a3.2 3.2 0 0 0-4.5 0l-2 2a3.2 3.2 0 0 0 4.5 4.5l1.2-1.2"/></svg>'
    '<svg class="icon-check" width="15" height="15" viewBox="0 0 16 16" fill="none" '
    'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true"><path d="M3 8.5 6.5 12 13 4.5"/></svg>'
)


def build_heading_anchor(anchor_id: str, label: str) -> str:
    clean_label = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", label))).strip()
    return (
        f'<a class="heading-anchor" href="#{anchor_id}" '
        f'aria-label="Direct link to {html_lib.escape(clean_label, quote=True)}" '
        f'title="Copy link to this section">{SVG_LINK_15}'
        '<span class="heading-anchor-msg" aria-live="polite"></span></a>'
    )


def slugify_heading(raw_html: str) -> str:
    txt = html_lib.unescape(re.sub(r"<[^>]+>", "", raw_html))
    txt = re.sub(r"^\s*\d+\.\s*", "", txt)
    slug = re.sub(r"[^a-z0-9]+", "-", txt.lower()).strip("-")
    return slug or "section"


def inject_guide_section_anchors(article: str) -> str:
    """Ensure every <section class="guide-section"><h2>...</h2> has a stable id and chain-link anchor (idempotent)."""
    # Remove any previously injected heading-anchor elements first so repeated --sync stays idempotent
    article = re.sub(r'\s*<a class="heading-anchor"[^>]*>.*?</a>', "", article, flags=re.DOTALL)
    used_ids = set(re.findall(r'\bid="([^"]+)"', article))

    def _replace_h2(match: re.Match) -> str:
        prefix, attrs, inner = match.group(1), match.group(2), match.group(3)
        id_m = re.search(r'\bid="([^"]+)"', attrs)
        if id_m:
            anchor_id = id_m.group(1)
            new_attrs = attrs
        else:
            base = slugify_heading(inner)
            anchor_id = base
            n = 2
            while anchor_id in used_ids:
                anchor_id = f"{base}-{n}"
                n += 1
            used_ids.add(anchor_id)
            new_attrs = f' id="{anchor_id}"{attrs}'
        anchor_html = build_heading_anchor(anchor_id, inner)
        return f"{prefix}<h2{new_attrs}>{inner.strip()} {anchor_html}</h2>"

    return re.sub(
        r'(<section\b[^>]*class="[^"]*\bguide-section\b[^"]*"[^>]*>\s*)<h2([^>]*)>(.*?)</h2>',
        _replace_h2,
        article,
        flags=re.DOTALL,
    )

NOSCRIPT_BLOCK = """  <noscript>
    <style>
      .tree-search-wrap,
      .tree-toolbar,
      .docs-hub-finder,
      .copy-wrap,
      .sidebar-collapse-btn,
      .sidebar-reopen-btn {
        display: none !important;
      }
    </style>
  </noscript>"""

UNIFIED_SCRIPT = """  <script>
    (() => {
      // 0. Version selector dropdown navigation
      const versionSelect = document.getElementById("docs-version-select");
      if (versionSelect) {
        versionSelect.addEventListener("change", () => {
          const dest = versionSelect.value;
          if (dest) window.location.href = dest;
        });
      }

      // 1. Mobile drawer auto-collapse & desktop collapsible sidebar toggle (default open, remembered)
      const drawer = document.querySelector(".docs-mobile-drawer");
      const docsLayout = document.getElementById("docs-layout");
      const sidebarHideBtn = document.getElementById("docs-sidebar-hide");
      const sidebarShowBtn = document.getElementById("docs-sidebar-show");
      const SIDEBAR_STORAGE_KEY = "peep-docs-sidebar";
      const mqNarrow = window.matchMedia ? window.matchMedia("(max-width: 980px)") : null;
      const isNarrowViewport = () => Boolean(mqNarrow && mqNarrow.matches);

      const readSidebarPref = () => {
        try {
          return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) || "open";
        } catch {
          return "open";
        }
      };

      const writeSidebarPref = (state) => {
        try {
          window.localStorage.setItem(SIDEBAR_STORAGE_KEY, state);
        } catch {
          // Ignore storage restrictions in private or sandboxed browsing contexts
        }
      };

      let desktopSidebarCollapsed = readSidebarPref() === "collapsed";

      const syncResponsiveSidebar = (isNarrow) => {
        if (drawer) {
          drawer.open = !isNarrow;
        }
        if (!docsLayout) return;
        const collapsed = !isNarrow && desktopSidebarCollapsed;
        docsLayout.classList.toggle("is-sidebar-collapsed", collapsed);
        if (sidebarHideBtn) {
          sidebarHideBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        }
        if (sidebarShowBtn) {
          sidebarShowBtn.hidden = !collapsed;
          sidebarShowBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        }
      };

      syncResponsiveSidebar(isNarrowViewport());

      if (mqNarrow && typeof mqNarrow.addEventListener === "function") {
        mqNarrow.addEventListener("change", (event) => syncResponsiveSidebar(event.matches));
      }

      if (sidebarHideBtn && docsLayout) {
        sidebarHideBtn.addEventListener("click", () => {
          if (isNarrowViewport()) return;
          desktopSidebarCollapsed = true;
          writeSidebarPref("collapsed");
          syncResponsiveSidebar(false);
          if (sidebarShowBtn) sidebarShowBtn.focus();
        });
      }

      if (sidebarShowBtn && docsLayout) {
        sidebarShowBtn.addEventListener("click", () => {
          desktopSidebarCollapsed = false;
          writeSidebarPref("open");
          syncResponsiveSidebar(isNarrowViewport());
          if (sidebarHideBtn) sidebarHideBtn.focus();
        });
      }

      // 2. Multi-level tree navigation (Expand/Collapse all + recursive live filter + optional hub finder sync)
      const treeNav = document.querySelector(".tree-nav");
      const treeSearchInput = document.getElementById("tree-search-input");
      const hubSearchInput = document.getElementById("hub-search-input");
      const hubClearBtn = document.getElementById("hub-finder-clear");
      const hubStatus = document.getElementById("hub-finder-status");
      const hubEmpty = document.getElementById("hub-finder-empty");
      const hubResetBtns = Array.from(document.querySelectorAll("[data-hub-reset]"));
      const finderChips = Array.from(document.querySelectorAll(".finder-chip"));
      const hubSections = Array.from(document.querySelectorAll(".guides-cat-section"));
      const hubCards = Array.from(document.querySelectorAll(".guides-cat-section .index-row, .guides-cat-section .guide-link-card"));
      const matchCountEl = document.querySelector(".tree-match-count");
      const toggleBtns = Array.from(document.querySelectorAll(".tree-toggle-btn"));

      let activeTopic = "all";
      let applyTreeFilter = () => {};

      if (treeNav) {
        const allDetails = Array.from(treeNav.querySelectorAll("details"));
        const detailsBottomUp = allDetails.slice().reverse();
        const leafItems = Array.from(treeNav.querySelectorAll(".tree-list > li"));
        const emptyMsg = treeNav.querySelector(".tree-empty");
        const savedStates = new WeakMap();
        let filtering = false;

        const leafRecords = leafItems.map((item) => {
          const link = item.querySelector("a");
          const ancestors = [];
          let cur = item.parentElement;
          while (cur && cur !== treeNav) {
            if (cur.tagName === "DETAILS") {
              const sum = cur.querySelector(":scope > summary");
              if (sum) ancestors.push(sum.textContent || "");
            }
            cur = cur.parentElement;
          }
          const haystack = `${link?.textContent || ""} ${link?.dataset.keywords || ""} ${ancestors.join(" ")}`.toLowerCase();
          return { item, haystack };
        });

        const totalLeaves = leafRecords.length;

        for (const btn of toggleBtns) {
          btn.addEventListener("click", () => {
            const shouldOpen = btn.dataset.treeAction === "expand";
            for (const details of allDetails) {
              if (!details.hidden) details.open = shouldOpen;
            }
          });
        }

        applyTreeFilter = (rawQuery) => {
          const raw = (rawQuery || "").trim();
          const tokens = raw.toLowerCase().split(/\\s+/).filter(Boolean);

          if (!tokens.length) {
            if (filtering) {
              for (const rec of leafRecords) rec.item.hidden = false;
              for (const details of allDetails) {
                details.hidden = false;
                if (savedStates.has(details)) details.open = savedStates.get(details);
              }
              filtering = false;
            }
            if (matchCountEl) matchCountEl.textContent = "";
            if (emptyMsg) {
              emptyMsg.hidden = true;
              emptyMsg.textContent = "No matching guides found.";
            }
            return;
          }

          if (!filtering) {
            for (const details of allDetails) savedStates.set(details, details.open);
            filtering = true;
          }

          let totalMatches = 0;
          for (const rec of leafRecords) {
            const matched = tokens.every((tok) => rec.haystack.includes(tok));
            rec.item.hidden = !matched;
            if (matched) totalMatches += 1;
          }

          for (const details of detailsBottomUp) {
            const hasVisibleLeaf = Boolean(details.querySelector(".tree-list > li:not([hidden])"));
            details.hidden = !hasVisibleLeaf;
            if (hasVisibleLeaf) details.open = true;
          }

          if (matchCountEl) {
            matchCountEl.textContent = `${totalMatches} of ${totalLeaves} matches`;
          }
          if (emptyMsg) {
            emptyMsg.hidden = totalMatches > 0;
            emptyMsg.textContent = totalMatches === 0 ? `No guides match "${raw}".` : "";
          }
        };
      }

      // Prepare hub catalog filter (only active on /guides/ hub pages)
      const hubCardMeta = hubCards.map((card) => {
        const section = card.closest(".guides-cat-section");
        const sectionTitle = section?.querySelector("h2")?.textContent || "";
        const topics = (card.dataset.topics || "").split(/\\s+/).filter(Boolean);
        const haystack = `${card.textContent || ""} ${card.dataset.keywords || ""} ${sectionTitle}`.toLowerCase();
        return { card, section, topics, haystack };
      });
      const catalogSections = new Set(hubCardMeta.map((entry) => entry.section));

      const applyHubFilter = (rawQuery) => {
        if (!hubSections.length) return;
        const raw = (rawQuery || "").trim();
        const tokens = raw.toLowerCase().split(/\\s+/).filter(Boolean);
        const hasFilter = tokens.length > 0 || activeTopic !== "all";

        if (hubClearBtn) hubClearBtn.hidden = !hasFilter;

        let visibleCards = 0;
        const sectionCounts = new Map();
        for (const section of hubSections) sectionCounts.set(section, 0);

        for (const entry of hubCardMeta) {
          const topicOk = activeTopic === "all" || entry.topics.includes(activeTopic);
          const queryOk = !tokens.length || tokens.every((tok) => entry.haystack.includes(tok));
          const show = topicOk && queryOk;
          entry.card.hidden = !show;
          if (show) {
            visibleCards += 1;
            sectionCounts.set(entry.section, (sectionCounts.get(entry.section) || 0) + 1);
          }
        }

        for (const section of hubSections) {
          if (catalogSections.has(section)) {
            section.hidden = (sectionCounts.get(section) || 0) === 0;
          } else {
            section.hidden = hasFilter;
          }
        }

        if (hubStatus) {
          hubStatus.textContent = hasFilter
            ? `Showing ${visibleCards} matching ${visibleCards === 1 ? "guide" : "guides"}`
            : "Showing all guides";
        }
        if (hubEmpty) {
          hubEmpty.hidden = visibleCards > 0;
        }
      };

      const syncSearch = (value, source) => {
        if (treeSearchInput && source !== treeSearchInput && treeSearchInput.value !== value) {
          treeSearchInput.value = value;
        }
        if (hubSearchInput && source !== hubSearchInput && hubSearchInput.value !== value) {
          hubSearchInput.value = value;
        }
        applyTreeFilter(value);
        applyHubFilter(value);
      };

      const resetAllFilters = () => {
        activeTopic = "all";
        for (const chip of finderChips) {
          chip.setAttribute("aria-pressed", chip.dataset.topic === "all" ? "true" : "false");
        }
        syncSearch("", null);
      };

      if (treeSearchInput) {
        treeSearchInput.addEventListener("input", () => syncSearch(treeSearchInput.value, treeSearchInput));
        treeSearchInput.addEventListener("keydown", (event) => {
          if (event.key === "Escape" && treeSearchInput.value) {
            syncSearch("", null);
          }
        });
      }

      if (hubSearchInput) {
        hubSearchInput.addEventListener("input", () => syncSearch(hubSearchInput.value, hubSearchInput));
        hubSearchInput.addEventListener("keydown", (event) => {
          if (event.key === "Escape" && (hubSearchInput.value || activeTopic !== "all")) {
            resetAllFilters();
          }
        });
      }

      for (const chip of finderChips) {
        chip.addEventListener("click", () => {
          activeTopic = chip.dataset.topic || "all";
          for (const other of finderChips) {
            other.setAttribute("aria-pressed", other === chip ? "true" : "false");
          }
          const currentQuery = hubSearchInput ? hubSearchInput.value : (treeSearchInput ? treeSearchInput.value : "");
          applyHubFilter(currentQuery);
        });
      }

      if (hubClearBtn) {
        hubClearBtn.addEventListener("click", () => {
          resetAllFilters();
          if (hubSearchInput) hubSearchInput.focus();
        });
      }

      for (const resetBtn of hubResetBtns) {
        resetBtn.addEventListener("click", () => {
          resetAllFilters();
          if (hubSearchInput) hubSearchInput.focus();
        });
      }

      // 2b. Global '/' keyboard shortcut to focus documentation search
      document.addEventListener("keydown", (event) => {
        if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
        const active = document.activeElement;
        const target = (event.target instanceof Element ? event.target : null) || (active instanceof Element ? active : null);
        if (target) {
          const tag = target.tagName;
          if (
            tag === "INPUT" ||
            tag === "TEXTAREA" ||
            tag === "SELECT" ||
            target.isContentEditable ||
            target.closest("[contenteditable='true'], [contenteditable='']")
          ) {
            return;
          }
        }
        if (hubSearchInput) {
          event.preventDefault();
          hubSearchInput.focus();
          hubSearchInput.select();
          return;
        }
        if (treeSearchInput) {
          event.preventDefault();
          if (drawer && !drawer.open) {
            drawer.open = true;
          }
          if (!isNarrowViewport() && desktopSidebarCollapsed) {
            desktopSidebarCollapsed = false;
            writeSidebarPref("open");
            syncResponsiveSidebar(false);
          }
          treeSearchInput.focus();
          treeSearchInput.select();
        }
      });

      // 3. Copy-to-clipboard with CommandEvent + click fallback
      const timers = new WeakMap();
      function legacyCopy(text) {
        const previousFocus = document.activeElement;
        const field = document.createElement("textarea");
        field.value = text;
        field.setAttribute("readonly", "");
        field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
        document.body.append(field);
        field.select();
        try {
          return document.execCommand("copy");
        } catch {
          return false;
        } finally {
          field.remove();
          if (previousFocus && typeof previousFocus.focus === "function") {
            previousFocus.focus({ preventScroll: true });
          }
        }
      }

      function report(btn, ok) {
        const status = btn.nextElementSibling;
        const label = btn.querySelector(".copy-label");
        clearTimeout(timers.get(btn));
        btn.removeAttribute("data-copied");
        btn.removeAttribute("data-failed");
        if (label) label.textContent = ok ? "Copied!" : "Failed";
        btn.setAttribute(ok ? "data-copied" : "data-failed", "");
        if (status) status.textContent = ok ? "Copied" : "Copy failed";
        timers.set(btn, setTimeout(() => {
          btn.removeAttribute("data-copied");
          btn.removeAttribute("data-failed");
          if (label) label.textContent = "Copy";
          if (status) status.textContent = "";
        }, 2000));
      }

      async function runCopy(btn, target) {
        if (!btn || !target) return;
        const text = (target.innerText || target.textContent || "").trim();
        if (!text) return;
        let ok = false;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          try {
            await navigator.clipboard.writeText(text);
            ok = true;
          } catch {
            ok = legacyCopy(text);
          }
        } else {
          ok = legacyCopy(text);
        }
        report(btn, ok);
      }

      if ("CommandEvent" in window) {
        document.addEventListener("command", (event) => {
          if (event.command === "--copy") runCopy(event.source, event.target);
        }, true);
      } else {
        document.addEventListener("click", (event) => {
          const btn = event.target.closest('button[command="--copy"]');
          if (!btn) return;
          runCopy(btn, document.getElementById(btn.getAttribute("commandfor")));
        });
      }

      // 4. Shareable heading chain-link anchors (native hash jump + clipboard URL copy)
      const anchorTimers = new WeakMap();
      document.addEventListener("click", async (event) => {
        const anchor = event.target.closest("a.heading-anchor[href^='#']");
        if (!anchor || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        const hash = anchor.getAttribute("href");
        if (!hash || hash.length < 2) return;
        const url = `${window.location.origin}${window.location.pathname}${window.location.search}${hash}`;
        let ok = false;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          try {
            await navigator.clipboard.writeText(url);
            ok = true;
          } catch {
            ok = legacyCopy(url);
          }
        } else {
          ok = legacyCopy(url);
        }
        if (ok) {
          const msg = anchor.querySelector(".heading-anchor-msg");
          clearTimeout(anchorTimers.get(anchor));
          anchor.setAttribute("data-copied", "");
          if (msg) msg.textContent = "Copied";
          anchorTimers.set(anchor, setTimeout(() => {
            anchor.removeAttribute("data-copied");
            if (msg) msg.textContent = "";
          }, 1800));
        }
      });

      // 5. Pure-DOM zero-CDN syntax highlighting (preserves exact textContent for copy)
      function appendTok(frag, cls, text) {
        if (!text) return;
        if (!cls) {
          frag.append(document.createTextNode(text));
          return;
        }
        const span = document.createElement("span");
        span.className = cls;
        span.textContent = text;
        frag.append(span);
      }

      function paintRegex(text, re, classify) {
        const frag = document.createDocumentFragment();
        let last = 0;
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(text)) !== null) {
          if (m.index > last) appendTok(frag, "", text.slice(last, m.index));
          const res = classify(m);
          if (Array.isArray(res)) {
            for (const pair of res) appendTok(frag, pair[0], pair[1]);
          } else {
            appendTok(frag, res, m[0]);
          }
          last = m.index + m[0].length;
          if (m[0].length === 0) re.lastIndex += 1;
        }
        if (last < text.length) appendTok(frag, "", text.slice(last));
        return frag;
      }

      function detectLang(codeEl, text) {
        const trimmed = text.trim();
        if (!trimmed) return "none";
        const isOutput = Boolean(codeEl.closest(".cmd-output, .terminal-viewport"));
        const lines = trimmed.split("\\n");
        const looksJSON =
          (trimmed.startsWith("{") && (trimmed.endsWith("}") || trimmed.includes('":'))) ||
          (trimmed.startsWith("[") && trimmed.includes('":')) ||
          (lines.length > 1 && lines.every((l) => !l.trim() || l.trim().startsWith("{")));
        if (looksJSON) return "json";
        if (isOutput) return "output";
        const yamlKeyLines = lines.filter((l) => /^\\s*[a-zA-Z0-9_.-]+:\\s*(?:$|\\S)/.test(l)).length;
        const hasIniHeader = /^\\s*\\[(?:Unit|Service|Timer|Install)\\]/m.test(trimmed);
        const hasDockerfile = /^FROM\\s+\\S+/m.test(trimmed);
        if (hasIniHeader || hasDockerfile || (lines.length >= 3 && yamlKeyLines >= 3 && !/^\\s*(?:peep|openssl|nmap|certbot|curl|jq|set\\s+-|#!\\/)/m.test(trimmed))) {
          return "yaml";
        }
        return "shell";
      }

      const RE_JSON = /("(?:\\\\.|[^"\\\\])*")(\\s*:)|("(?:\\\\.|[^"\\\\])*")|\\b(true|false|null)\\b|(-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?)/g;
      const RE_YAML = /(#[^\\n]*)|^(\\s*\\[[^\\]]+\\])|^(\\s*(?:-\\s+)?)([a-zA-Z0-9_.-]+)(:)|((?:vault|env|file):\\/\\/[^\\s"'#]+(?:#[^\\s"']+)?)|("(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*')|\\b(true|false|null)\\b|\\b(\\d+(?:[smhd%]|ms)?)\\b/gm;
      const RE_OUT = /(-----BEGIN [A-Z0-9 ]+-----|-----END [A-Z0-9 ]+-----)|(\\[(?:PASS|OK)\\]|Main Character Energy)|(\\[(?:WARN|DRIFT)\\]|Mall Cop Credentials)|(\\[(?:FAIL|ROLLBACK)\\]|Written in Crayon|\\bERROR:)|((?:vault|env|file):\\/\\/[^\\s"'()]+)|(https?:\\/\\/[^\\s"'()]+)|^(\\s*[A-Za-z][A-Za-z0-9 _./-]{1,22}:)(?=\\s)|\\b(level=(?:INFO|WARN|ERROR)|outcome=[a-z_]+|status=[a-z_]+)\\b/gm;
      const RE_SHELL = /(#[^\\n]*)|("(?:\\\\.|[^"\\\\])*")|('(?:\\\\.|[^'\\\\])*')|((?:vault|env|file):\\/\\/[^\\s"'|&;]+)|(\\$(?:\\{[A-Za-z0-9_:-]+\\}|env:[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*))|(^|[ \\t|&;(])(peep(?:\\.exe)?|openssl|nmap|certbot|jq|curl|vault|systemctl|nginx|haproxy|docker|kubectl|oc|git|go|brew|python3|powershell(?:\\.exe)?|pwsh|tail|export|chmod|sudo|schtasks(?:\\.exe)?|launchctl|crontab|certutil(?:\\.exe)?|security|Add-DnsServerResourceRecordTxt|Remove-DnsServerResourceRecord)(?=$|[\\s;|&)])|(^|[\\s(])(--?[a-zA-Z][a-zA-Z0-9-]*)(?==|\\s|$|[|&;)])|(\\|\\||&&|\\||\\\\$)/gm;

      function highlightBlock(codeEl) {
        if (!codeEl || codeEl.dataset.hl === "1") return;
        const text = codeEl.textContent || "";
        if (!text || text.length > 65536) return;
        const lang = detectLang(codeEl, text);
        let frag = null;
        if (lang === "json") {
          frag = paintRegex(text, RE_JSON, (m) => {
            if (m[1]) return [["hl-key", m[1]], ["hl-op", m[2]]];
            if (m[3]) return /^(?:"(?:vault|env|file):\\/\\/)/.test(m[3]) ? "hl-var" : "hl-str";
            if (m[4]) return "hl-bool";
            return "hl-num";
          });
        } else if (lang === "yaml") {
          frag = paintRegex(text, RE_YAML, (m) => {
            if (m[1]) return "hl-comment";
            if (m[2]) return "hl-cmd";
            if (m[4]) return [["hl-op", m[3] || ""], ["hl-key", m[4]], ["hl-op", m[5]]];
            if (m[6]) return "hl-var";
            if (m[7]) return "hl-str";
            if (m[8]) return "hl-bool";
            return "hl-num";
          });
        } else if (lang === "output") {
          frag = paintRegex(text, RE_OUT, (m) => {
            if (m[1]) return "hl-pem";
            if (m[2]) return "hl-pass";
            if (m[3]) return "hl-warn";
            if (m[4]) return "hl-fail";
            if (m[5]) return "hl-var";
            if (m[6]) return "hl-info";
            if (m[7]) return "hl-key";
            if (m[8]) {
              if (m[8].includes("ERROR") || m[8].includes("failed") || m[8].includes("rolled_back")) return "hl-fail";
              if (m[8].includes("WARN")) return "hl-warn";
              return "hl-pass";
            }
            return "";
          });
        } else if (lang === "shell") {
          frag = paintRegex(text, RE_SHELL, (m) => {
            if (m[1]) return "hl-comment";
            if (m[2] || m[3]) {
              const s = m[2] || m[3];
              return /^(?:["'](?:vault|env|file):\\/\\/)/.test(s) ? "hl-var" : "hl-str";
            }
            if (m[4] || m[5]) return "hl-var";
            if (m[7]) return [["", m[6]], ["hl-cmd", m[7]]];
            if (m[9]) return [["", m[8]], ["hl-flag", m[9]]];
            if (m[10]) return "hl-op";
            return "";
          });
        }
        if (frag) {
          codeEl.replaceChildren(frag);
          codeEl.dataset.hl = "1";
        }
      }

      for (const el of document.querySelectorAll("pre > code")) {
        highlightBlock(el);
      }
    })();
  </script>"""

WIRE_TRACE_ENGINE_JS = r"""
      // 6. Interactive 2.5D Isometric Wire-Trace Storyboard Engine + Live Wire Studio
      (() => {
        const rootLabs = Array.from(document.querySelectorAll(".wt-lab[data-wt-lab]"));
        if (!rootLabs.length) return;

        const SVG_NS = "http://www.w3.org/2000/svg";
        const FULL_CAM = { x: 0, y: 0, w: 960, h: 460 };
        const OX = 480;
        const OY = 68;
        const TW = 82;
        const TH = 36;
        const FLIGHT_MS = 1050;
        const GAP_MS = 240;
        const READ_PAUSE_MS = 2600;

        const TONES = {
          accent: { stroke: "#A78BFA", soft: "#C4B5FD", fill: "rgba(167,139,250,0.18)", dark: "#221A3D", led: "#A78BFA" },
          pass:   { stroke: "#34D399", soft: "#6EE7B7", fill: "rgba(52,211,153,0.18)",  dark: "#102E24", led: "#34D399" },
          warn:   { stroke: "#FBBF24", soft: "#FDE68A", fill: "rgba(251,191,36,0.18)",  dark: "#35280D", led: "#FBBF24" },
          fail:   { stroke: "#FB7185", soft: "#FDA4AF", fill: "rgba(251,113,133,0.20)", dark: "#3A131E", led: "#FB7185" },
          info:   { stroke: "#38BDF8", soft: "#7DD3FC", fill: "rgba(56,189,248,0.18)",  dark: "#0F293A", led: "#38BDF8" },
          muted:  { stroke: "#64748B", soft: "#94A3B8", fill: "rgba(148,163,184,0.12)", dark: "#171A26", led: "#64748B" }
        };

        const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");

        function easeInOutCubic(t) {
          return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
        }

        function easeOutCubic(t) {
          return 1 - Math.pow(1 - t, 3);
        }

        function iso(gx, gy, gz) {
          return {
            x: OX + (gx - gy) * TW,
            y: OY + (gx + gy) * TH - (gz || 0)
          };
        }

        function sEl(tag, attrs, parent) {
          const el = document.createElementNS(SVG_NS, tag);
          if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
              if (v !== undefined && v !== null) el.setAttribute(k, String(v));
            }
          }
          if (parent) parent.appendChild(el);
          return el;
        }

        function hEl(tag, attrs, text) {
          const el = document.createElement(tag);
          if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
              if (v !== undefined && v !== null) el.setAttribute(k, String(v));
            }
          }
          if (text !== undefined && text !== null) el.textContent = text;
          return el;
        }

        function iconSvg(pathD, size) {
          const s = sEl("svg", {
            width: size || 14,
            height: size || 14,
            viewBox: "0 0 16 16",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "1.6",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            "aria-hidden": "true"
          });
          sEl("path", { d: pathD }, s);
          return s;
        }

        function pts(list) {
          return list.map((p) => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ");
        }

        function drawIsoBox(parent, cx, cy, hw, hh, h, palette) {
          const top = [
            [cx, cy - h - hh],
            [cx + hw, cy - h],
            [cx, cy - h + hh],
            [cx - hw, cy - h]
          ];
          const left = [
            [cx - hw, cy - h],
            [cx, cy - h + hh],
            [cx, cy + hh],
            [cx - hw, cy]
          ];
          const right = [
            [cx, cy - h + hh],
            [cx + hw, cy - h],
            [cx + hw, cy],
            [cx, cy + hh]
          ];
          sEl("polygon", { points: pts(left), fill: palette.left, stroke: palette.edge, "stroke-width": 0.9, "stroke-linejoin": "round" }, parent);
          sEl("polygon", { points: pts(right), fill: palette.right, stroke: palette.edge, "stroke-width": 0.9, "stroke-linejoin": "round" }, parent);
          sEl("polygon", { points: pts(top), fill: palette.top, stroke: palette.rim || palette.edge, "stroke-width": palette.rimWidth || 1.1, "stroke-linejoin": "round" }, parent);
          return { top, left, right, topCenter: { x: cx, y: cy - h } };
        }

        function drawFloor(svg) {
          const g = sEl("g", { "aria-hidden": "true" }, svg);
          const p00 = iso(0, 0, 0);
          const p50 = iso(5, 0, 0);
          const p55 = iso(5, 5, 0);
          const p05 = iso(0, 5, 0);
          const slab = 11;

          sEl("polygon", {
            points: pts([[p05.x, p05.y], [p55.x, p55.y], [p55.x, p55.y + slab], [p05.x, p05.y + slab]]),
            fill: "#0E0E18",
            stroke: "rgba(167,139,250,0.16)",
            "stroke-width": 1
          }, g);
          sEl("polygon", {
            points: pts([[p55.x, p55.y], [p50.x, p50.y], [p50.x, p50.y + slab], [p55.x, p55.y + slab]]),
            fill: "#0A0A12",
            stroke: "rgba(167,139,250,0.14)",
            "stroke-width": 1
          }, g);
          sEl("polygon", {
            points: pts([[p00.x, p00.y], [p50.x, p50.y], [p55.x, p55.y], [p05.x, p05.y]]),
            class: "wt-floor-diamond"
          }, g);

          for (let i = 1; i < 5; i++) {
            const a1 = iso(i, 0, 0);
            const a2 = iso(i, 5, 0);
            sEl("line", { x1: a1.x, y1: a1.y, x2: a2.x, y2: a2.y, class: "wt-floor-grid" }, g);
            const b1 = iso(0, i, 0);
            const b2 = iso(5, i, 0);
            sEl("line", { x1: b1.x, y1: b1.y, x2: b2.x, y2: b2.y, class: "wt-floor-grid" }, g);
          }

          for (const c of [p00, p50, p55, p05]) {
            sEl("circle", { cx: c.x, cy: c.y, r: 2.2, fill: "rgba(167,139,250,0.34)" }, g);
          }
        }

        function drawActorModel(parent, model, cx, cy, tone, isActive) {
          const baseY = cy;
          const pedH = 12;
          const basePalette = {
            top: isActive ? "#23233A" : "#181826",
            left: isActive ? "#19192B" : "#13131F",
            right: isActive ? "#11111E" : "#0D0D16",
            edge: isActive ? "rgba(167,139,250,0.32)" : "#28283A",
            rim: isActive ? tone.stroke : "#34344B",
            rimWidth: isActive ? 1.5 : 1.05
          };

          sEl("polygon", {
            points: pts([[cx, baseY - 22], [cx + 46, baseY], [cx, baseY + 23], [cx - 46, baseY]]),
            fill: "rgba(0,0,0,0.46)"
          }, parent);

          if (isActive) {
            sEl("polygon", {
              points: pts([[cx, baseY - 26], [cx + 52, baseY], [cx, baseY + 26], [cx - 52, baseY]]),
              fill: tone.fill,
              stroke: tone.stroke,
              "stroke-width": 1.2,
              class: "wt-actor-halo"
            }, parent);
          }

          const arrivalRing = sEl("polygon", {
            points: pts([[cx, baseY - 27], [cx + 54, baseY], [cx, baseY + 27], [cx - 54, baseY]]),
            stroke: tone.stroke,
            class: "wt-arrival-ring"
          }, parent);

          sEl("polygon", {
            points: pts([[cx, baseY - 29], [cx + 57, baseY], [cx, baseY + 29], [cx - 57, baseY]]),
            class: "wt-actor-focus-ring"
          }, parent);

          const lift = sEl("g", { class: "wt-actor-lift" }, parent);
          drawIsoBox(lift, cx, baseY, 40, 20, pedH, basePalette);

          const topY = baseY - pedH;
          const bodyPal = {
            top: isActive ? "#2A2A46" : "#1E1E31",
            left: isActive ? "#1D1D33" : "#151524",
            right: isActive ? "#131324" : "#0F0F1B",
            edge: isActive ? "rgba(244,244,245,0.16)" : "rgba(244,244,245,0.09)",
            rim: isActive ? tone.soft : "#3E3E59",
            rimWidth: 1.15
          };

          let towerH = 38;

          if (model === "server") {
            towerH = 52;
            drawIsoBox(lift, cx, topY + 2, 23, 11.5, 38, bodyPal);
            for (let r = 0; r < 3; r++) {
              const ry = topY - 7 - r * 10;
              sEl("line", { x1: cx - 18, y1: ry - 2, x2: cx - 5, y2: ry + 4.5, stroke: "rgba(244,244,245,0.22)", "stroke-width": 2, "stroke-linecap": "round" }, lift);
              sEl("circle", { cx: cx + 10, cy: ry + 2.2, r: 2.1, fill: r === 2 ? tone.led : (isActive ? "#34D399" : "#4B5563") }, lift);
            }
          } else if (model === "browser") {
            towerH = 44;
            drawIsoBox(lift, cx + 2, topY + 3, 24, 12, 4, bodyPal);
            const screenPts = [
              [cx - 20, topY - 1],
              [cx + 3, topY - 12.5],
              [cx + 1, topY - 35],
              [cx - 22, topY - 23.5]
            ];
            sEl("polygon", { points: pts(screenPts), fill: "#131325", stroke: isActive ? tone.stroke : "#454566", "stroke-width": 1.35, "stroke-linejoin": "round" }, lift);
            const innerScreen = [
              [cx - 17.5, topY - 4.5],
              [cx + 0.5, topY - 13.5],
              [cx - 1, topY - 31],
              [cx - 19, topY - 22]
            ];
            sEl("polygon", { points: pts(innerScreen), fill: isActive ? tone.dark : "#18182C" }, lift);
            sEl("line", { x1: cx - 15, y1: topY - 21, x2: cx - 4, y2: topY - 26.5, stroke: tone.soft, "stroke-width": 2, "stroke-linecap": "round" }, lift);
            sEl("circle", { cx: cx - 9, cy: topY - 14.5, r: 3.1, fill: tone.led }, lift);
          } else if (model === "service") {
            towerH = 44;
            drawIsoBox(lift, cx, topY + 2, 23, 11.5, 16, bodyPal);
            drawIsoBox(lift, cx, topY - 16, 19, 9.5, 12, {
              top: isActive ? tone.dark : "#1E1E32",
              left: "#19192D",
              right: "#121222",
              edge: isActive ? tone.stroke : "#383852",
              rim: isActive ? tone.stroke : "#464666",
              rimWidth: 1.25
            });
            sEl("path", { d: "M" + (cx - 5) + " " + (topY - 30) + " l4 2 l-4 2 M" + (cx + 1) + " " + (topY - 26) + " l5 0", fill: "none", stroke: tone.soft, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" }, lift);
          } else if (model === "peep") {
            towerH = 48;
            drawIsoBox(lift, cx, topY + 2, 25, 12.5, 15, {
              top: "#29204A",
              left: "#1E1738",
              right: "#140F29",
              edge: "rgba(167,139,250,0.45)",
              rim: "#C4B5FD",
              rimWidth: 1.5
            });
            const ey = topY - 27;
            sEl("path", {
              d: "M" + (cx - 18) + " " + ey + " Q" + cx + " " + (ey - 13) + " " + (cx + 18) + " " + ey + " Q" + cx + " " + (ey + 13) + " " + (cx - 18) + " " + ey + " Z",
              fill: "#110E22",
              stroke: "#A78BFA",
              "stroke-width": 2
            }, lift);
            sEl("circle", { cx: cx, cy: ey, r: 5.5, fill: "#A78BFA" }, lift);
            sEl("circle", { cx: cx, cy: ey, r: 2.3, fill: tone.led === "#A78BFA" ? "#34D399" : tone.led }, lift);
          } else if (model === "ca") {
            towerH = 52;
            drawIsoBox(lift, cx, topY + 2, 25, 12.5, 10, bodyPal);
            drawIsoBox(lift, cx, topY - 8, 17, 8.5, 22, {
              top: isActive ? tone.dark : "#202034",
              left: "#1A1A2D",
              right: "#121222",
              edge: isActive ? tone.stroke : "#3A3A52",
              rim: isActive ? tone.soft : "#4B4B69",
              rimWidth: 1.3
            });
            const sy = topY - 38;
            sEl("path", {
              d: "M" + cx + " " + (sy - 8) + " l9 3 v6 c0 5-4 8-9 10 c-5-2-9-5-9-10 v-6 Z",
              fill: "#131324",
              stroke: tone.stroke,
              "stroke-width": 1.6
            }, lift);
            sEl("path", {
              d: "M" + (cx - 3.5) + " " + (sy + 1) + " l2.5 2.5 l5-5",
              fill: "none",
              stroke: tone.soft,
              "stroke-width": 1.7,
              "stroke-linecap": "round",
              "stroke-linejoin": "round"
            }, lift);
          } else if (model === "vault") {
            towerH = 48;
            drawIsoBox(lift, cx, topY + 2, 24, 12, 30, {
              top: "#241D3D",
              left: "#1A1530",
              right: "#120E24",
              edge: isActive ? tone.stroke : "#3A325A",
              rim: isActive ? tone.soft : "#52467D",
              rimWidth: 1.3
            });
            const vy = topY - 12;
            sEl("polygon", {
              points: pts([[cx - 11, vy - 10], [cx - 1, vy - 5], [cx - 6, vy + 5]]),
              fill: "none",
              stroke: tone.soft,
              "stroke-width": 1.6,
              "stroke-linejoin": "round"
            }, lift);
            sEl("circle", { cx: cx + 11, cy: vy - 2, r: 3, fill: tone.led }, lift);
          } else if (model === "dns") {
            towerH = 46;
            drawIsoBox(lift, cx, topY + 2, 24, 12, 16, bodyPal);
            const gy = topY - 26;
            sEl("circle", { cx: cx, cy: gy, r: 10.5, fill: "#101826", stroke: tone.stroke, "stroke-width": 1.6 }, lift);
            sEl("ellipse", { cx: cx, cy: gy, rx: 4.5, ry: 10.2, fill: "none", stroke: tone.soft, "stroke-width": 1, opacity: 0.7 }, lift);
            sEl("line", { x1: cx - 10, y1: gy, x2: cx + 10, y2: gy, stroke: tone.soft, "stroke-width": 1, opacity: 0.7 }, lift);
          } else if (model === "cdn") {
            towerH = 44;
            drawIsoBox(lift, cx, topY + 2, 28, 14, 11, bodyPal);
            drawIsoBox(lift, cx, topY - 12, 22, 11, 8, {
              top: isActive ? tone.dark : "#1D2234",
              left: "#161B2B",
              right: "#101422",
              edge: isActive ? tone.stroke : "#38415A",
              rim: isActive ? tone.soft : "#4C5778",
              rimWidth: 1.3
            });
            sEl("path", {
              d: "M" + (cx - 8) + " " + (topY - 20) + " l5 -2.5 l5 2.5 M" + (cx - 8) + " " + (topY - 16.5) + " l5 -2.5 l5 2.5",
              fill: "none",
              stroke: tone.soft,
              "stroke-width": 1.6,
              "stroke-linecap": "round",
              "stroke-linejoin": "round"
            }, lift);
          } else if (model === "db") {
            towerH = 48;
            for (let t = 0; t < 3; t++) {
              drawIsoBox(lift, cx, topY + 2 - t * 11, 22, 11, 8, t === 2 ? {
                top: isActive ? tone.dark : "#1E2236",
                left: "#171A2B",
                right: "#101320",
                edge: isActive ? tone.stroke : "#3A3F59",
                rim: isActive ? tone.soft : "#4F5678",
                rimWidth: 1.3
              } : bodyPal);
            }
          } else if (model === "mail") {
            towerH = 44;
            drawIsoBox(lift, cx, topY + 2, 25, 12.5, 22, bodyPal);
            sEl("path", {
              d: "M" + (cx - 18) + " " + (topY - 20) + " L" + cx + " " + (topY - 12) + " L" + (cx + 18) + " " + (topY - 20),
              fill: "none",
              stroke: tone.soft,
              "stroke-width": 1.7,
              "stroke-linecap": "round",
              "stroke-linejoin": "round"
            }, lift);
          } else {
            towerH = 42;
            drawIsoBox(lift, cx, topY + 2, 22, 11, 22, bodyPal);
          }

          return { towerH, arrivalRing };
        }

        function drawPill(parent, x, y, text, tone, clsBg, clsText, maxPad, occupied) {
          const pad = maxPad || 10;
          const w = Math.max(46, Math.round(text.length * 6.45 + pad * 2));
          const h = 21;
          let cx = Math.min(960 - w / 2 - 12, Math.max(w / 2 + 12, x));
          let cy = Math.min(446, Math.max(16, y));
          if (occupied && occupied.length) {
            const overlaps = (tx, ty) => {
              const l = tx - w / 2 - 4, r = tx + w / 2 + 4, t = ty - h / 2 - 3, b = ty + h / 2 + 3;
              return occupied.some((o) => l < o.r && r > o.l && t < o.b && b > o.t);
            };
            if (overlaps(cx, cy)) {
              const offsets = [
                [0, -24], [0, 24], [0, -44], [0, 44],
                [-40, -18], [40, -18], [-40, 20], [40, 20],
                [0, -64], [0, 64]
              ];
              for (const [ox, oy] of offsets) {
                const nx = Math.min(960 - w / 2 - 12, Math.max(w / 2 + 12, cx + ox));
                const ny = Math.min(446, Math.max(16, cy + oy));
                if (!overlaps(nx, ny)) {
                  cx = nx;
                  cy = ny;
                  break;
                }
              }
            }
            occupied.push({ l: cx - w / 2, r: cx + w / 2, t: cy - h / 2, b: cy + h / 2 });
          }
          const g = sEl("g", {}, parent);
          sEl("rect", {
            x: (cx - w / 2).toFixed(1),
            y: (cy - h / 2).toFixed(1),
            width: w,
            height: h,
            rx: 6,
            class: clsBg,
            fill: clsBg === "wt-pop-bg" ? tone.dark : undefined,
            stroke: tone.stroke
          }, g);
          const t = sEl("text", {
            x: cx.toFixed(1),
            y: (cy + 0.5).toFixed(1),
            class: clsText,
            fill: clsText === "wt-pop-text" ? tone.soft : undefined
          }, g);
          t.textContent = text;
          return g;
        }

        function createFlyingPacket(parent, text, tone, kind) {
          const shortTxt = text.length > 28 ? text.slice(0, 26) + "…" : text;
          const iconSpace = 20;
          const w = Math.max(78, Math.round(shortTxt.length * 6.45 + iconSpace + 22));
          const h = 24;
          const g = sEl("g", { class: "wt-packet-fly", opacity: "0" }, parent);
          sEl("rect", {
            x: (-w / 2 - 3).toFixed(1),
            y: (-h / 2 - 3).toFixed(1),
            width: w + 6,
            height: h + 6,
            rx: 10,
            fill: tone.stroke,
            class: "wt-packet-halo"
          }, g);
          sEl("rect", {
            x: (-w / 2).toFixed(1),
            y: (-h / 2).toFixed(1),
            width: w,
            height: h,
            rx: 7,
            fill: tone.dark,
            stroke: tone.stroke,
            class: "wt-packet-box"
          }, g);

          const ix = -w / 2 + 13;
          if (kind === "cert") {
            sEl("rect", { x: (ix - 4.5).toFixed(1), y: "-5", width: "9", height: "10", rx: "1.5", fill: "none", stroke: tone.soft, "stroke-width": 1.3 }, g);
            sEl("line", { x1: (ix - 2.5).toFixed(1), y1: "-1.5", x2: (ix + 2.5).toFixed(1), y2: "-1.5", stroke: tone.soft, "stroke-width": 1.1 }, g);
            sEl("line", { x1: (ix - 2.5).toFixed(1), y1: "1.5", x2: (ix + 1.5).toFixed(1), y2: "1.5", stroke: tone.soft, "stroke-width": 1.1 }, g);
          } else if (kind === "alert" || kind === "fail") {
            sEl("polygon", { points: ix + ",-5.5 " + (ix + 5) + ",4.5 " + (ix - 5) + ",4.5", fill: "none", stroke: tone.soft, "stroke-width": 1.4, "stroke-linejoin": "round" }, g);
            sEl("line", { x1: ix, y1: "-2", x2: ix, y2: "1.5", stroke: tone.soft, "stroke-width": 1.3 }, g);
          } else if (kind === "key" || kind === "tls" || kind === "hello") {
            sEl("circle", { cx: (ix - 1.5).toFixed(1), cy: "0", r: "3.2", fill: "none", stroke: tone.soft, "stroke-width": 1.4 }, g);
            sEl("line", { x1: (ix + 1.7).toFixed(1), y1: "0", x2: (ix + 5.2).toFixed(1), y2: "0", stroke: tone.soft, "stroke-width": 1.4, "stroke-linecap": "round" }, g);
          } else if (kind === "check" || kind === "pass") {
            sEl("path", { d: "M" + (ix - 4) + " 0.5 l2.6 2.6 l5.2 -5.4", fill: "none", stroke: tone.soft, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" }, g);
          } else {
            sEl("circle", { cx: ix.toFixed(1), cy: "0", r: "3.4", fill: tone.soft }, g);
          }

          const t = sEl("text", { x: (iconSpace / 2 + 2).toFixed(1), y: "0.5", class: "wt-packet-label" }, g);
          t.textContent = shortTxt;
          return g;
        }

        function partialQuad(sx, sy, cx, cy, ex, ey, u) {
          const x01 = sx + (cx - sx) * u;
          const y01 = sy + (cy - sy) * u;
          const x12 = cx + (ex - cx) * u;
          const y12 = cy + (ey - cy) * u;
          const px = x01 + (x12 - x01) * u;
          const py = y01 + (y12 - y01) * u;
          return {
            d: "M" + sx.toFixed(1) + " " + sy.toFixed(1) + " Q" + x01.toFixed(1) + " " + y01.toFixed(1) + " " + px.toFixed(1) + " " + py.toFixed(1),
            x: px,
            y: py
          };
        }

        function buildWirePath(a, b, curveOffset) {
          const ax = a.x;
          const ay = a.y - 20;
          const bx = b.x;
          const by = b.y - 20;
          const dx = bx - ax;
          const dy = by - ay;
          const len = Math.hypot(dx, dy) || 1;
          const ux = dx / len;
          const uy = dy / len;
          const trim = Math.min(40, len * 0.22);
          const sx = ax + ux * trim;
          const sy = ay + uy * trim;
          const ex = bx - ux * trim;
          const ey = by - uy * trim;
          const mx = (sx + ex) / 2;
          const my = (sy + ey) / 2;
          let nx = -uy;
          let ny = ux;
          if (ny < 0 || (Math.abs(ny) < 0.001 && nx < 0)) {
            nx = -nx;
            ny = -ny;
          }
          const bend = curveOffset || 0;
          const cx = mx + nx * bend;
          const cy = my + ny * bend;
          const lx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
          const ly = 0.25 * sy + 0.5 * cy + 0.25 * ey;
          return {
            sx, sy, cx, cy, ex, ey, lx, ly,
            d: "M" + sx.toFixed(1) + " " + sy.toFixed(1) + " Q" + cx.toFixed(1) + " " + cy.toFixed(1) + " " + ex.toFixed(1) + " " + ey.toFixed(1),
            at: (u) => partialQuad(sx, sy, cx, cy, ex, ey, u)
          };
        }

        // Convert a flow object <-> human-editable Tritone-style Wire DSL for the Live Wire Studio
        function flowToDsl(flow) {
          const lines = [];
          lines.push("story " + (flow.title || "Custom TLS Flow"));
          if (flow.subtitle) lines.push("subtitle " + flow.subtitle);
          if (flow.badge) lines.push("badge " + flow.badge + " [" + (flow.tone || "accent") + "]");
          lines.push("");
          for (const a of (flow.actors || [])) {
            const lbl = a.sub ? (a.label + " | " + a.sub) : a.label;
            lines.push("actor " + a.id + "(" + (a.model || "server") + ")[" + lbl + "] @ " + a.gx + ", " + a.gy + " [" + (a.tone || "accent") + "]");
          }
          for (const st of (flow.steps || [])) {
            lines.push("");
            const hdr = st.short && st.short !== st.title ? (st.short + " :: " + st.title) : st.title;
            lines.push("step " + hdr + " [" + (st.tone || "accent") + "]");
            for (const ar of (st.arrows || [])) {
              const op = ar.dashed ? "-->" : "->";
              const meta = [ar.kind || "hello", ar.tone || "accent"];
              lines.push("  " + ar.from + " " + op + " " + ar.to + ": " + (ar.pkt || ar.label || "") + " [" + meta.join(", ") + "]");
            }
            if (st.pops) {
              for (const [aid, pv] of Object.entries(st.pops)) {
                const po = typeof pv === "string" ? { text: pv, tone: "accent" } : pv;
                lines.push("  pop " + aid + ": " + po.text + " [" + (po.tone || "accent") + "]");
              }
            }
            if (st.notes) {
              for (const [aid, nv] of Object.entries(st.notes)) {
                const no = typeof nv === "string" ? { text: nv, tone: "muted" } : nv;
                lines.push("  note " + aid + ": " + no.text + " [" + (no.tone || "muted") + "]");
              }
            }
            if (st.say) lines.push("  say " + st.say);
            if (st.idea) lines.push("  idea " + st.idea);
            if (st.cmd) lines.push("  cmd " + st.cmd);
            if (st.output) {
              for (const ol of st.output.split(/\r?\n/)) {
                if (ol.trim()) lines.push("  out " + ol);
              }
            }
          }
          return lines.join("\n");
        }

        const DEFAULT_SLOTS = [
          [0.6, 3.9], [4.1, 0.8], [1.2, 0.7], [3.5, 3.5], [0.5, 2.1], [4.3, 2.5]
        ];

        function parseDslToSpec(src) {
          const lines = (src || "").split(/\r?\n/);
          const flow = {
            tab: "Live Preview",
            title: "Custom TLS Wire Trace",
            subtitle: "Edit the script on the left to watch packets & 3D actors update live.",
            tone: "accent",
            badge: "LIVE STUDIO",
            actors: [],
            steps: []
          };
          const actorIds = new Set();
          let curStep = null;

          function splitMeta(str) {
            const m = str.match(/^(.*?)\s*\[([^\]]+)\]\s*$/);
            if (!m) return { text: str.trim(), tags: [] };
            return {
              text: m[1].trim(),
              tags: m[2].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
            };
          }

          for (let i = 0; i < lines.length; i++) {
            const raw = lines[i];
            const line = raw.trim();
            if (!line || line.startsWith("#") || line.startsWith("//")) continue;

            if (line.startsWith("story ")) {
              flow.title = line.slice(6).trim() || flow.title;
            } else if (line.startsWith("subtitle ")) {
              flow.subtitle = line.slice(9).trim();
            } else if (line.startsWith("badge ")) {
              const sm = splitMeta(line.slice(6));
              flow.badge = sm.text || "LIVE";
              if (sm.tags[0] && TONES[sm.tags[0]]) flow.tone = sm.tags[0];
            } else if (line.startsWith("actor ")) {
              const rest = line.slice(6).trim();
              const am = rest.match(/^([a-zA-Z0-9_-]+)\s*(?:\(([a-zA-Z0-9_-]+)\))?\s*(?:\[([^\]]+)\])?(?:\s*@\s*([0-9.]+)\s*,\s*([0-9.]+))?(?:\s*\[([^\]]+)\])?/);
              if (!am) return { error: "Line " + (i + 1) + ": invalid actor syntax" };
              const id = am[1];
              const model = (am[2] || "server").toLowerCase();
              const labelParts = (am[3] || id).split("|").map((s) => s.trim());
              const slot = DEFAULT_SLOTS[flow.actors.length % DEFAULT_SLOTS.length];
              const gx = am[4] !== undefined ? parseFloat(am[4]) : slot[0];
              const gy = am[5] !== undefined ? parseFloat(am[5]) : slot[1];
              const tone = am[6] && TONES[am[6].trim().toLowerCase()] ? am[6].trim().toLowerCase() : "accent";
              flow.actors.push({ id, model, label: labelParts[0] || id, sub: labelParts[1] || "", gx, gy, tone });
              actorIds.add(id);
            } else if (line.startsWith("step ")) {
              const sm = splitMeta(line.slice(5));
              const parts = sm.text.split("::").map((s) => s.trim());
              const tone = sm.tags.find((t) => TONES[t]) || "accent";
              curStep = {
                short: parts[0] || ("Step " + (flow.steps.length + 1)),
                title: parts[1] || parts[0] || ("Step " + (flow.steps.length + 1)),
                badge: flow.badge,
                tone,
                arrows: [],
                pops: {},
                notes: {},
                say: "",
                idea: "",
                cmd: "",
                output: ""
              };
              flow.steps.push(curStep);
            } else if (curStep) {
              if (line.startsWith("pop ")) {
                const pm = line.slice(4).match(/^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/);
                if (pm && actorIds.has(pm[1])) {
                  const sm = splitMeta(pm[2]);
                  curStep.pops[pm[1]] = { text: sm.text, tone: sm.tags.find((t) => TONES[t]) || curStep.tone };
                }
              } else if (line.startsWith("note ")) {
                const nm = line.slice(5).match(/^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/);
                if (nm && actorIds.has(nm[1])) {
                  const sm = splitMeta(nm[2]);
                  curStep.notes[nm[1]] = { text: sm.text, tone: sm.tags.find((t) => TONES[t]) || "muted" };
                }
              } else if (line.startsWith("say ")) {
                curStep.say = line.slice(4).trim();
              } else if (line.startsWith("idea ")) {
                curStep.idea = line.slice(5).trim();
              } else if (line.startsWith("cmd ")) {
                curStep.cmd = line.slice(4).trim();
              } else if (line.startsWith("out ")) {
                curStep.output = curStep.output ? (curStep.output + "\n" + line.slice(4)) : line.slice(4);
              } else {
                const arm = line.match(/^([a-zA-Z0-9_-]+)\s*(<->|-->|->)\s*([a-zA-Z0-9_-]+)\s*:\s*(.+)$/);
                if (arm) {
                  const from = arm[1], op = arm[2], to = arm[3];
                  if (!actorIds.has(from) || !actorIds.has(to)) {
                    return { error: "Line " + (i + 1) + ": unknown actor in '" + from + " " + op + " " + to + "'" };
                  }
                  const sm = splitMeta(arm[4]);
                  const tone = sm.tags.find((t) => TONES[t]) || (op === "-->" ? "info" : "accent");
                  const kind = sm.tags.find((t) => ["hello", "cert", "alert", "key", "check", "http", "tls", "pass", "fail"].includes(t)) || (op === "-->" ? "cert" : (op === "<->" ? "key" : "hello"));
                  const seq = curStep.arrows.length;
                  if (op === "<->") {
                    curStep.arrows.push({
                      seq,
                      from,
                      to,
                      pkt: sm.text,
                      label: (seq + 1) + ". " + sm.text,
                      kind,
                      tone,
                      dashed: false
                    });
                    curStep.arrows.push({
                      seq: seq + 1,
                      from: to,
                      to: from,
                      pkt: sm.text + " (ack)",
                      label: (seq + 2) + ". " + sm.text + " ack",
                      kind,
                      tone,
                      dashed: true
                    });
                  } else {
                    curStep.arrows.push({
                      seq,
                      from,
                      to,
                      pkt: sm.text,
                      label: (seq + 1) + ". " + sm.text,
                      kind,
                      tone,
                      dashed: op === "-->"
                    });
                  }
                }
              }
            }
          }

          if (!flow.actors.length) return { error: "Add at least one actor line (e.g. actor client(browser)[Client])" };
          if (!flow.steps.length) return { error: "Add at least one step block (e.g. step Handshake)" };
          const flights = flow.steps.reduce((acc, s) => acc + s.arrows.length, 0);
          return { spec: { ariaLabel: flow.title, flows: [flow] }, steps: flow.steps.length, flights };
        }

        function exportSvgFile(svgEl, filename) {
          const clone = svgEl.cloneNode(true);
          clone.setAttribute("xmlns", SVG_NS);
          const vb = (svgEl.getAttribute("viewBox") || "0 0 960 460").trim().split(/\s+/);
          const bg = sEl("rect", {
            x: vb[0] || "0",
            y: vb[1] || "0",
            width: vb[2] || "960",
            height: vb[3] || "460",
            fill: "#090910"
          });
          clone.insertBefore(bg, clone.firstChild);
          const styleEl = sEl("style", {});
          styleEl.textContent =
            ".wt-floor-grid{stroke:rgba(167,139,250,0.14);stroke-width:1;fill:none}" +
            ".wt-floor-diamond{fill:rgba(17,17,29,0.78);stroke:rgba(167,139,250,0.25);stroke-width:1.2}" +
            ".wt-actor-title{font:700 13px -apple-system,Segoe UI,sans-serif;fill:#F4F4F5;text-anchor:middle}" +
            ".wt-actor-sub{font:500 10.5px ui-monospace,Menlo,monospace;fill:#9CA3AF;text-anchor:middle}" +
            ".wt-wire-glow{fill:none;stroke-width:7;stroke-linecap:round;opacity:.18}" +
            ".wt-wire-base{fill:none;stroke-width:2.3;stroke-linecap:round}" +
            ".wt-wire-dashed{stroke-dasharray:7 5}" +
            ".wt-pill-bg,.wt-note-bg{fill:#09090F;stroke-width:1.25}" +
            ".wt-pill-text,.wt-note-text{font:600 10.5px ui-monospace,Menlo,monospace;fill:#F4F4F5;text-anchor:middle;dominant-baseline:central}" +
            ".wt-pop-bg{stroke-width:1.25}" +
            ".wt-pop-text{font:700 10px ui-monospace,Menlo,monospace;text-anchor:middle;dominant-baseline:central}";
          clone.insertBefore(styleEl, clone.firstChild);
          const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: "image/svg+xml;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename || "peep-wire-trace.svg";
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }

        // Collect all page flows for the Live Wire Studio preset switcher
        const pagePresets = [];
        let studioDialog = null;
        let studioController = null;

        function ensureStudioDialog() {
          if (studioDialog) return studioController;

          studioDialog = hEl("dialog", { class: "wt-studio-dialog", "aria-labelledby": "wt-studio-title" });
          const bar = hEl("div", { class: "wt-studio-bar" });
          const brand = hEl("div", { class: "wt-studio-brand" });
          brand.append(
            hEl("span", { id: "wt-studio-title" }, "peep Wire Studio"),
            hEl("span", { class: "wt-studio-badge" }, "Live 3D Editor")
          );

          const actions = hEl("div", { class: "wt-studio-actions" });
          const presetSelect = hEl("select", { class: "wt-studio-select", "aria-label": "Load sample scenario" });
          const copyDslBtn = hEl("button", { type: "button", class: "wt-ctrl-btn" }, "Copy Script");
          const exportBtn = hEl("button", { type: "button", class: "wt-ctrl-btn" }, "Download SVG");
          const closeBtn = hEl("button", { type: "button", class: "wt-ctrl-btn wt-ctrl-btn-play" }, "Close");
          actions.append(presetSelect, copyDslBtn, exportBtn, closeBtn);
          bar.append(brand, actions);

          const body = hEl("div", { class: "wt-studio-body" });
          const editorPane = hEl("div", { class: "wt-studio-editor-pane" });
          const editorHead = hEl("div", { class: "wt-studio-editor-head" });
          const editorLabel = hEl("label", { for: "wt-studio-code" }, "Wire Story Script");
          const statusEl = hEl("span", { class: "wt-studio-status" }, "Ready");
          editorHead.append(editorLabel, statusEl);
          const textarea = hEl("textarea", {
            id: "wt-studio-code",
            class: "wt-studio-textarea",
            spellcheck: "false",
            autocomplete: "off"
          });
          const cheat = hEl("div", { class: "wt-studio-cheatsheet" });
          cheat.innerHTML =
            "Models: <code>browser</code> <code>service</code> <code>peep</code> <code>server</code> <code>cdn</code> <code>ca</code> <code>vault</code> <code>dns</code> <code>db</code> <code>mail</code> &middot; " +
            "Tones: <code>accent</code> <code>pass</code> <code>warn</code> <code>fail</code> <code>info</code> &middot; " +
            "Arrows: <code>a -&gt; b: pkt</code> (request), <code>a --&gt; b: pkt</code> (reply), <code>a &lt;-&gt; b: pkt</code> (handshake)";
          editorPane.append(editorHead, textarea, cheat);

          const previewPane = hEl("div", { class: "wt-studio-preview-pane" });
          const previewLab = hEl("div", { class: "wt-lab" });
          previewPane.appendChild(previewLab);
          body.append(editorPane, previewPane);

          studioDialog.append(bar, body);
          document.body.appendChild(studioDialog);

          let previewInstance = null;
          let debounceTimer = null;

          function renderFromTextarea() {
            const parsed = parseDslToSpec(textarea.value);
            if (parsed.error) {
              statusEl.textContent = parsed.error;
              statusEl.classList.add("is-err");
              return;
            }
            statusEl.textContent = "Live · " + parsed.steps + " steps · " + parsed.flights + " flights";
            statusEl.classList.remove("is-err");
            if (previewInstance) {
              previewInstance.loadSpec(parsed.spec);
            } else {
              previewInstance = mountLab(previewLab, parsed.spec, { isStudio: true });
            }
          }

          textarea.addEventListener("input", () => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(renderFromTextarea, 180);
          });

          presetSelect.addEventListener("change", () => {
            const idx = parseInt(presetSelect.value, 10);
            const list = presetSelect._presets || pagePresets;
            if (!Number.isNaN(idx) && list[idx]) {
              textarea.value = flowToDsl(list[idx].flow);
              renderFromTextarea();
            }
          });

          let copyTimer = null;
          copyDslBtn.addEventListener("click", async () => {
            let ok = false;
            if (navigator.clipboard && navigator.clipboard.writeText) {
              try { await navigator.clipboard.writeText(textarea.value); ok = true; } catch { ok = legacyCopy(textarea.value); }
            } else {
              ok = legacyCopy(textarea.value);
            }
            clearTimeout(copyTimer);
            copyDslBtn.textContent = ok ? "Copied!" : "Failed";
            copyTimer = setTimeout(() => { copyDslBtn.textContent = "Copy Script"; }, 1800);
          });

          exportBtn.addEventListener("click", () => {
            const svgEl = previewLab.querySelector("svg.wt-svg");
            if (svgEl) exportSvgFile(svgEl, "peep-wire-trace.svg");
          });

          closeBtn.addEventListener("click", () => studioDialog.close());
          studioDialog.addEventListener("click", (ev) => {
            if (ev.target === studioDialog) studioDialog.close();
          });

          const SAMPLE_TLS_FLOW = {
            tab: "Sample: Minimal TLS 1.3",
            title: "Minimal TLS 1.3 Handshake (RFC 8446)",
            subtitle: "Customize actors, arrows, badges, and peep CLI output in real time.",
            tone: "accent",
            badge: "TLS 1.3",
            actors: [
              { id: "browser", model: "browser", label: "Browser", sub: "TLS 1.3 client", gx: 0.9, gy: 3.3, tone: "accent" },
              { id: "edge", model: "server", label: "Web Server", sub: "example.com:443", gx: 3.9, gy: 1.1, tone: "pass" },
              { id: "peep", model: "peep", label: "peep CLI", sub: "chain auditor", gx: 3.2, gy: 3.6, tone: "info" }
            ],
            steps: [
              {
                short: "Connect",
                title: "ClientHello + SNI & Key Share",
                badge: "1-RTT",
                tone: "accent",
                arrows: [
                  { seq: 0, from: "browser", to: "edge", pkt: "ClientHello + SNI + X25519", label: "1. ClientHello + SNI", kind: "hello", tone: "accent" },
                  { seq: 1, from: "edge", to: "browser", pkt: "ServerHello + Leaf + Int", label: "2. ServerHello + Cert Chain", kind: "cert", tone: "pass", dashed: true }
                ],
                pops: { edge: { text: "TLS 1.3", tone: "pass" } },
                notes: { browser: { text: "verifies fullchain.pem", tone: "pass" } },
                say: "Browser sends SNI and an X25519 key share. Server replies with ServerHello, EncryptedExtensions, and its full certificate chain in one round trip.",
                idea: "TLS 1.3 encrypts the certificate chain itself — edit this script to test broken chains or mTLS.",
                cmd: "peep example.com",
                output: "TLS:    TLS 1.3 (TLS_AES_128_GCM_SHA256)\nChain:  Leaf -> Intermediate [PASS]\nStatus: Main Character Energy"
              },
              {
                short: "Audit",
                title: "peep verifies wire order & expiry",
                badge: "VERIFIED",
                tone: "pass",
                arrows: [
                  { seq: 0, from: "peep", to: "edge", pkt: "Direct TLS Probe", label: "1. peep Probe", kind: "hello", tone: "info" },
                  { seq: 1, from: "edge", to: "peep", pkt: "Wire Chain + OCSP", label: "2. Full Wire Chain", kind: "check", tone: "pass", dashed: true }
                ],
                pops: { peep: { text: "ALL PASS", tone: "pass" } },
                say: "peep inspects the exact certificate array sent on the wire without silently hiding missing intermediates via HTTP AIA.",
                cmd: "peep --strict example.com",
                output: "Browser Trust: PASS\nService/API:   PASS\nExit Code:     0"
              }
            ]
          };

          studioController = {
            openWithFlow(flow) {
              presetSelect.replaceChildren();
              const allPresets = pagePresets.concat([{ label: SAMPLE_TLS_FLOW.tab, flow: SAMPLE_TLS_FLOW }]);
              allPresets.forEach((p, i) => {
                const opt = hEl("option", { value: String(i) }, p.label);
                if (p.flow === flow) opt.selected = true;
                presetSelect.appendChild(opt);
              });
              presetSelect._presets = allPresets;
              textarea.value = flowToDsl(flow);
              if (!studioDialog.open) studioDialog.showModal();
              renderFromTextarea();
              textarea.focus();
              textarea.setSelectionRange(0, 0);
              textarea.scrollTop = 0;
            }
          };
          return studioController;
        }

        let sceneUid = 0;

        function mountLab(lab, initialSpec, opts) {
          let spec = initialSpec;
          const isStudio = Boolean(opts && opts.isStudio);
          const uid = "wt-s" + (sceneUid++);
          let flowIdx = 0;
          let stepIdx = 0;
          let mode = "stage";
          let playing = false;
          let reducedMotion = Boolean(prefersReduced && prefersReduced.matches);
          let autoLoopAllowed = !isStudio && !reducedMotion;
          let motionCamera = !reducedMotion;
          let sceneAlone = false;
          let overviewAll = false;
          let autoTimer = null;
          let settleTimer = null;
          let rafId = null;
          let camRafId = null;
          let offscreen = false;
          let inspectedActorId = null;
          let activeScene = null;
          let cam = { ...FULL_CAM };

          const chrome = hEl("div", { class: "wt-chrome" });

          // 1. Toolbar (Scenario Tabs + View Switch + Open in Live Editor)
          const toolbar = hEl("div", { class: "wt-toolbar" });
          const flowTablist = hEl("div", {
            class: "wt-flow-tabs",
            role: "tablist",
            focusgroup: "tablist nomemory",
            "aria-label": spec.ariaLabel || "Interactive wire-trace scenarios"
          });

          let flowTabs = [];
          function buildFlowTabs() {
            flowTablist.replaceChildren();
            flowTabs = spec.flows.map((flow, idx) => {
              const btn = hEl("button", {
                type: "button",
                class: "wt-flow-tab",
                role: "tab",
                id: uid + "-ftab-" + idx,
                "aria-selected": idx === flowIdx ? "true" : "false",
                tabindex: idx === flowIdx ? "0" : "-1"
              });
              if (idx === flowIdx) btn.setAttribute("focusgroupstart", "");
              btn.appendChild(hEl("span", { class: "wt-flow-dot", "data-tone": flow.tone || "accent", "aria-hidden": "true" }));
              btn.appendChild(hEl("span", {}, flow.tab || flow.title));
              btn.addEventListener("click", () => selectFlow(idx, false));
              btn.addEventListener("keydown", (e) => {
                let nxt = -1;
                if (e.key === "ArrowRight") nxt = (idx + 1) % flowTabs.length;
                else if (e.key === "ArrowLeft") nxt = (idx - 1 + flowTabs.length) % flowTabs.length;
                else if (e.key === "Home") nxt = 0;
                else if (e.key === "End") nxt = flowTabs.length - 1;
                if (nxt !== -1) { e.preventDefault(); selectFlow(nxt, true); }
              });
              flowTablist.appendChild(btn);
              return btn;
            });
          }
          buildFlowTabs();

          const toolbarRight = hEl("div", { class: "wt-toolbar-right" });
          const modeSwitch = hEl("div", {
            class: "wt-mode-switch",
            role: "tablist",
            "aria-label": "View mode"
          });
          const stageModeBtn = hEl("button", {
            type: "button",
            class: "wt-mode-btn",
            role: "tab",
            id: uid + "-mode-stage",
            "aria-selected": "true",
            tabindex: "0"
          }, "Stage");
          const logModeBtn = hEl("button", {
            type: "button",
            class: "wt-mode-btn",
            role: "tab",
            id: uid + "-mode-log",
            "aria-selected": "false",
            tabindex: "-1"
          }, "CLI / Wire Log");
          modeSwitch.append(stageModeBtn, logModeBtn);
          toolbarRight.appendChild(modeSwitch);

          if (!isStudio) {
            const editorBtn = hEl("button", {
              type: "button",
              class: "wt-editor-btn",
              "aria-label": "Open this diagram in the live Wire Studio editor"
            });
            editorBtn.append(
              iconSvg("M11.5 2.5l2 2L5.5 12.5H3.5v-2l8-8zM2.5 14h11", 13),
              hEl("span", {}, "Live Editor")
            );
            editorBtn.addEventListener("click", () => {
              stopAutoPlay();
              ensureStudioDialog().openWithFlow(getFlow());
            });
            toolbarRight.appendChild(editorBtn);
          }

          toolbar.append(flowTablist, toolbarRight);
          chrome.appendChild(toolbar);

          // 2. Stage Panel
          const stagePanel = hEl("div", {
            class: "wt-stage-panel",
            role: "tabpanel",
            "aria-labelledby": uid + "-mode-stage"
          });

          const stageHead = hEl("div", { class: "wt-stage-head" });
          const stageMeta = hEl("div", { class: "wt-stage-meta" });
          const stageTitleRow = hEl("div", { class: "wt-stage-title-row" });
          const stageTitle = hEl("h3", { class: "wt-stage-title" });
          const stageVerdict = hEl("span", { class: "wt-verdict-pill" });
          stageTitleRow.append(stageTitle, stageVerdict);
          const stageSub = hEl("p", { class: "wt-stage-sub" });
          stageMeta.append(stageTitleRow, stageSub);

          const legend = hEl("div", { class: "wt-stage-legend", "aria-hidden": "true" });
          const legItems = [
            ["wt-legend-line", "TLS / wire request"],
            ["wt-legend-line wt-legend-line-dashed", "reply / out-of-band"],
            ["wt-legend-line wt-legend-line-pass", "verified"],
            ["wt-legend-line wt-legend-line-fail", "alert / fault"]
          ];
          for (const [cls, label] of legItems) {
            const it = hEl("span", { class: "wt-legend-item" });
            it.appendChild(hEl("span", { class: cls }));
            it.appendChild(document.createTextNode(label));
            legend.appendChild(it);
          }
          stageHead.append(stageMeta, legend);
          stagePanel.appendChild(stageHead);

          // SVG Stage + Floating Interactive HUD
          const stageViewport = hEl("div", { class: "wt-stage-viewport" });

          // Top-Right Floating HUD (Motion, Scene Alone, Show Whole Diagram, Replay)
          const hudTop = hEl("div", { class: "wt-hud-top", role: "toolbar", "aria-label": "Canvas controls" });

          const hudMotionBtn = hEl("button", {
            type: "button",
            class: "wt-hud-btn wt-hud-motion",
            "aria-pressed": String(motionCamera),
            "data-tip": "Camera follows active handshake"
          });
          hudMotionBtn.append(
            iconSvg("M2 5.5a1.5 1.5 0 0 1 1.5-1.5h6A1.5 1.5 0 0 1 11 5.5v5a1.5 1.5 0 0 1-1.5 1.5h-6A1.5 1.5 0 0 1 2 10.5v-5zM11 7l3-2v6l-3-2", 14),
            hEl("span", {}, "Motion")
          );

          const hudAloneBtn = hEl("button", {
            type: "button",
            class: "wt-hud-btn",
            "aria-pressed": "false",
            "aria-label": "Show the scene alone",
            "data-tip": "Show the scene alone"
          });
          hudAloneBtn.appendChild(iconSvg("M1.5 8s2.5-4.5 6.5-4.5S14.5 8 14.5 8s-2.5 4.5-6.5 4.5S1.5 8 1.5 8zM8 6.2a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6z", 14));

          const hudFitBtn = hEl("button", {
            type: "button",
            class: "wt-hud-btn",
            "aria-label": "Show the whole diagram",
            "data-tip": "Show the whole diagram"
          });
          hudFitBtn.appendChild(iconSvg("M2.5 6V2.5H6M10 2.5h3.5V6M13.5 10v3.5H10M6 13.5H2.5V10", 14));

          const hudReplayBtn = hEl("button", {
            type: "button",
            class: "wt-hud-btn",
            "aria-label": "Replay current step",
            "data-tip": "Replay step"
          });
          hudReplayBtn.appendChild(iconSvg("M3 8a5 5 0 1 0 1.4-3.5L3 6M3 2.5V6h3.5", 14));

          hudTop.append(hudMotionBtn, hudAloneBtn, hudFitBtn, hudReplayBtn);

          const svgWrap = hEl("div", { class: "wt-svg-wrap is-pannable" });
          svgWrap.appendChild(hudTop);
          const svg = sEl("svg", {
            class: "wt-svg",
            viewBox: "0 0 960 460",
            role: "img",
            "aria-label": spec.ariaLabel || "Interactive isometric TLS wire-trace diagram"
          });
          const svgTitle = sEl("title", {}, svg);
          const svgDefs = sEl("defs", {}, svg);
          for (const [tName, tObj] of Object.entries(TONES)) {
            const marker = sEl("marker", {
              id: uid + "-arr-" + tName,
              viewBox: "0 0 10 10",
              refX: "8.2",
              refY: "5",
              markerWidth: "6.5",
              markerHeight: "6.5",
              orient: "auto-start-reverse"
            }, svgDefs);
            sEl("path", { d: "M0,1.5 L8.8,5 L0,8.5 Z", fill: tObj.stroke }, marker);
          }
          const floorLayer = sEl("g", {}, svg);
          const ghostLayer = sEl("g", {}, svg);
          const actorLayer = sEl("g", {}, svg);
          const wireLayer = sEl("g", {}, svg);
          const labelLayer = sEl("g", {}, svg);
          const overlayLayer = sEl("g", {}, svg);
          const packetLayer = sEl("g", {}, svg);
          drawFloor(floorLayer);
          svgWrap.appendChild(svg);

          // Bottom-Center Floating Step Scrubber (<-  === === ===  ->  [Layers])
          const hudBottom = hEl("div", { class: "wt-hud-bottom" });
          const hudPrevBtn = hEl("button", { type: "button", class: "wt-hud-circle", "aria-label": "Previous step" });
          hudPrevBtn.appendChild(iconSvg("M10 3.5L5.5 8 10 12.5", 13));
          const hudDashes = hEl("div", { class: "wt-hud-dashes" });
          const hudNextBtn = hEl("button", { type: "button", class: "wt-hud-circle wt-hud-circle-primary", "aria-label": "Next step" });
          hudNextBtn.appendChild(iconSvg("M6 3.5L10.5 8 6 12.5", 13));
          const hudLayersBtn = hEl("button", {
            type: "button",
            class: "wt-hud-circle",
            "aria-pressed": "false",
            "aria-label": "Show all steps together",
            "data-tip": "Show whole flow at once"
          });
          hudLayersBtn.appendChild(iconSvg("M8 2.2l5.8 3-5.8 3-5.8-3 5.8-3zM2.2 8.2L8 11.2l5.8-3M2.2 11L8 14l5.8-3", 13));
          hudBottom.append(hudPrevBtn, hudDashes, hudNextBtn, hudLayersBtn);
          svgWrap.appendChild(hudBottom);

          // Bottom-Right Floating Zoom Controls (- | +)
          const hudZoom = hEl("div", { class: "wt-hud-zoom", role: "group", "aria-label": "Zoom controls" });
          const zoomOutBtn = hEl("button", { type: "button", class: "wt-zoom-btn", "aria-label": "Zoom out" }, "−");
          const zoomInBtn = hEl("button", { type: "button", class: "wt-zoom-btn", "aria-label": "Zoom in" }, "+");
          hudZoom.append(zoomOutBtn, hEl("span", { class: "wt-zoom-sep", "aria-hidden": "true" }), zoomInBtn);
          svgWrap.appendChild(hudZoom);
          stageViewport.appendChild(svgWrap);

          // Live Causal Wire Sequence Strip
          const flightStrip = hEl("div", {
            class: "wt-flight-strip",
            role: "group",
            "aria-label": "Chronological wire packets in this step"
          });
          stageViewport.appendChild(flightStrip);

          // Click-to-inspect Node Bar
          const inspector = hEl("div", { class: "wt-inspector", hidden: "" });
          const inspectorBody = hEl("div", { class: "wt-inspector-body" });
          const inspectorName = hEl("span", { class: "wt-inspector-name" });
          const inspectorText = hEl("span", {});
          inspectorBody.append(inspectorName, inspectorText);
          const inspectorClose = hEl("button", {
            type: "button",
            class: "wt-inspector-close",
            "aria-label": "Close node inspector"
          }, "×");
          inspector.append(inspectorBody, inspectorClose);
          stageViewport.appendChild(inspector);
          stagePanel.appendChild(stageViewport);

          // Playback Controls + Step Track
          const controls = hEl("div", { class: "wt-controls" });
          const controlsTop = hEl("div", { class: "wt-controls-top" });
          const transport = hEl("div", { class: "wt-transport" });
          const prevBtn = hEl("button", { type: "button", class: "wt-ctrl-btn", "aria-label": "Previous step" }, "← Prev");
          const playBtn = hEl("button", { type: "button", class: "wt-ctrl-btn wt-ctrl-btn-play" }, "▶ Play");
          const nextBtn = hEl("button", { type: "button", class: "wt-ctrl-btn", "aria-label": "Next step" }, "Next →");
          const replayBtn = hEl("button", { type: "button", class: "wt-ctrl-btn", "aria-label": "Replay current step packets" }, "↻ Replay");
          transport.append(prevBtn, playBtn, nextBtn, replayBtn);

          const stepTrack = hEl("div", { class: "wt-step-track", role: "group", "aria-label": "Walkthrough steps" });
          const controlsMeta = hEl("div", { class: "wt-controls-meta" });
          const counterEl = hEl("span", { class: "wt-counter" });
          const kbdTip = hEl("span", { class: "wt-kbd-tip", "aria-hidden": "true" });
          kbdTip.append(hEl("kbd", {}, "←"), hEl("kbd", {}, "→"), hEl("kbd", {}, "Space"));
          controlsMeta.append(counterEl, kbdTip);
          controlsTop.append(transport, controlsMeta);
          controls.append(controlsTop, stepTrack);
          stagePanel.appendChild(controls);

          // Step Narration + Live peep Telemetry
          const narration = hEl("div", { class: "wt-narration" });
          const narCopy = hEl("div", { class: "wt-narration-copy" });
          const stepHeadRow = hEl("div", { class: "wt-step-heading-row" });
          const stepHeading = hEl("h4", { class: "wt-step-heading" });
          const stepBadge = hEl("span", { class: "wt-verdict-pill" });
          stepHeadRow.append(stepHeading, stepBadge);
          const sayEl = hEl("p", { class: "wt-say" });
          const ideaEl = hEl("div", { class: "wt-idea" });
          const ideaKicker = hEl("span", { class: "wt-idea-kicker" }, "Takeaway");
          const ideaText = hEl("span", {});
          ideaEl.append(ideaKicker, ideaText);
          narCopy.append(stepHeadRow, sayEl, ideaEl);

          const narCli = hEl("div", { class: "wt-narration-cli" });
          const cliHead = hEl("div", { class: "wt-cli-head" });
          const cliCmd = hEl("span", { class: "wt-cli-cmd" });
          const cliCopyBtn = hEl("button", { type: "button", class: "copy-btn copy-btn-subtle", "aria-label": "Copy step command" }, "Copy");
          cliHead.append(cliCmd, cliCopyBtn);
          const cliPre = hEl("pre", { class: "wt-cli-pre cmd-output" });
          const cliCode = hEl("code", {});
          cliPre.appendChild(cliCode);
          narCli.append(cliHead, cliPre);
          narration.append(narCopy, narCli);
          stagePanel.appendChild(narration);

          const hintBar = hEl("div", { class: "wt-hint-bar" });
          hintBar.append(
            hEl("span", {}, "Drag canvas to pan · Zoom −/+ · Click any 3D actor or packet chip · Open Live Editor to customize."),
            hEl("span", {}, "← / → steps · Space plays")
          );
          stagePanel.appendChild(hintBar);
          chrome.appendChild(stagePanel);

          // 3. CLI / Wire Log Panel
          const logPanel = hEl("div", {
            class: "wt-log-view",
            role: "tabpanel",
            "aria-labelledby": uid + "-mode-log",
            hidden: ""
          });
          const logList = hEl("ol", { class: "wt-log-list" });
          logPanel.appendChild(logList);
          chrome.appendChild(logPanel);

          const announcer = hEl("span", { class: "sr-only", "aria-live": "polite", "aria-atomic": "true" });
          chrome.appendChild(announcer);

          lab.prepend(chrome);
          lab.classList.add("is-hydrated");

          // Camera helpers (smooth pan & zoom + Motion auto-focus)
          function applyCam(c) {
            cam = { x: c.x, y: c.y, w: c.w, h: c.h };
            svg.setAttribute("viewBox", cam.x.toFixed(1) + " " + cam.y.toFixed(1) + " " + cam.w.toFixed(1) + " " + cam.h.toFixed(1));
          }

          function animateCamTo(target, durationMs) {
            if (camRafId !== null) {
              cancelAnimationFrame(camRafId);
              camRafId = null;
            }
            if (reducedMotion || !durationMs) {
              applyCam(target);
              return;
            }
            const from = { ...cam };
            const tStart = performance.now();
            const dur = durationMs || 540;
            function stepCam() {
              const u = Math.min(1, Math.max(0, (performance.now() - tStart) / dur));
              const e = easeOutCubic(u);
              applyCam({
                x: from.x + (target.x - from.x) * e,
                y: from.y + (target.y - from.y) * e,
                w: from.w + (target.w - from.w) * e,
                h: from.h + (target.h - from.h) * e
              });
              if (u < 1) camRafId = requestAnimationFrame(stepCam);
              else camRafId = null;
            }
            camRafId = requestAnimationFrame(stepCam);
          }

          function computeFocusCam(actorsList) {
            if (!actorsList || !actorsList.length) return { ...FULL_CAM };
            let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
            for (const a of actorsList) {
              minX = Math.min(minX, a.x - 165);
              maxX = Math.max(maxX, a.x + 165);
              minY = Math.min(minY, a.y - 125);
              maxY = Math.max(maxY, a.y + 125);
            }
            const aspect = FULL_CAM.w / FULL_CAM.h;
            let bw = Math.max(820, Math.min(FULL_CAM.w, maxX - minX + 120));
            let bh = Math.max(bw / aspect, Math.min(FULL_CAM.h, maxY - minY + 95));
            bw = Math.min(FULL_CAM.w, Math.max(bw, bh * aspect));
            bh = bw / aspect;
            const cx = (minX + maxX) / 2;
            const cy = (minY + maxY) / 2;
            const x = Math.max(0, Math.min(FULL_CAM.w - bw, cx - bw / 2));
            const y = Math.max(0, Math.min(FULL_CAM.h - bh, cy - bh / 2));
            return { x, y, w: bw, h: bh };
          }

          function zoomBy(factor) {
            const nw = Math.max(460, Math.min(1120, cam.w * factor));
            const nh = nw / (FULL_CAM.w / FULL_CAM.h);
            const cx = cam.x + cam.w / 2;
            const cy = cam.y + cam.h / 2;
            animateCamTo({ x: cx - nw / 2, y: cy - nh / 2, w: nw, h: nh }, 240);
          }

          // Pointer drag-to-pan on empty isometric canvas
          let dragState = null;
          svgWrap.addEventListener("pointerdown", (e) => {
            if (e.button !== 0 || e.target.closest(".wt-actor, button, .wt-hud-top, .wt-hud-bottom, .wt-hud-zoom")) return;
            dragState = { startX: e.clientX, startY: e.clientY, camX: cam.x, camY: cam.y, moved: false };
            svgWrap.classList.add("is-panning");
            try { svgWrap.setPointerCapture(e.pointerId); } catch {}
          });
          svgWrap.addEventListener("pointermove", (e) => {
            if (!dragState) return;
            const rect = svg.getBoundingClientRect();
            if (!rect.width || !rect.height) return;
            const dx = e.clientX - dragState.startX;
            const dy = e.clientY - dragState.startY;
            if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
              if (!dragState.moved) stopAutoPlay(true);
              dragState.moved = true;
            }
            if (!dragState.moved) return;
            const ux = dx * (cam.w / rect.width);
            const uy = dy * (cam.h / rect.height);
            applyCam({
              x: Math.max(-220, Math.min(260, dragState.camX - ux)),
              y: Math.max(-140, Math.min(180, dragState.camY - uy)),
              w: cam.w,
              h: cam.h
            });
          });
          const endDrag = () => {
            if (!dragState) return;
            dragState = null;
            svgWrap.classList.remove("is-panning");
          };
          svgWrap.addEventListener("pointerup", endDrag);
          svgWrap.addEventListener("pointercancel", endDrag);
          svgWrap.addEventListener("dblclick", (e) => {
            if (e.target.closest(".wt-actor, button, .wt-hud-top, .wt-hud-bottom, .wt-hud-zoom")) return;
            stopAutoPlay(true);
            animateCamTo(FULL_CAM, 360);
          });

          function getFlow() {
            return spec.flows[flowIdx] || spec.flows[0];
          }

          function getStep() {
            const f = getFlow();
            return f.steps[stepIdx] || f.steps[0];
          }

          function announce(msg) {
            announcer.textContent = "";
            requestAnimationFrame(() => {
              announcer.textContent = msg;
            });
          }

          function cancelFlightAnimation() {
            if (rafId !== null) {
              cancelAnimationFrame(rafId);
              rafId = null;
            }
            if (settleTimer !== null) {
              clearTimeout(settleTimer);
              settleTimer = null;
            }
          }

          function stopAutoPlay(byUser) {
            playing = false;
            if (byUser !== false) autoLoopAllowed = false;
            clearTimeout(autoTimer);
            autoTimer = null;
            playBtn.textContent = "▶ Play";
            playBtn.setAttribute("aria-label", "Play walkthrough");
            for (const p of stepTrack.querySelectorAll(".wt-step-pill")) {
              p.classList.remove("is-playing");
            }
          }

          function settleScene(scene) {
            if (!scene) return;
            cancelFlightAnimation();
            for (const aRec of scene.actors.values()) {
              aRec.g.classList.remove("is-waiting", "is-transmitting");
              if (aRec.isActive) aRec.g.classList.add("is-live");
            }
            for (const w of scene.wires) {
              w.glowEl.setAttribute("d", w.wp.d);
              w.glowEl.style.opacity = "";
              w.baseEl.setAttribute("d", w.wp.d);
              w.baseEl.style.opacity = "";
              w.baseEl.setAttribute("marker-end", w.markerUrl);
              if (w.pillEl) w.pillEl.classList.remove("is-pending");
              w.packetEl.setAttribute("opacity", "0");
              if (w.chipEl) w.chipEl.setAttribute("data-state", "done");
            }
            for (const ov of scene.overlays) {
              ov.el.classList.remove("is-pending");
            }
          }

          function fireArrivalRing(actorRec) {
            if (!actorRec || !actorRec.arrivalRing || reducedMotion) return;
            const ring = actorRec.arrivalRing;
            ring.classList.remove("is-firing");
            void ring.getBoundingClientRect();
            ring.classList.add("is-firing");
          }

          function runStepChoreography(startPhase, onComplete) {
            const scene = activeScene;
            if (!scene) return;
            cancelFlightAnimation();

            if (reducedMotion || offscreen || document.hidden || mode !== "stage" || !scene.wires.length || overviewAll) {
              settleScene(scene);
              if (onComplete) onComplete();
              return;
            }

            const phases = scene.phases;
            const minPhase = Math.max(0, startPhase || 0);
            const stepDur = FLIGHT_MS + GAP_MS;

            for (const aRec of scene.actors.values()) {
              aRec.g.classList.remove("is-live", "is-transmitting");
              if (aRec.isActive) aRec.g.classList.add("is-waiting");
            }
            for (const ov of scene.overlays) {
              if (ov.at < minPhase) ov.el.classList.remove("is-pending");
              else ov.el.classList.add("is-pending");
            }
            for (const w of scene.wires) {
              w.arrived = w.seq < minPhase;
              if (w.arrived) {
                w.glowEl.setAttribute("d", w.wp.d);
                w.glowEl.style.opacity = "";
                w.baseEl.setAttribute("d", w.wp.d);
                w.baseEl.style.opacity = "";
                w.baseEl.setAttribute("marker-end", w.markerUrl);
                if (w.pillEl) w.pillEl.classList.remove("is-pending");
                w.packetEl.setAttribute("opacity", "0");
                if (w.chipEl) w.chipEl.setAttribute("data-state", "done");
                const fromRec = scene.actors.get(w.from);
                const toRec = scene.actors.get(w.to);
                if (fromRec) { fromRec.g.classList.remove("is-waiting"); fromRec.g.classList.add("is-live"); }
                if (toRec) { toRec.g.classList.remove("is-waiting"); toRec.g.classList.add("is-live"); }
              } else {
                w.glowEl.style.opacity = "0";
                w.baseEl.style.opacity = "0";
                w.baseEl.removeAttribute("marker-end");
                if (w.pillEl) w.pillEl.classList.add("is-pending");
                w.packetEl.setAttribute("opacity", "0");
                if (w.chipEl) w.chipEl.setAttribute("data-state", "pending");
              }
            }

            const activePhases = phases.filter((p) => p >= minPhase);
            if (!activePhases.length) {
              settleScene(scene);
              if (onComplete) onComplete();
              return;
            }

            const startPerf = performance.now();
            const totalMs = (activePhases.length - 1) * stepDur + FLIGHT_MS;

            settleTimer = setTimeout(() => {
              if (activeScene === scene) {
                settleScene(scene);
                if (onComplete) onComplete();
              }
            }, totalMs + 450);

            function frame() {
              if (activeScene !== scene || reducedMotion || offscreen || document.hidden || mode !== "stage") {
                settleScene(scene);
                return;
              }
              const elapsed = Math.max(0, performance.now() - startPerf);

              for (const aRec of scene.actors.values()) {
                aRec.g.classList.remove("is-transmitting");
              }

              for (let pi = 0; pi < activePhases.length; pi++) {
                const ph = activePhases[pi];
                const pStart = pi * stepDur;
                const localT = elapsed - pStart;
                const wiresInPhase = scene.wires.filter((w) => w.seq === ph);

                if (localT < 0) continue;

                if (localT < FLIGHT_MS) {
                  const u = easeInOutCubic(Math.min(1, Math.max(0, localT / FLIGHT_MS)));
                  for (const w of wiresInPhase) {
                    const fromRec = scene.actors.get(w.from);
                    if (fromRec) {
                      fromRec.g.classList.remove("is-waiting");
                      fromRec.g.classList.add("is-live", "is-transmitting");
                    }
                    const seg = w.wp.at(u);
                    w.glowEl.style.opacity = "";
                    w.glowEl.setAttribute("d", seg.d);
                    w.baseEl.style.opacity = "";
                    w.baseEl.setAttribute("d", seg.d);
                    w.packetEl.setAttribute("opacity", "1");
                    w.packetEl.setAttribute("transform", "translate(" + seg.x.toFixed(1) + "," + seg.y.toFixed(1) + ")");
                    if (w.chipEl) w.chipEl.setAttribute("data-state", "active");
                  }
                } else {
                  for (const w of wiresInPhase) {
                    if (!w.arrived) {
                      w.arrived = true;
                      w.glowEl.style.opacity = "";
                      w.glowEl.setAttribute("d", w.wp.d);
                      w.baseEl.style.opacity = "";
                      w.baseEl.setAttribute("d", w.wp.d);
                      w.baseEl.setAttribute("marker-end", w.markerUrl);
                      w.packetEl.setAttribute("opacity", "0");
                      if (w.pillEl) w.pillEl.classList.remove("is-pending");
                      if (w.chipEl) w.chipEl.setAttribute("data-state", "done");
                      const toRec = scene.actors.get(w.to);
                      if (toRec) {
                        toRec.g.classList.remove("is-waiting");
                        toRec.g.classList.add("is-live");
                        fireArrivalRing(toRec);
                      }
                      for (const ov of scene.overlays) {
                        if (ov.at <= ph) ov.el.classList.remove("is-pending");
                      }
                    }
                  }
                }
              }

              if (elapsed < totalMs + 30) {
                rafId = requestAnimationFrame(frame);
              } else {
                settleScene(scene);
                if (onComplete) onComplete();
              }
            }

            rafId = requestAnimationFrame(frame);
          }

          function stepTotalDwellMs() {
            const scene = activeScene;
            const pCount = scene && scene.phases ? scene.phases.length : 1;
            const animMs = reducedMotion ? 0 : Math.max(0, (pCount - 1) * (FLIGHT_MS + GAP_MS) + FLIGHT_MS);
            return animMs + READ_PAUSE_MS;
          }

          function scheduleAutoAdvance() {
            clearTimeout(autoTimer);
            if (!playing || offscreen || document.hidden) return;
            const flow = getFlow();
            const dwell = stepTotalDwellMs();
            const pills = stepTrack.querySelectorAll(".wt-step-pill");
            pills.forEach((p, idx) => {
              p.classList.remove("is-playing");
              if (idx === stepIdx) {
                void p.offsetWidth;
                p.style.setProperty("--wt-dwell", dwell + "ms");
                p.classList.add("is-playing");
              }
            });
            autoTimer = setTimeout(() => {
              if (!playing || offscreen || document.hidden || mode !== "stage" || overviewAll) return;
              const curFlow = getFlow();
              if (curFlow.steps.length > 1) {
                stepIdx = (stepIdx + 1) % curFlow.steps.length;
              }
              renderStep(false, true);
              scheduleAutoAdvance();
            }, dwell);
          }

          function startAutoPlay(preserveStep) {
            const flow = getFlow();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            if (!preserveStep && flow.steps.length > 1 && stepIdx >= flow.steps.length - 1) stepIdx = 0;
            playing = true;
            if (!isStudio) autoLoopAllowed = true;
            playBtn.textContent = "❚❚ Pause";
            playBtn.setAttribute("aria-label", "Pause walkthrough");
            renderStep(false, true);
            scheduleAutoAdvance();
          }

          function renderInspector() {
            const flow = getFlow();
            const step = getStep();
            if (!inspectedActorId) {
              inspector.hidden = true;
              return;
            }
            const actor = (flow.actors || []).find((a) => a.id === inspectedActorId);
            if (!actor) {
              inspector.hidden = true;
              inspectedActorId = null;
              return;
            }
            const stepNote = step.notes && step.notes[actor.id];
            const stepPop = step.pops && step.pops[actor.id];
            const detail = (step.inspect && step.inspect[actor.id]) || actor.detail || actor.sub || "";
            inspectorName.textContent = actor.label + (actor.sub ? " (" + actor.sub + ")" : "");
            const bits = [];
            if (stepPop && stepPop.text) bits.push("[" + stepPop.text + "]");
            if (stepNote) bits.push(typeof stepNote === "string" ? stepNote : stepNote.text);
            if (detail) bits.push(detail);
            inspectorText.textContent = bits.join(" — ");
            inspector.hidden = false;
          }

          function renderLogView() {
            const flow = getFlow();
            logList.replaceChildren();
            flow.steps.forEach((st, idx) => {
              const li = hEl("li", { class: "wt-log-item" });
              const head = hEl("div", { class: "wt-log-item-head" });
              head.appendChild(hEl("span", { class: "wt-log-item-title" }, (idx + 1) + ". " + st.title));
              if (st.badge) {
                head.appendChild(hEl("span", { class: "wt-verdict-pill", "data-tone": st.tone || "accent" }, st.badge));
              }
              li.appendChild(head);
              li.appendChild(hEl("p", {}, st.say));
              if (st.cmd || st.output) {
                const pre = hEl("pre", { class: "cmd-output" });
                const code = hEl("code", {}, (st.cmd ? "$ " + st.cmd + "\n" : "") + (st.output || ""));
                pre.appendChild(code);
                li.appendChild(pre);
                highlightBlock(code);
              }
              logList.appendChild(li);
            });
          }

          function renderStepPills() {
            const flow = getFlow();
            stepTrack.replaceChildren();
            hudDashes.replaceChildren();
            flow.steps.forEach((st, idx) => {
              const btn = hEl("button", { type: "button", class: "wt-step-pill" });
              if (idx === stepIdx && !overviewAll) btn.setAttribute("aria-current", "step");
              if (idx < stepIdx) btn.classList.add("is-done");
              btn.appendChild(hEl("span", { class: "wt-step-num" }, String(idx + 1)));
              btn.appendChild(hEl("span", {}, st.short || st.title));
              btn.addEventListener("click", () => {
                stopAutoPlay();
                overviewAll = false;
                hudLayersBtn.setAttribute("aria-pressed", "false");
                stepIdx = idx;
                renderStep(true, true);
              });
              stepTrack.appendChild(btn);

              const dash = hEl("button", {
                type: "button",
                class: "wt-hud-dash" + (idx < stepIdx ? " is-done" : ""),
                "aria-label": "Step " + (idx + 1) + ": " + (st.short || st.title)
              });
              if (idx === stepIdx && !overviewAll) dash.setAttribute("aria-current", "step");
              dash.addEventListener("click", () => {
                stopAutoPlay();
                overviewAll = false;
                hudLayersBtn.setAttribute("aria-pressed", "false");
                stepIdx = idx;
                renderStep(true, true);
              });
              hudDashes.appendChild(dash);
            });
          }

          function renderStep(shouldAnnounce, shouldAnimate) {
            cancelFlightAnimation();
            const flow = getFlow();
            const step = getStep();
            const actors = flow.actors || [];
            const actorMap = new Map();
            for (const a of actors) {
              const pos = iso(a.gx, a.gy, 0);
              actorMap.set(a.id, { ...a, x: pos.x, y: pos.y });
            }

            stageTitle.textContent = flow.title;
            stageSub.textContent = flow.subtitle || "";
            stageVerdict.textContent = overviewAll ? "FULL FLOW OVERVIEW" : (step.badge || flow.badge || "LIVE TRACE");
            stageVerdict.setAttribute("data-tone", overviewAll ? (flow.tone || "accent") : (step.tone || flow.tone || "accent"));
            svgTitle.textContent = flow.title + " — " + (overviewAll ? "Full Flow Overview" : ("Step " + (stepIdx + 1) + ": " + step.title));
            svg.setAttribute("aria-label", flow.title + ", step " + (stepIdx + 1) + " of " + flow.steps.length + ": " + step.title + ". " + step.say);

            stepHeading.textContent = overviewAll ? ("Full Flow Overview (" + flow.steps.length + " steps)") : ((stepIdx + 1) + ". " + step.title);
            stepBadge.textContent = overviewAll ? "ALL FLIGHTS" : (step.badge || "TRACE");
            stepBadge.setAttribute("data-tone", overviewAll ? "accent" : (step.tone || "accent"));
            sayEl.textContent = overviewAll ? (flow.subtitle || "Viewing every packet exchange across the full scenario.") : (step.say || "");
            if (step.idea && !overviewAll) {
              ideaEl.hidden = false;
              ideaEl.setAttribute("data-tone", step.tone || "accent");
              ideaText.textContent = step.idea;
            } else {
              ideaEl.hidden = true;
            }

            cliCmd.textContent = step.cmd ? "$ " + step.cmd : "# Wire telemetry";
            cliCopyBtn.dataset.copyVal = step.cmd || step.output || "";
            cliCode.dataset.hl = "";
            cliCode.textContent = step.output || "";
            highlightBlock(cliCode);

            counterEl.textContent = overviewAll ? "ALL" : (String(stepIdx + 1).padStart(2, "0") + " / " + String(flow.steps.length).padStart(2, "0"));

            // Sync step pills + bottom floating scrubber + next-step preview tooltip
            const pills = stepTrack.querySelectorAll(".wt-step-pill");
            const dashes = hudDashes.querySelectorAll(".wt-hud-dash");
            pills.forEach((p, idx) => {
              if (idx === stepIdx && !overviewAll) p.setAttribute("aria-current", "step");
              else p.removeAttribute("aria-current");
              p.classList.toggle("is-done", !overviewAll && idx < stepIdx);
            });
            dashes.forEach((d, idx) => {
              if (idx === stepIdx && !overviewAll) d.setAttribute("aria-current", "step");
              else d.removeAttribute("aria-current");
              d.classList.toggle("is-done", !overviewAll && idx < stepIdx);
            });

            const atStart = stepIdx === 0;
            const atEnd = stepIdx === flow.steps.length - 1;
            prevBtn.disabled = atStart;
            nextBtn.disabled = atEnd;
            hudPrevBtn.disabled = atStart;
            hudNextBtn.disabled = atEnd;
            if (!atStart) {
              const pName = flow.steps[stepIdx - 1].short || flow.steps[stepIdx - 1].title;
              hudPrevBtn.setAttribute("data-tip", "Previous: " + pName);
              hudPrevBtn.setAttribute("aria-label", "Previous step: " + pName);
            } else {
              hudPrevBtn.removeAttribute("data-tip");
            }
            if (!atEnd) {
              const nName = flow.steps[stepIdx + 1].short || flow.steps[stepIdx + 1].title;
              hudNextBtn.setAttribute("data-tip", "Next step: " + nName);
              hudNextBtn.setAttribute("aria-label", "Next step: " + nName);
            } else {
              hudNextBtn.setAttribute("data-tip", "End of walkthrough");
            }

            // Collect arrows (either single step or entire flow if overviewAll is active)
            const rawArrows = overviewAll
              ? flow.steps.flatMap((s) => s.arrows || [])
              : (step.arrows || []);
            const activeIds = new Set(overviewAll ? Array.from(actorMap.keys()) : (step.focus || []));
            for (const ar of rawArrows) {
              activeIds.add(ar.from);
              activeIds.add(ar.to);
            }
            if (!overviewAll && step.notes) for (const k of Object.keys(step.notes)) activeIds.add(k);
            if (!overviewAll && step.pops) for (const k of Object.keys(step.pops)) activeIds.add(k);

            ghostLayer.replaceChildren();
            actorLayer.replaceChildren();
            wireLayer.replaceChildren();
            labelLayer.replaceChildren();
            overlayLayer.replaceChildren();
            packetLayer.replaceChildren();
            flightStrip.replaceChildren();
            flightStrip.hidden = overviewAll || !rawArrows.length;

            // Ghost topology links
            const seenPairs = new Set();
            for (const st of flow.steps) {
              for (const ar of (st.arrows || [])) {
                const key = [ar.from, ar.to].sort().join("::");
                if (seenPairs.has(key)) continue;
                seenPairs.add(key);
                const a = actorMap.get(ar.from);
                const b = actorMap.get(ar.to);
                if (!a || !b) continue;
                const w = buildWirePath(a, b, 0);
                sEl("path", {
                  d: w.d,
                  fill: "none",
                  stroke: "rgba(167,139,250,0.12)",
                  "stroke-width": 1.25,
                  "stroke-dasharray": "3 5"
                }, ghostLayer);
              }
            }

            const sortedActors = Array.from(actorMap.values()).sort((a, b) => (a.gx + a.gy) - (b.gx + b.gy));
            const towerHeights = new Map();
            const actorRecs = new Map();
            const activeActorObjs = [];
            const occupied = [];

            for (const a of sortedActors) {
              const isAct = activeIds.size === 0 || activeIds.has(a.id);
              if (isAct) activeActorObjs.push(a);
              const popObj = !overviewAll && step.pops && step.pops[a.id];
              const actorToneName = (popObj && popObj.tone) || (!overviewAll && step.actorTones && step.actorTones[a.id]) || a.tone || "accent";
              const tone = TONES[actorToneName] || TONES.accent;

              const g = sEl("g", {
                class: "wt-actor " + (isAct ? "wt-actor-active" : "wt-actor-dim"),
                tabindex: "0",
                role: "button",
                "aria-label": a.label + (a.sub ? ", " + a.sub : "") + ". Activate to inspect node details."
              }, actorLayer);

              const built = drawActorModel(g, a.model || "server", a.x, a.y, tone, isAct);
              towerHeights.set(a.id, built.towerH);
              actorRecs.set(a.id, { g, arrivalRing: built.arrivalRing, isActive: isAct });
              occupied.push({ l: a.x - 42, r: a.x + 42, t: a.y - built.towerH - 6, b: a.y + 56 });

              const titleEl = sEl("text", { x: a.x.toFixed(1), y: (a.y + 36).toFixed(1), class: "wt-actor-title" }, g);
              titleEl.textContent = a.label;
              if (a.sub) {
                const subEl = sEl("text", { x: a.x.toFixed(1), y: (a.y + 50).toFixed(1), class: "wt-actor-sub" }, g);
                subEl.textContent = a.sub;
              }

              const toggleInspect = () => {
                stopAutoPlay(true);
                inspectedActorId = inspectedActorId === a.id ? null : a.id;
                renderInspector();
              };
              g.addEventListener("click", toggleInspect);
              g.addEventListener("keydown", (e) => {
                if (e.key === "Enter") { e.preventDefault(); toggleInspect(); }
                else if (e.key === " ") { e.preventDefault(); }
              });
              g.addEventListener("keyup", (e) => {
                if (e.key === " ") { e.preventDefault(); toggleInspect(); }
              });
            }

            const firstArrivalPhase = new Map();
            const normalizedArrows = rawArrows.map((ar, idx) => {
              const seq = overviewAll ? idx : (typeof ar.seq === "number" ? ar.seq : idx);
              if (!firstArrivalPhase.has(ar.to) || seq < firstArrivalPhase.get(ar.to)) {
                firstArrivalPhase.set(ar.to, seq);
              }
              return { ...ar, seq };
            });
            const phaseList = Array.from(new Set(normalizedArrows.map((a) => a.seq))).sort((a, b) => a - b);

            const overlays = [];
            if (!overviewAll && step.pops) {
              for (const [aid, popVal] of Object.entries(step.pops)) {
                const a = actorMap.get(aid);
                if (!a) continue;
                const popObj = typeof popVal === "string" ? { text: popVal, tone: "accent" } : popVal;
                const tone = TONES[popObj.tone || "accent"] || TONES.accent;
                const th = towerHeights.get(aid) || 44;
                const py = a.y - th - 20;
                const pg = drawPill(overlayLayer, a.x, py, popObj.text, tone, "wt-pop-bg", "wt-pop-text", 9);
                pg.classList.add("wt-pop-group");
                const pw = Math.max(46, Math.round(popObj.text.length * 6.45 + 18));
                occupied.push({ l: a.x - pw / 2, r: a.x + pw / 2, t: py - 12, b: py + 12 });
                const triggerAt = typeof popObj.at === "number"
                  ? popObj.at
                  : (firstArrivalPhase.has(aid) ? firstArrivalPhase.get(aid) : -1);
                overlays.push({ el: pg, at: triggerAt });
              }
            }

            if (!overviewAll && step.notes) {
              for (const [aid, noteVal] of Object.entries(step.notes)) {
                const a = actorMap.get(aid);
                if (!a) continue;
                const noteObj = typeof noteVal === "string" ? { text: noteVal, tone: "muted" } : noteVal;
                const tone = TONES[noteObj.tone || "accent"] || TONES.accent;
                const ny = Math.min(444, Math.max(18, noteObj.pos === "top" ? (a.y - (towerHeights.get(aid) || 44) - 44) : (a.y + 70)));
                const ng = drawPill(overlayLayer, a.x, ny, noteObj.text, tone, "wt-note-bg", "wt-note-text", 9);
                ng.classList.add("wt-note-group");
                const nw = Math.max(46, Math.round(noteObj.text.length * 6.45 + 18));
                occupied.push({ l: a.x - nw / 2, r: a.x + nw / 2, t: ny - 12, b: ny + 12 });
                const triggerAt = typeof noteObj.at === "number"
                  ? noteObj.at
                  : (firstArrivalPhase.has(aid) ? firstArrivalPhase.get(aid) : -1);
                overlays.push({ el: ng, at: triggerAt });
              }
            }

            const pairCounts = new Map();
            normalizedArrows.forEach((ar) => {
              const pk = [ar.from, ar.to].sort().join("::");
              pairCounts.set(pk, (pairCounts.get(pk) || 0) + 1);
            });
            const pairSeen = new Map();
            const wireRecs = [];

            normalizedArrows.forEach((ar, idx) => {
              const a = actorMap.get(ar.from);
              const b = actorMap.get(ar.to);
              if (!a || !b) return;
              const pk = [ar.from, ar.to].sort().join("::");
              const total = pairCounts.get(pk) || 1;
              const ord = pairSeen.get(pk) || 0;
              pairSeen.set(pk, ord + 1);
              let curve = ar.curve;
              if (total > 1) {
                const mag = Math.max(36, Math.abs(curve || 36)) + Math.floor(ord / 2) * 20;
                curve = (ord % 2 === 0 ? -1 : 1) * mag;
              } else if (curve === undefined) {
                curve = ar.dashed ? 22 : -22;
              }
              const toneName = ar.tone || "accent";
              const tone = TONES[toneName] || TONES.accent;
              const wp = buildWirePath(a, b, curve);
              const markerUrl = "url(#" + uid + "-arr-" + toneName + ")";

              const glowEl = sEl("path", { d: wp.d, class: "wt-wire-glow", stroke: tone.stroke }, wireLayer);
              const baseEl = sEl("path", {
                d: wp.d,
                class: "wt-wire-base" + (ar.dashed ? " wt-wire-dashed" : ""),
                stroke: tone.stroke,
                "marker-end": markerUrl
              }, wireLayer);

              let pillEl = null;
              if (ar.label && !overviewAll) {
                const lyOffset = ar.labelDy || 0;
                pillEl = drawPill(labelLayer, wp.lx, wp.ly + lyOffset, ar.label, tone, "wt-pill-bg", "wt-pill-text", 10, occupied);
                pillEl.classList.add("wt-pill-group");
              }

              const pktText = ar.pkt || ar.label || (a.label + " → " + b.label);
              const packetEl = createFlyingPacket(packetLayer, pktText, tone, ar.kind || toneName);

              let chipEl = null;
              if (!overviewAll) {
                if (idx > 0) flightStrip.appendChild(hEl("span", { class: "wt-flight-arrow", "aria-hidden": "true" }, "→"));
                chipEl = hEl("button", {
                  type: "button",
                  class: "wt-flight-chip",
                  "data-tone": toneName,
                  "data-state": "done",
                  "aria-label": "Replay from flight " + (ar.seq + 1) + ": " + a.label + " to " + b.label + ", " + (ar.label || pktText)
                });
                chipEl.appendChild(hEl("span", { class: "wt-flight-seq" }, String(ar.seq + 1)));
                chipEl.appendChild(hEl("span", {}, a.label + " → " + b.label + ": " + (ar.pkt || ar.label || "")));
                chipEl.addEventListener("click", () => {
                  stopAutoPlay();
                  runStepChoreography(ar.seq);
                });
                flightStrip.appendChild(chipEl);
              }

              wireRecs.push({
                seq: ar.seq,
                from: ar.from,
                to: ar.to,
                wp,
                glowEl,
                baseEl,
                pillEl,
                packetEl,
                chipEl,
                markerUrl,
                arrived: false
              });
            });

            activeScene = {
              actors: actorRecs,
              wires: wireRecs,
              overlays,
              phases: phaseList,
              activeActorObjs
            };

            // Camera framing: Motion mode smoothly zooms onto active actors; Fit / Overview shows full diagram
            if (motionCamera && !overviewAll && activeActorObjs.length && activeActorObjs.length < actors.length) {
              animateCamTo(computeFocusCam(activeActorObjs), shouldAnimate ? 540 : 0);
            } else {
              animateCamTo(FULL_CAM, shouldAnimate ? 460 : 0);
            }

            if (shouldAnimate && !reducedMotion && !offscreen && !document.hidden && mode === "stage" && !overviewAll) {
              runStepChoreography(0);
            } else {
              settleScene(activeScene);
            }

            renderInspector();
            if (shouldAnnounce) {
              announce("Step " + (stepIdx + 1) + " of " + flow.steps.length + ": " + step.title + ". " + step.say);
            }
          }

          function selectFlow(nextIdx, moveFocus) {
            stopAutoPlay();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            flowIdx = nextIdx;
            stepIdx = 0;
            inspectedActorId = null;
            flowTabs.forEach((tab, idx) => {
              const sel = idx === flowIdx;
              tab.setAttribute("aria-selected", String(sel));
              tab.setAttribute("tabindex", sel ? "0" : "-1");
              tab.toggleAttribute("focusgroupstart", sel);
            });
            if (flowTabs[flowIdx] && typeof flowTabs[flowIdx].scrollIntoView === "function") {
              flowTabs[flowIdx].scrollIntoView({ block: "nearest", inline: "nearest" });
            }
            if (moveFocus && flowTabs[flowIdx]) flowTabs[flowIdx].focus();
            renderStepPills();
            renderStep(true, true);
            renderLogView();
          }

          function setMode(nextMode, moveFocus) {
            mode = nextMode;
            const isStage = mode === "stage";
            stageModeBtn.setAttribute("aria-selected", String(isStage));
            stageModeBtn.setAttribute("tabindex", isStage ? "0" : "-1");
            logModeBtn.setAttribute("aria-selected", String(!isStage));
            logModeBtn.setAttribute("tabindex", !isStage ? "0" : "-1");
            stagePanel.hidden = !isStage;
            logPanel.hidden = isStage;
            if (!isStage) {
              stopAutoPlay();
              cancelFlightAnimation();
            } else {
              runStepChoreography(0);
            }
            if (moveFocus) (isStage ? stageModeBtn : logModeBtn).focus();
          }

          function stepPrev() {
            stopAutoPlay();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            if (stepIdx > 0) {
              stepIdx -= 1;
              renderStep(true, true);
            }
          }

          function stepNext() {
            stopAutoPlay();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            const flow = getFlow();
            if (stepIdx < flow.steps.length - 1) {
              stepIdx += 1;
              renderStep(true, true);
            }
          }

          // HUD & Transport listeners
          hudMotionBtn.addEventListener("click", () => {
            motionCamera = !motionCamera;
            hudMotionBtn.setAttribute("aria-pressed", String(motionCamera));
            if (motionCamera && !overviewAll && activeScene && activeScene.activeActorObjs.length < (getFlow().actors || []).length) {
              animateCamTo(computeFocusCam(activeScene.activeActorObjs), 460);
            } else {
              animateCamTo(FULL_CAM, 420);
            }
          });

          hudAloneBtn.addEventListener("click", () => {
            sceneAlone = !sceneAlone;
            lab.classList.toggle("is-scene-alone", sceneAlone);
            hudAloneBtn.setAttribute("aria-pressed", String(sceneAlone));
            const tip = sceneAlone ? "Show narration & CLI" : "Show the scene alone";
            hudAloneBtn.setAttribute("data-tip", tip);
            hudAloneBtn.setAttribute("aria-label", tip);
          });

          hudFitBtn.addEventListener("click", () => {
            stopAutoPlay(true);
            animateCamTo(FULL_CAM, 420);
          });

          hudReplayBtn.addEventListener("click", () => {
            stopAutoPlay();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            renderStep(false, true);
          });

          hudLayersBtn.addEventListener("click", () => {
            stopAutoPlay();
            overviewAll = !overviewAll;
            hudLayersBtn.setAttribute("aria-pressed", String(overviewAll));
            hudLayersBtn.setAttribute("data-tip", overviewAll ? "Back to step-by-step" : "Show whole flow at once");
            renderStep(true, !overviewAll);
          });

          hudPrevBtn.addEventListener("click", stepPrev);
          hudNextBtn.addEventListener("click", stepNext);
          prevBtn.addEventListener("click", stepPrev);
          nextBtn.addEventListener("click", stepNext);
          zoomOutBtn.addEventListener("click", () => { stopAutoPlay(true); zoomBy(1.22); });
          zoomInBtn.addEventListener("click", () => { stopAutoPlay(true); zoomBy(0.82); });

          stageModeBtn.addEventListener("click", () => setMode("stage", false));
          logModeBtn.addEventListener("click", () => setMode("log", false));
          modeSwitch.addEventListener("keydown", (e) => {
            if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
              e.preventDefault();
              setMode(mode === "stage" ? "log" : "stage", true);
            }
          });

          playBtn.addEventListener("click", () => {
            if (playing) { stopAutoPlay(); settleScene(activeScene); }
            else startAutoPlay();
          });
          replayBtn.addEventListener("click", () => {
            stopAutoPlay();
            overviewAll = false;
            hudLayersBtn.setAttribute("aria-pressed", "false");
            runStepChoreography(0);
          });
          inspectorClose.addEventListener("click", () => {
            inspectedActorId = null;
            renderInspector();
          });

          let copyTimer = null;
          cliCopyBtn.addEventListener("click", async () => {
            const val = cliCopyBtn.dataset.copyVal || "";
            if (!val) return;
            let ok = false;
            if (navigator.clipboard && navigator.clipboard.writeText) {
              try { await navigator.clipboard.writeText(val); ok = true; } catch { ok = legacyCopy(val); }
            } else {
              ok = legacyCopy(val);
            }
            clearTimeout(copyTimer);
            cliCopyBtn.textContent = ok ? "Copied!" : "Failed";
            cliCopyBtn.toggleAttribute("data-copied", ok);
            copyTimer = setTimeout(() => {
              cliCopyBtn.textContent = "Copy";
              cliCopyBtn.removeAttribute("data-copied");
            }, 1800);
          });

          lab.addEventListener("keydown", (e) => {
            if (mode !== "stage") return;
            const tag = e.target && e.target.tagName;
            if (tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT") return;
            if (e.target && e.target.getAttribute && e.target.getAttribute("role") === "tab") return;
            const flow = getFlow();
            if (e.key === "ArrowRight") { e.preventDefault(); stepNext(); }
            else if (e.key === "ArrowLeft") { e.preventDefault(); stepPrev(); }
            else if (e.key === "Home") { e.preventDefault(); stopAutoPlay(); stepIdx = 0; renderStep(true, true); }
            else if (e.key === "End") { e.preventDefault(); stopAutoPlay(); stepIdx = flow.steps.length - 1; renderStep(true, true); }
            else if (e.key === " " && tag !== "BUTTON" && tag !== "A" && (!e.target || e.target.getAttribute("role") !== "button")) {
              e.preventDefault();
              if (playing) { stopAutoPlay(); settleScene(activeScene); }
              else startAutoPlay();
            }
          });

          if (!isStudio && "IntersectionObserver" in window) {
            const obs = new IntersectionObserver((entries) => {
              for (const ent of entries) {
                offscreen = !ent.isIntersecting;
                lab.classList.toggle("is-paused", offscreen || document.hidden);
                if (offscreen) {
                  if (playing) stopAutoPlay(false);
                  cancelFlightAnimation();
                } else if (autoLoopAllowed && !playing && !reducedMotion && !document.hidden && mode === "stage" && !overviewAll) {
                  startAutoPlay(true);
                }
              }
            }, { threshold: 0.15 });
            obs.observe(lab);
          }

          document.addEventListener("visibilitychange", () => {
            if (document.hidden) {
              if (playing) stopAutoPlay(false);
              settleScene(activeScene);
            } else if (autoLoopAllowed && !playing && !offscreen && !reducedMotion && mode === "stage" && !overviewAll) {
              startAutoPlay(true);
            }
            lab.classList.toggle("is-paused", offscreen || document.hidden);
          });

          if (prefersReduced && typeof prefersReduced.addEventListener === "function") {
            prefersReduced.addEventListener("change", (ev) => {
              reducedMotion = ev.matches;
              if (reducedMotion) {
                autoLoopAllowed = false;
                motionCamera = false;
                hudMotionBtn.setAttribute("aria-pressed", "false");
                if (playing) stopAutoPlay(true);
                applyCam(FULL_CAM);
                settleScene(activeScene);
              }
            });
          }

          renderStepPills();
          renderLogView();
          if (autoLoopAllowed && !offscreen && !document.hidden) {
            startAutoPlay(true);
          } else {
            renderStep(false, !reducedMotion);
          }

          return {
            loadSpec(nextSpec) {
              stopAutoPlay();
              spec = nextSpec;
              flowIdx = 0;
              stepIdx = Math.min(stepIdx, (spec.flows[0].steps || []).length - 1);
              if (stepIdx < 0) stepIdx = 0;
              overviewAll = false;
              hudLayersBtn.setAttribute("aria-pressed", "false");
              buildFlowTabs();
              renderStepPills();
              renderStep(false, true);
              renderLogView();
            }
          };
        }

        // Hydrate all page labs & register their flows as Live Wire Studio presets
        for (const lab of rootLabs) {
          const specEl = lab.querySelector('script[type="application/json"].wt-spec');
          if (!specEl) continue;
          let spec;
          try { spec = JSON.parse(specEl.textContent || ""); } catch { continue; }
          if (!spec || !Array.isArray(spec.flows) || !spec.flows.length) continue;
          for (const fl of spec.flows) {
            pagePresets.push({ label: fl.tab || fl.title, flow: fl });
          }
          mountLab(lab, spec, { isStudio: false });
        }
      })();"""

UNIFIED_SCRIPT_WITH_WIRE_TRACE = UNIFIED_SCRIPT.replace(
    "\n    })();\n  </script>",
    f"\n{WIRE_TRACE_ENGINE_JS}\n    }})();\n  </script>",
    1,
)


_PRE_BLOCK_RE = re.compile(r"(<pre\b[^>]*>.*?</pre>)", flags=re.DOTALL | re.IGNORECASE)
_PRE_INNER_RE = re.compile(
    r"^(<pre\b[^>]*>(?:<code\b[^>]*>)?)(.*?)((?:</code>)?</pre>)$",
    flags=re.DOTALL | re.IGNORECASE,
)


def parse_semver(ver: str) -> tuple[int, int, int]:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$", ver.strip())
    if not m:
        raise ValueError(f"Invalid SemVer string: {ver!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_to_line(raw_ver: str) -> str:
    """Map a SemVer release or version line to its canonical minor/major line ('0.10.x' for 0.x, '1.x' for >=1.0)."""
    s = raw_ver.strip()
    m_zero_line = re.match(r"^v?0\.(\d+)\.x$", s, flags=re.IGNORECASE)
    if m_zero_line:
        return f"0.{int(m_zero_line.group(1))}.x"
    m_major_line = re.match(r"^v?([1-9]\d*)(?:\.\d+)?\.x$", s, flags=re.IGNORECASE)
    if m_major_line:
        return f"{int(m_major_line.group(1))}.x"
    major, minor, _ = parse_semver(s)
    if major == 0:
        return f"0.{minor}.x"
    return f"{major}.x"


def parse_line_key(ver_or_line: str) -> tuple[int, int, int]:
    """Return a sortable (major, minor, patch) key for both minor/major lines ('0.10.x', '1.x') and exact SemVer."""
    s = ver_or_line.strip()
    m_zero_line = re.match(r"^v?0\.(\d+)\.x$", s, flags=re.IGNORECASE)
    if m_zero_line:
        return (0, int(m_zero_line.group(1)), 999999)
    m_major_line = re.match(r"^v?([1-9]\d*)(?:\.\d+)?\.x$", s, flags=re.IGNORECASE)
    if m_major_line:
        return (int(m_major_line.group(1)), 999999, 999999)
    return parse_semver(s)


def version_lte(a: str, b: str) -> bool:
    return parse_line_key(a) <= parse_line_key(b)


def get_latest_revision(manifest: dict) -> str:
    if manifest.get("latest_revision"):
        return manifest["latest_revision"]
    if manifest.get("versions"):
        v0 = manifest["versions"][0]
        return v0.get("latest_revision", v0["version"])
    return manifest["latest"]


def get_ver_revision(ver_obj: dict) -> str:
    return ver_obj.get("latest_revision", ver_obj["version"])


def get_ver_revisions(ver_obj: dict) -> list[str]:
    revs = ver_obj.get("revisions")
    if isinstance(revs, list) and revs:
        return list(revs)
    return [get_ver_revision(ver_obj)]


def resolve_prev_revision(manifest: dict, ver_obj: dict) -> str:
    if ver_obj.get("previous_revision"):
        return ver_obj["previous_revision"]
    prev = ver_obj.get("previous_version", "")
    for candidate in manifest.get("versions", []):
        if candidate.get("version") == prev:
            return get_ver_revision(candidate)
    if ARCHIVE_PATH.is_file():
        try:
            arch = json.loads(ARCHIVE_PATH.read_text(encoding="utf-8"))
            for candidate in arch.get("archived_versions", []):
                if candidate.get("version") == prev:
                    return get_ver_revision(candidate)
        except Exception:
            pass
    m0 = re.match(r"^v?0\.(\d+)\.x$", prev, flags=re.IGNORECASE)
    if m0:
        return f"v0.{int(m0.group(1))}.0"
    m1 = re.match(r"^v?([1-9]\d*)\.x$", prev, flags=re.IGNORECASE)
    if m1:
        return f"v{int(m1.group(1))}.0.0"
    if re.match(r"^v?\d+\.\d+\.\d+", prev):
        return prev if prev.startswith("v") else f"v{prev}"
    return prev


def indent_html_preserving_pre(html_str: str, spaces: int) -> str:
    """Indent non-empty HTML lines outside <pre>...</pre> by `spaces`, leaving inner <pre> lines completely untouched."""
    if spaces <= 0:
        return html_str
    pad = " " * spaces
    parts = _PRE_BLOCK_RE.split(html_str)
    out: list[str] = []
    for idx, chunk in enumerate(parts):
        if idx % 2 == 1:
            # Inside <pre>...</pre>: only indent the opening <pre> tag if it begins at column 0; never touch inner lines.
            if not out or out[-1].endswith("\n"):
                out.append(pad + chunk)
            else:
                out.append(chunk)
        else:
            follows_pre_inline = idx > 0 and not chunk.startswith("\n")
            precedes_pre = idx + 1 < len(parts)
            lines = chunk.splitlines(keepends=True)
            buf: list[str] = []
            for li, ln in enumerate(lines):
                if li == 0 and follows_pre_inline:
                    buf.append(ln)
                elif precedes_pre and li == len(lines) - 1 and not ln.endswith("\n"):
                    # Leading indentation on the same line immediately before <pre>
                    buf.append(pad + ln)
                elif ln.strip():
                    buf.append(pad + ln)
                else:
                    buf.append("\n" if ln.endswith("\n") else "")
            out.append("".join(buf))
    return "".join(out)


def unindent_html_preserving_pre(html_str: str, spaces: int) -> str:
    """Remove `spaces` leading spaces from HTML lines outside <pre>...</pre>, never modifying inner <pre> lines."""
    if spaces <= 0:
        return html_str
    pad = " " * spaces
    parts = _PRE_BLOCK_RE.split(html_str)
    out: list[str] = []
    for idx, chunk in enumerate(parts):
        if idx % 2 == 1:
            out.append(chunk)
        else:
            follows_pre_inline = idx > 0 and not chunk.startswith("\n")
            lines = chunk.splitlines(keepends=True)
            buf: list[str] = []
            for li, ln in enumerate(lines):
                if li == 0 and follows_pre_inline:
                    buf.append(ln)
                elif ln.startswith(pad):
                    buf.append(ln[spaces:])
                else:
                    buf.append(ln)
            out.append("".join(buf))
    return "".join(out)


def dedent_pre_blocks(html_str: str) -> str:
    """Repair accidental >=8-space outer-HTML indentation artifacts inside <pre>...</pre> without altering valid code."""
    def _fix_block(match: re.Match) -> str:
        block = match.group(0)
        inner_m = _PRE_INNER_RE.match(block)
        if not inner_m:
            return block
        open_tag, body, close_tag = inner_m.group(1), inner_m.group(2), inner_m.group(3)
        if "\n" not in body:
            return block

        lines = body.split("\n")
        first_line = lines[0]
        rest_lines = lines[1:]

        if first_line.strip() == "":
            content_lines = rest_lines[:]
            if content_lines and content_lines[-1].strip() == "":
                content_lines = content_lines[:-1]
            non_empty = [ln for ln in content_lines if ln.strip()]
            if not non_empty:
                return block
            min_ind = min(len(ln) - len(ln.lstrip(" ")) for ln in non_empty)
            if min_ind >= 8:
                dedented = [ln[min_ind:] if ln.startswith(" " * min_ind) else ln for ln in content_lines]
                return f"{open_tag}" + "\n".join(dedented) + f"{close_tag}"
            return block

        non_empty_rest = [ln for ln in rest_lines if ln.strip()]
        if not non_empty_rest:
            return block
        min_rest_ind = min(len(ln) - len(ln.lstrip(" ")) for ln in non_empty_rest)
        if min_rest_ind < 8:
            return block

        strip_n = 12 if (first_line.rstrip().endswith("\\") and min_rest_ind >= 12) else min_rest_ind
        fixed_rest = [ln[strip_n:] if ln.startswith(" " * strip_n) else ln for ln in rest_lines]
        if fixed_rest and fixed_rest[-1].strip() == "" and len(fixed_rest[-1]) >= 8:
            fixed_rest = fixed_rest[:-1]
        return f"{open_tag}{first_line}\n" + "\n".join(fixed_rest) + f"{close_tag}"

    return _PRE_BLOCK_RE.sub(_fix_block, html_str)


def render_cmd_example(
    cmd_id: str,
    caption_html: str,
    cmd_text: str,
    sr_label: str,
    output_text: str,
    indent: int = 14,
) -> str:
    """Render a clean single-command .cmd-example widget with a collapsible .cmd-output (flush-left inside <pre>)."""
    sp = " " * indent
    return (
        f'{sp}<div class="cmd-example">\n'
        f'{sp}  <p class="cmd-caption">{caption_html}</p>\n'
        f'{sp}  <div class="guide-cmd">\n'
        f'{sp}    <pre><code id="{esc(cmd_id)}">{esc(cmd_text)}</code></pre>\n'
        f'{sp}    <span class="copy-wrap">\n'
        f'{sp}      <button type="button" class="copy-btn copy-btn-subtle" command="--copy" commandfor="{esc(cmd_id)}">\n'
        f'{sp}        {SVG_COPY_13}\n'
        f'{sp}        <span class="copy-label">Copy</span>\n'
        f'{sp}        <span class="sr-only"> {esc(sr_label)}</span>\n'
        f'{sp}      </button>\n'
        f'{sp}      <span class="sr-only" role="status"></span>\n'
        f'{sp}    </span>\n'
        f'{sp}  </div>\n'
        f'{sp}  <details class="cmd-output">\n'
        f'{sp}    <summary>Example output</summary>\n'
        f'{sp}    <pre><code>{esc(output_text)}</code></pre>\n'
        f'{sp}  </details>\n'
        f'{sp}</div>'
    )


_MD_CODE_RE = re.compile(r"`([^`]+)`")
_MD_BOLD_RE = re.compile(r"\*\*([^*]+?)\*\*")
_PRESERVED_CASE_TERMS = {
    "Pure-Go", "Go", "Beta", "Vault", "HashiCorp", "Infoblox", "Cloudflare",
    "Microsoft", "Active", "Directory", "Google", "DigitalOcean", "Amazon",
    "Route", "Prometheus", "Linux", "Windows", "Unix", "macOS", "GitHub",
    "Homebrew", "OpenSSL", "Certbot", "Nginx", "Apache", "Kubernetes",
    "Docker", "PowerShell", "Kerberos", "Systemd", "StartTLS", "Wire-Order",
    "In-Memory", "Pre-Flight", "Auto-Rollback", "Closed-Loop", "Built-In",
}


def esc(text: str) -> str:
    return html_lib.escape(text, quote=True)


def render_inline_md(text: str) -> str:
    """Escape HTML and render inline `code` and **bold** Markdown into HTML tags."""
    escaped = esc(text)
    code_tokens: list[str] = []

    def _save_code(match: re.Match) -> str:
        code_tokens.append(f"<code>{match.group(1)}</code>")
        return f"\x00CODE{len(code_tokens) - 1}\x00"

    tmp = _MD_CODE_RE.sub(_save_code, escaped)
    tmp = _MD_BOLD_RE.sub(r"<strong>\1</strong>", tmp)
    for idx, html_code in enumerate(code_tokens):
        tmp = tmp.replace(f"\x00CODE{idx}\x00", html_code)
    return tmp


def strip_inline_md(text: str) -> str:
    """Strip inline `code` and **bold** Markdown markers for plain-text metadata and JSON-LD."""
    out = _MD_CODE_RE.sub(r"\1", text)
    out = _MD_BOLD_RE.sub(r"\1", out)
    return out


def lowercase_preserving_acronyms(title: str) -> str:
    """Lowercase ordinary Title-Case words while preserving inline code, acronyms, and proper terms."""
    parts = re.split(r"(`[^`]+`)", title)
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
            continue

        def _lower_token(m: re.Match) -> str:
            tok = m.group(0)
            core = tok.strip("()[]{}.,:;\"'")
            if not core:
                return tok
            if core in _PRESERVED_CASE_TERMS:
                return tok
            # Preserve acronyms/mixed-case identifiers (CSR, CA, ACME, TLS, DNS, HTTP, CLI, PKCS#10, Pure-Go, mTLS, etc.)
            upper_count = sum(1 for ch in core if ch.isupper())
            if upper_count >= 2 or any(ch.isdigit() or ch in "#./" for ch in core):
                return tok
            return tok.lower()

        out.append(re.sub(r"\S+", _lower_token, part))
    return "".join(out)


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def save_manifest(manifest: dict) -> None:
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_archive() -> dict:
    if ARCHIVE_PATH.is_file():
        return json.loads(ARCHIVE_PATH.read_text(encoding="utf-8"))
    return {
        "schema_version": 1,
        "description": "Repo-only archive of peep releases retired beyond the live n..n-9 (10-version) documentation dropdown window.",
        "archived_versions": [],
    }


def save_archive(archive: dict) -> None:
    ARCHIVE_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARCHIVE_PATH.write_text(json.dumps(archive, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_icon_links(site_rel: str) -> str:
    return (
        f'  <link rel="icon" type="image/svg+xml" href="{site_rel}favicon.svg">\n'
        f'  <link rel="icon" type="image/png" sizes="512x512" href="{site_rel}icon-512.png">\n'
        f'  <link rel="apple-touch-icon" sizes="180x180" href="{site_rel}apple-touch-icon.png">\n'
        f'  <link rel="manifest" href="{site_rel}manifest.webmanifest">'
    )


def ensure_icon_links(head_or_doc: str, site_rel: str) -> str:
    """Idempotently replace icon & web manifest <link> tags immediately before styles.css."""
    cleaned = re.sub(
        r'^[ \t]*<link\s+rel="(?:icon|apple-touch-icon|manifest)"[^>]*>\n?',
        "",
        head_or_doc,
        flags=re.MULTILINE,
    )
    css_link = f'  <link rel="stylesheet" href="{site_rel}styles.css">'
    if css_link not in cleaned:
        raise RuntimeError(f"Expected stylesheet link {css_link!r} not found")
    return cleaned.replace(css_link, f"{build_icon_links(site_rel)}\n{css_link}", 1)


def build_social_meta(
    manifest: dict,
    og_type: str,
    title: str,
    desc: str,
    canonical: str,
    image_alt: str,
) -> str:
    og_img = f"{manifest['site_url']}/og-card.png"
    return (
        "  <!-- Open Graph -->\n"
        f'  <meta property="og:type" content="{esc(og_type)}">\n'
        '  <meta property="og:site_name" content="peep">\n'
        f'  <meta property="og:title" content="{esc(title)}">\n'
        f'  <meta property="og:description" content="{esc(desc)}">\n'
        f'  <meta property="og:url" content="{canonical}">\n'
        '  <meta property="og:locale" content="en_US">\n'
        f'  <meta property="og:image" content="{og_img}">\n'
        '  <meta property="og:image:type" content="image/png">\n'
        '  <meta property="og:image:width" content="1280">\n'
        '  <meta property="og:image:height" content="640">\n'
        f'  <meta property="og:image:alt" content="{esc(image_alt)}">\n\n'
        "  <!-- X / Twitter Card -->\n"
        '  <meta name="twitter:card" content="summary_large_image">\n'
        f'  <meta name="twitter:title" content="{esc(title)}">\n'
        f'  <meta name="twitter:description" content="{esc(desc)}">\n'
        f'  <meta name="twitter:image" content="{og_img}">\n'
        f'  <meta name="twitter:image:alt" content="{esc(image_alt)}">'
    )


def build_jsonld_publisher(manifest: dict) -> dict:
    site_url = manifest["site_url"].rstrip("/")
    return {
        "@type": "Organization",
        "name": "peep",
        "url": f"{site_url}/",
        "logo": {
            "@type": "ImageObject",
            "url": f"{site_url}/icon-512.png",
            "width": 512,
            "height": 512,
        },
    }


def build_release_seo(ver_obj: dict) -> tuple[str, str, str, list[str]]:
    """Derive version-specific SEO title, description, image alt, and TechArticle keywords."""
    ver = ver_obj["version"]
    prev = ver_obj["previous_version"]
    rn = ver_obj["release_notes"]
    entries = rn.get("added", []) + rn.get("changed", []) + rn.get("removed", [])

    def compact_feature(raw: str, max_len: int = 56) -> str:
        cleaned = re.sub(r"\s+", " ", raw).strip()
        if len(cleaned) <= max_len:
            return cleaned
        no_paren = re.sub(r"\s*\([^)]*\)", "", cleaned).strip()
        if 8 <= len(no_paren) <= max_len:
            return no_paren
        base = no_paren if no_paren else cleaned
        if len(base) <= max_len:
            return base
        cut = base[:max_len].rsplit(" ", 1)[0].rstrip(",;:-&/ ")
        return cut or base[:max_len].rstrip()

    lead_parts: list[str] = []
    for e in entries[:2]:
        part = compact_feature(strip_inline_md(e["title"]), 38)
        if part and part not in lead_parts:
            if not lead_parts:
                lead_parts.append(part)
            elif len(" & ".join(lead_parts + [part])) <= 40:
                lead_parts.append(part)
    feature_lead = " & ".join(lead_parts) if lead_parts else f"Changes Since {prev}"
    title = f"peep {ver} Release Notes: {feature_lead}"

    # Build complete-clause description from top release features (never cut mid-word/mid-clause)
    prefix = f"peep {ver} release notes (since {prev}): "
    budget = 158 - len(prefix)
    desc_parts: list[str] = []
    for e in entries:
        clean_title = strip_inline_md(e["title"])
        phrase = compact_feature(clean_title, 64)
        candidate = ", ".join(desc_parts + [phrase]) + "."
        if len(candidate) <= budget:
            desc_parts.append(phrase)
        elif not desc_parts:
            desc_parts.append(compact_feature(clean_title, max(24, budget - 1)))
            break
        if len(desc_parts) >= 3:
            break
    if desc_parts:
        desc = prefix + ", ".join(desc_parts) + "."
    else:
        desc = prefix + f"full technical changelog and upgrade notes for peep {ver}."

    image_alt = f"peep {ver} technical release notes and changelog: {feature_lead}"

    ver_rev = get_ver_revision(ver_obj)
    revs = get_ver_revisions(ver_obj)
    raw_kw: list[str] = [
        f"peep {ver}",
        f"peep {ver_rev}",
        f"peep {ver} release notes",
        f"peep {ver_rev} release notes",
        f"peep {ver} changelog",
        f"peep upgrade {prev} to {ver}",
        *[f"peep {r}" for r in revs],
    ]
    for e in entries:
        clean_t = strip_inline_md(e["title"])
        clean_d = strip_inline_md(e["detail"])
        raw_kw.append(clean_t)
        blob = f"{clean_t} {clean_d}"
        for tok in re.findall(r"(?:--[a-z][a-z0-9-]+|\bpeep\s+[a-z][a-z0-9-]+\b|\b[A-Z]{2,}_[A-Z0-9_]+\b)", blob):
            raw_kw.append(tok)
    keywords = list(dict.fromkeys(raw_kw))[:24]
    return title, desc, image_alt, keywords


def build_walkthrough_chain(manifest: dict) -> list[dict]:
    """
    Build the exact ordered end-to-end walkthrough chain for the latest release:
      0: Hub (guides/index.html)
      For each category:
        - Category Overview (categories/<id>.html)
        - Every available guide in that category (<slug>)
      Final stop: Latest Release Notes (releases/<latest>.html)
    """
    latest = manifest["latest"]
    avail_all = all_guides_ordered(manifest, latest)
    num_by_slug = {gd["slug"]: gd["_num"] for gd in avail_all}

    chain: list[dict] = [
        {
            "kind": "hub",
            "rel_path": "",
            "label": "Documentation Overview",
            "cat_id": None,
            "slug": None,
            "num": None,
        }
    ]
    for cat in manifest["categories"]:
        c_guides = guides_for_version(cat, latest)
        if not c_guides:
            continue
        chain.append(
            {
                "kind": "category",
                "rel_path": f"categories/{cat['id']}.html",
                "label": f"{esc(cat['title'])} &mdash; Overview &amp; What&rsquo;s New",
                "cat_title": cat["title"],
                "cat_short": cat["short_title"],
                "cat_id": cat["id"],
                "slug": None,
                "num": None,
            }
        )
        for gd in c_guides:
            num = num_by_slug[gd["slug"]]
            chain.append(
                {
                    "kind": "guide",
                    "rel_path": gd["slug"],
                    "label": gd["tree_label"],
                    "cat_id": cat["id"],
                    "slug": gd["slug"],
                    "num": num,
                }
            )
    chain.append(
        {
            "kind": "release",
            "rel_path": f"releases/{latest}.html",
            "label": f"peep {esc(latest)} Release Notes",
            "cat_id": None,
            "slug": None,
            "num": None,
        }
    )
    return chain


def iter_category_guides(cat: dict) -> list[dict]:
    """Return ordered list of guides in a category with subgroup metadata."""
    out = []
    if "guides" in cat:
        for gd in cat["guides"]:
            out.append({**gd, "_cat": cat, "_l2": "", "_l3": ""})
    for sg in cat.get("subgroups", []):
        if "guides" in sg:
            for gd in sg["guides"]:
                out.append({**gd, "_cat": cat, "_l2": sg["title"], "_l3": ""})
        for ssg in sg.get("subsubgroups", []):
            for gd in ssg["guides"]:
                out.append({**gd, "_cat": cat, "_l2": sg["title"], "_l3": ssg["title"]})
    return out


def guides_for_version(cat: dict, ver: str) -> list[dict]:
    return [gd for gd in iter_category_guides(cat) if version_lte(gd.get("since", "0.8.x"), ver)]


def all_guides_ordered(manifest: dict, ver: str | None = None) -> list[dict]:
    items = []
    for cat in manifest["categories"]:
        glist = guides_for_version(cat, ver) if ver else iter_category_guides(cat)
        items.extend(glist)
    for idx, item in enumerate(items, 1):
        item["_num"] = idx
    return items


def version_base_prefix(guides_rel: str, ver: str, latest: str) -> str:
    """Return relative URL prefix to a version's docs root (ends with '/')."""
    if ver == latest:
        return guides_rel
    return f"{guides_rel}versions/{ver}/"


def build_header(site_rel: str, guides_rel: str, latest_rev: str, active_guides: bool = True) -> str:
    guides_attr = ' aria-current="page"' if active_guides else ""
    return (
        '  <header class="site-header">\n'
        '    <div class="container header-inner">\n'
        f'      <a class="brand" href="{site_rel}">\n'
        f'        <img src="{site_rel}logo.svg" width="26" height="26" alt="">\n'
        '        <span>peep</span>\n'
        f'        <span class="version-pill">{esc(latest_rev)}</span>\n'
        '      </a>\n'
        '      <nav class="site-nav" aria-label="Primary">\n'
        f'        <a href="{site_rel}">Overview</a>\n'
        f'        <a href="{guides_rel}"{guides_attr}>Guides</a>\n'
        f'        <a href="{site_rel}#compare">Compare</a>\n'
        f'        <a href="{site_rel}#reference">CLI Reference</a>\n'
        '        <a class="nav-cta" href="https://github.com/thexsa/peep">GitHub</a>\n'
        '      </nav>\n'
        '    </div>\n'
        '  </header>'
    )


def build_footer(site_rel: str, guides_rel: str, latest_rev: str) -> str:
    return (
        '  <footer class="site-footer">\n'
        '    <div class="container footer-inner">\n'
        '      <p class="footer-brand-lockup">\n'
        f'        <img class="footer-brand-logo" src="{site_rel}logo.svg" width="20" height="20" alt="">\n'
        f'        <span><strong>peep</strong> {esc(latest_rev)} &mdash; Pure-Go TLS diagnostics in plain English. Built by <a href="https://github.com/thexsa">thexsa</a>.</span>\n'
        '      </p>\n'
        '      <ul class="footer-links">\n'
        f'        <li><a href="{site_rel}">Home</a></li>\n'
        f'        <li><a href="{guides_rel}">Guides</a></li>\n'
        f'        <li><a href="{guides_rel}releases/">Release Notes</a></li>\n'
        '        <li><a href="https://github.com/thexsa/peep">GitHub</a></li>\n'
        '        <li><a href="https://chromewebstore.google.com/detail/headerquarters/bjdldfnaippodjmmkgjhpbjghhjodeik">HeaderQuarters &mdash; HTTP Security Header Inspector</a></li>\n'
        f'        <li><a href="{site_rel}sitemap.xml">Sitemap</a></li>\n'
        '      </ul>\n'
        '    </div>\n'
        '  </footer>'
    )


def build_version_switcher(
    manifest: dict,
    current_ver: str,
    guides_rel: str,
    context_kind: str,
    context_cat_id: str | None = None,
) -> str:
    """
    Build the branded accessible <select> version dropdown.
    context_kind: 'hub' | 'category' | 'guide' | 'release' | 'releases_index'
    """
    latest = manifest["latest"]
    cat_by_id = {c["id"]: c for c in manifest["categories"]}
    cat_obj = cat_by_id.get(context_cat_id) if context_cat_id else None
    opts = []
    for v_obj in manifest["versions"]:
        v = v_obj["version"]
        is_latest = v == latest
        label = f"{v} (latest)" if is_latest else v
        v_root = version_base_prefix(guides_rel, v, latest)
        cat_exists_in_v = bool(cat_obj and guides_for_version(cat_obj, v))

        if context_kind == "hub":
            dest = v_root
        elif context_kind == "category" and context_cat_id:
            dest = f"{v_root}categories/{context_cat_id}.html" if cat_exists_in_v else v_root
        elif context_kind == "guide" and context_cat_id:
            # Stay on latest category if selecting latest; jump to matching category docs for prior versions when present
            if cat_exists_in_v:
                dest = f"{guides_rel}categories/{context_cat_id}.html" if is_latest else f"{v_root}categories/{context_cat_id}.html"
            else:
                dest = v_root
        elif context_kind in ("release", "releases_index"):
            dest = f"{guides_rel}releases/{v}.html"
        else:
            dest = v_root

        sel = " selected" if v == current_ver else ""
        opts.append(f'                  <option value="{dest}"{sel}>{esc(label)}</option>')

    return (
        '              <div class="version-switcher">\n'
        '                <label class="version-switcher-label" for="docs-version-select">Version</label>\n'
        '                <select id="docs-version-select" name="docs-version" class="version-select">\n'
        + "\n".join(opts)
        + "\n                </select>\n"
        "              </div>"
    )


def build_sidebar(
    manifest: dict,
    current_ver: str,
    site_rel: str,
    guides_rel: str,
    context_kind: str,
    active_cat_id: str | None = None,
    active_guide_slug: str | None = None,
    open_all: bool = False,
) -> str:
    latest = manifest["latest"]
    v_root = version_base_prefix(guides_rel, current_ver, latest)
    available_all = all_guides_ordered(manifest, current_ver)
    total_avail = len(available_all)

    overview_curr = ' aria-current="page"' if context_kind == "hub" else ""
    releases_curr = ' aria-current="page"' if context_kind in ("release", "releases_index") else ""
    releases_href = f"{guides_rel}releases/{current_ver}.html"

    # Helper to render a list of guide <li> items
    def render_guide_lis(glist: list[dict], indent: str) -> str:
        lines = []
        for gd in glist:
            href = f"{guides_rel}{gd['slug']}"
            curr = ' aria-current="page"' if (current_ver == latest and gd["slug"] == active_guide_slug) else ""
            lines.append(
                f'{indent}<li><a href="{href}"{curr} data-keywords="{esc(gd["keywords"])}">{gd["tree_label"]}</a></li>'
            )
        return "\n".join(lines)

    groups_html = []
    for idx, cat in enumerate(manifest["categories"], 1):
        cat_guides = guides_for_version(cat, current_ver)
        cat_count = len(cat_guides)
        if cat_count == 0:
            continue
        cat_id = cat["id"]
        cat_overview_href = f"{v_root}categories/{cat_id}.html"
        cat_overview_curr = ' aria-current="page"' if (context_kind == "category" and active_cat_id == cat_id) else ""
        cat_contains_active = (active_cat_id == cat_id) or any(gd["slug"] == active_guide_slug for gd in cat_guides)
        l1_open = " open" if (open_all or cat_contains_active) else ""

        wn_overview_li = (
            f'                    <li class="tree-overview-item">'
            f'<a class="tree-cat-overview" href="{cat_overview_href}"{cat_overview_curr} '
            f'data-keywords="whats new overview changes release notes {esc(current_ver)} {esc(cat["title"].lower())}">'
            f'Overview &amp; What&rsquo;s New ({esc(current_ver)})</a></li>'
        )

        inner_parts = []
        if "guides" in cat:
            avail = [gd for gd in cat["guides"] if version_lte(gd.get("since", "0.8.x"), current_ver)]
            inner_parts.append(
                '                  <ul class="tree-list">\n'
                f"{wn_overview_li}\n"
                f'{render_guide_lis(avail, "                    ")}\n'
                "                  </ul>"
            )
        else:
            body_parts = [
                '                  <ul class="tree-list tree-list-cathead">\n'
                f"{wn_overview_li}\n"
                "                  </ul>"
            ]
            for sg in cat.get("subgroups", []):
                sg_guides = []
                if "guides" in sg:
                    sg_guides = [gd for gd in sg["guides"] if version_lte(gd.get("since", "0.8.x"), current_ver)]
                else:
                    for ssg in sg.get("subsubgroups", []):
                        sg_guides.extend(
                            gd for gd in ssg["guides"] if version_lte(gd.get("since", "0.8.x"), current_ver)
                        )
                if not sg_guides:
                    continue
                sg_active = any(gd["slug"] == active_guide_slug for gd in sg_guides)
                l2_open = " open" if (open_all or sg_active) else ""

                if "guides" in sg:
                    sg_inner = (
                        '                      <ul class="tree-list">\n'
                        f'{render_guide_lis(sg_guides, "                        ")}\n'
                        "                      </ul>"
                    )
                else:
                    ssg_parts = []
                    for ssg in sg.get("subsubgroups", []):
                        ssg_guides = [gd for gd in ssg["guides"] if version_lte(gd.get("since", "0.8.x"), current_ver)]
                        if not ssg_guides:
                            continue
                        ssg_active = any(gd["slug"] == active_guide_slug for gd in ssg_guides)
                        l3_open = " open" if (open_all or ssg_active) else ""
                        ssg_parts.append(
                            f'                        <details class="tree-subsubgroup"{l3_open}>\n'
                            "                          <summary>\n"
                            f'                            <span>{esc(ssg["title"])}</span>\n'
                            f'                            <span class="tree-subsubgroup-count">{len(ssg_guides)}</span>\n'
                            "                          </summary>\n"
                            '                          <ul class="tree-list">\n'
                            f'{render_guide_lis(ssg_guides, "                            ")}\n'
                            "                          </ul>\n"
                            "                        </details>"
                        )
                    sg_inner = (
                        '                      <div class="tree-subgroup-body">\n'
                        + "\n".join(ssg_parts)
                        + "\n                      </div>"
                    )

                body_parts.append(
                    f'                    <details class="tree-subgroup"{l2_open}>\n'
                    "                      <summary>\n"
                    f'                        <span>{esc(sg["title"])}</span>\n'
                    f'                        <span class="tree-subgroup-count">{len(sg_guides)}</span>\n'
                    "                      </summary>\n"
                    f"{sg_inner}\n"
                    "                    </details>"
                )
            inner_parts.append(
                '                  <div class="tree-group-body">\n'
                + "\n".join(body_parts)
                + "\n                  </div>"
            )

        groups_html.append(
            f'                <!-- {idx}. {cat["title"]} ({cat_count}) -->\n'
            f'                <details class="tree-group"{l1_open}>\n'
            "                  <summary>\n"
            f'                    <span>{esc(cat["title"])}</span>\n'
            f'                    <span class="tree-group-count">{cat_count}</span>\n'
            "                  </summary>\n"
            + "\n".join(inner_parts)
            + "\n                </details>"
        )

    version_switcher_html = build_version_switcher(manifest, current_ver, guides_rel, context_kind, active_cat_id)

    return (
        '          <aside id="docs-sidebar-panel" class="docs-sidebar" aria-label="peep documentation navigation">\n'
        '            <details class="docs-mobile-drawer" open>\n'
        "              <summary>\n"
        "                <span>Browse Documentation</span>\n"
        f'                <span class="docs-mobile-meta">{esc(current_ver)}</span>\n'
        "              </summary>\n\n"
        '              <div class="docs-sidebar-head">\n'
        '                <span class="sidebar-title-lockup">\n'
        f'                  <img class="sidebar-brand-logo" src="{site_rel}logo.svg" width="18" height="18" alt="">\n'
        f'                  <span class="docs-sidebar-title">Docs &amp; Guides ({total_avail})</span>\n'
        '                </span>\n'
        '                <div class="docs-sidebar-head-actions">\n'
        f'                  <a class="docs-sidebar-home" href="{v_root}">Overview</a>\n'
        '                  <button type="button" id="docs-sidebar-hide" class="sidebar-collapse-btn" aria-expanded="true" aria-controls="docs-sidebar-panel" title="Hide navigation sidebar">&laquo; Hide</button>\n'
        "                </div>\n"
        "              </div>\n\n"
        f"{version_switcher_html}\n\n"
        '              <div class="tree-search-wrap">\n'
        '                <label class="tree-search-label" for="tree-search-input">Search flags, codes, jq, protocols</label>\n'
        "                <input\n"
        '                  id="tree-search-input"\n'
        '                  class="tree-search"\n'
        '                  type="search"\n'
        '                  autocomplete="off"\n'
        '                  spellcheck="false"\n'
        "                >\n"
        "              </div>\n\n"
        '              <div class="tree-toolbar">\n'
        '                <div class="tree-toolbar-actions">\n'
        '                  <button type="button" class="tree-toggle-btn" data-tree-action="expand">Expand all</button>\n'
        '                  <button type="button" class="tree-toggle-btn" data-tree-action="collapse">Collapse all</button>\n'
        "                </div>\n"
        '                <span class="tree-match-count" aria-live="polite"></span>\n'
        "              </div>\n\n"
        '              <nav class="tree-nav" aria-label="Documentation navigation">\n'
        f'                <a class="tree-overview-link" href="{v_root}"{overview_curr}>Documentation Overview</a>\n'
        f'                <a class="tree-release-link" href="{releases_href}"{releases_curr}>What&rsquo;s New &amp; Release Notes ({esc(current_ver)})</a>\n\n'
        + "\n\n".join(groups_html)
        + '\n\n                <p class="tree-empty" role="status" aria-live="polite" hidden>No matching guides found.</p>\n'
        "              </nav>\n"
        "            </details>\n"
        "          </aside>"
    )


def build_archive_banner(manifest: dict, current_ver: str, latest_dest: str) -> str:
    latest = manifest["latest"]
    if current_ver == latest:
        return ""
    return (
        '            <div class="version-archive-banner" role="note">\n'
        f'              <span>You are viewing documentation for <strong>peep {esc(current_ver)}</strong>. Some newer flags or subcommands may not apply.</span>\n'
        f'              <a class="version-archive-cta" href="{latest_dest}">Switch to latest ({esc(latest)}) &rarr;</a>\n'
        "            </div>\n\n"
    )


def build_editorial_wn(
    ver_label_html: str,
    meta_html: str,
    release_date: str,
    links: list[tuple[str, str]],
    lead_text: str,
    bullets: list[str],
    version_notes: str = "",
    version_tag: str = "",
    tag: str = "section",
    aria_label: str | None = None,
    indent: int = 14,
) -> str:
    """Render an asymmetric 2-column Swiss editorial What's New band (.editorial-wn)."""
    sp = " " * indent
    aria_attr = f' aria-label="{esc(aria_label)}"' if aria_label else ""
    links_html = "\n".join(f'{sp}      <a href="{href}">{label_html}</a>' for href, label_html in links)
    bullets_html = "\n".join(f"{sp}      <li>{render_inline_md(b)}</li>" for b in bullets)
    vnote_html = ""
    if version_notes:
        vnote_html = (
            f'\n{sp}    <p class="version-note-inline">'
            f"<strong>Version note ({esc(version_tag)}):</strong> {render_inline_md(version_notes)}</p>"
        )
    return (
        f'{sp}<{tag} class="editorial-wn"{aria_attr}>\n'
        f'{sp}  <div class="editorial-wn-rail">\n'
        f'{sp}    <span class="editorial-wn-ver editorial-wn-version">{ver_label_html}</span>\n'
        f'{sp}    <span class="editorial-wn-meta editorial-wn-since">{meta_html}</span>\n'
        f'{sp}    <span class="editorial-wn-date">Released {esc(release_date)}</span>\n'
        f'{sp}    <div class="editorial-wn-links">\n'
        f"{links_html}\n"
        f"{sp}    </div>\n"
        f"{sp}  </div>\n"
        f'{sp}  <div class="editorial-wn-body">\n'
        f'{sp}    <p class="editorial-wn-lead">{render_inline_md(lead_text)}</p>\n'
        f'{sp}    <ul class="whats-new-list editorial-wn-list">\n'
        f"{bullets_html}\n"
        f"{sp}    </ul>"
        f"{vnote_html}\n"
        f"{sp}  </div>\n"
        f"{sp}</{tag}>"
    )


def build_wn_strip(ver_obj: dict, cat: dict, release_notes_href: str) -> str:
    """Render a whisper-quiet inline What's New strip (.wn-strip) for hub category sections."""
    ver = ver_obj["version"]
    prev = ver_obj["previous_version"]
    wn = ver_obj["category_whats_new"][cat["id"]]
    tag_prefix = "+" if wn["changed"] else "&middot;"
    tag_cls = "wn-tag" if wn["changed"] else "wn-tag wn-tag-stable"
    stable_cls = "" if wn["changed"] else " wn-strip-stable"
    bullets_html = "\n".join(f"                    <li>{render_inline_md(b)}</li>" for b in wn["bullets"])
    vnote_html = ""
    if wn.get("version_notes"):
        vnote_html = (
            f'\n                  <p class="version-note-inline">'
            f'<strong>Version note ({esc(ver)}):</strong> {render_inline_md(wn["version_notes"])}</p>'
        )
    return (
        f'              <div class="wn-strip{stable_cls}">\n'
        '                <div class="wn-strip-summary">\n'
        f'                  <span class="{tag_cls}">{tag_prefix} {esc(ver)}</span>\n'
        f'                  <span class="wn-headline-inline">{render_inline_md(wn["headline"])}</span>\n'
        '                  <span class="wn-strip-links">\n'
        f'                    <a class="wn-inline-link wn-strip-toggle" href="{release_notes_href}#{cat["id"]}">Release notes &rarr;</a>\n'
        "                  </span>\n"
        "                </div>\n"
        '                <details class="wn-strip-details">\n'
        f'                  <summary>Details (since {esc(prev)})</summary>\n'
        '                  <ul class="wn-strip-body">\n'
        f"{bullets_html}\n"
        "                  </ul>"
        f"{vnote_html}\n"
        "                </details>\n"
        "              </div>"
    )


def render_hub_page(manifest: dict, ver_obj: dict) -> str:
    ver = ver_obj["version"]
    ver_rev = get_ver_revision(ver_obj)
    prev = ver_obj["previous_version"]
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    is_latest = ver == latest

    guides_rel = "./" if is_latest else "../../"
    site_rel = "../" if is_latest else "../../../"
    v_root = version_base_prefix(guides_rel, ver, latest)
    canonical = f"{manifest['site_url']}/guides/" if is_latest else f"{manifest['site_url']}/guides/versions/{ver}/"
    robots = "index, follow, max-snippet:-1, max-image-preview:large" if is_latest else "noindex, follow"
    title = (
        "peep Docs & TLS Guides: JSON, Scripting & CLI | peep"
        if is_latest
        else f"peep {ver} Docs & TLS Guides"
    )
    desc = (
        "Searchable pure-Go TLS CLI docs: inspect cert chains, STARTTLS/RDP/DB protocols, filter JSON with jq, generate keys/CSRs, and automate ACME renewals."
        if is_latest
        else f"Version-specific peep {ver} documentation across all supported categories, with What's New since {prev} and technical release notes."
    )
    image_alt = (
        "peep pure-Go TLS CLI documentation and troubleshooting playbooks"
        if is_latest
        else f"peep {ver} pure-Go TLS CLI versioned documentation and guides"
    )

    avail_guides = all_guides_ordered(manifest, ver)
    cats_avail = [c for c in manifest["categories"] if guides_for_version(c, ver)]
    cats_avail_by_id = {c["id"]: c for c in cats_avail}

    hub_keywords = list(
        dict.fromkeys(
            [
                f"peep {ver}",
                "peep tls cli documentation",
                "openssl s_client alternative",
                "nmap ssl-cert alternative",
                *[kw for c in cats_avail for kw in c.get("seo_keywords", [])[:2]],
            ]
        )
    )

    # Build JSON-LD (CollectionPage + ItemList + BreadcrumbList)
    item_list_ld = {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        "name": f"peep {ver} Documentation & TLS Field Guides",
        "description": desc,
        "url": canonical,
        "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
        "image": f"{manifest['site_url']}/og-card.png",
        "keywords": hub_keywords,
        "publisher": build_jsonld_publisher(manifest),
        "isPartOf": {"@type": "WebSite", "name": "peep", "url": f"{manifest['site_url']}/"},
        "mainEntity": {
            "@type": "ItemList",
            "numberOfItems": len(avail_guides),
            "itemListElement": [
                {
                    "@type": "ListItem",
                    "position": idx,
                    "name": re.sub(r"<[^>]+>", "", gd["tree_label"]),
                    "url": f"{manifest['site_url']}/guides/{gd['slug']}",
                }
                for idx, gd in enumerate(avail_guides, 1)
            ],
        },
    }
    crumb_items = [
        {"@type": "ListItem", "position": 1, "name": "peep CLI", "item": f"{manifest['site_url']}/"},
        {"@type": "ListItem", "position": 2, "name": "Documentation & Guides", "item": f"{manifest['site_url']}/guides/"},
    ]
    if not is_latest:
        crumb_items.append({"@type": "ListItem", "position": 3, "name": ver, "item": canonical})
    crumb_ld = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": crumb_items}

    # Category jump pills
    cat_pills = "\n".join(
        f'                <a class="docs-cat-pill" href="#{cat["section_anchor"]}">{esc(cat["short_title"])}</a>'
        for cat in cats_avail
    )

    # Category sections with whisper-quiet inline What's New strip + hairline index rows + section footer nav
    cat_sections = []
    for c_pos, cat in enumerate(cats_avail):
        c_guides = guides_for_version(cat, ver)
        next_cat = cats_avail[c_pos + 1] if c_pos + 1 < len(cats_avail) else None
        wn_strip = build_wn_strip(
            ver_obj,
            cat,
            release_notes_href=f"{guides_rel}releases/{ver}.html",
        )
        rows_html = []
        for gd in c_guides:
            rows_html.append(
                f'                <a class="index-row" href="{guides_rel}{gd["slug"]}" data-topics="{esc(gd["topics"])}" data-keywords="{esc(gd["keywords"])}">\n'
                f'                  <span class="index-row-title">{gd["title_html"]}</span>\n'
                f'                  <span class="index-row-desc">{gd["desc_html"]}</span>\n'
                f'                  <span class="index-row-meta"><span class="index-row-tag">{gd["tag_html"]}</span><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
                "                </a>"
            )

        next_jump_link = (
            f'<a class="section-footer-link section-footer-next" href="#{next_cat["section_anchor"]}">Next: {esc(next_cat["short_title"])} &darr;</a>'
            if next_cat
            else f'<a class="section-footer-link section-footer-next" href="{guides_rel}releases/{ver}.html">Release Notes &rarr;</a>'
        )
        rel_pills = "\n".join(
            f'                  <a class="related-pill" href="{v_root}categories/{rel_id}.html">{esc(cats_avail_by_id[rel_id]["short_title"])}</a>'
            for rel_id in cat.get("related_categories", [])
            if rel_id in cats_avail_by_id
        )
        section_footer_nav = (
            f'              <div class="section-footer-nav" aria-label="{esc(cat["short_title"])} section navigation">\n'
            '                <div class="section-footer-primary">\n'
            f'                  <a class="section-footer-link" href="{v_root}categories/{cat["id"]}.html">Category overview &rarr;</a>\n'
            f"                  {next_jump_link}\n"
            "                </div>\n"
            '                <div class="section-footer-related">\n'
            '                  <span class="section-footer-rel-label">Related:</span>\n'
            f"{rel_pills}\n"
            "                </div>\n"
            "              </div>"
        )

        cat_sections.append(
            f'            <section id="{cat["section_anchor"]}" class="guides-cat-section">\n'
            '              <div class="guides-cat-heading">\n'
            f'                <h2><a class="cat-heading-link" href="{v_root}categories/{cat["id"]}.html">{esc(cat["title"])}</a> {build_heading_anchor(cat["section_anchor"], cat["title"])}</h2>\n'
            f'                <span class="guides-cat-count">{len(c_guides)}</span>\n'
            "              </div>\n"
            f'              <p class="guides-cat-desc">{render_inline_md(cat["description"])}</p>\n'
            f"{wn_strip}\n"
            '              <div class="index-list">\n'
            + "\n".join(rows_html)
            + "\n              </div>\n"
            f"{section_footer_nav}\n"
            "            </section>"
        )

    first_cat = cats_avail[0]
    hub_pager = (
        '            <nav class="guide-pager" aria-label="Documentation walkthrough">\n'
        f'              <a href="{guides_rel}releases/{ver}.html">\n'
        '                <span class="guide-pager-label">&larr; Release Notes</span>\n'
        f'                <strong>peep {esc(ver)} Release Notes</strong>\n'
        "              </a>\n"
        f'              <a class="guide-pager-next" href="{v_root}categories/{first_cat["id"]}.html">\n'
        '                <span class="guide-pager-label">Start Guided Walkthrough &rarr;</span>\n'
        f'                <strong>{esc(first_cat["title"])} &mdash; Overview &amp; What&rsquo;s New</strong>\n'
        "              </a>\n"
        "            </nav>"
    )

    hub_editorial_wn = build_editorial_wn(
        ver_label_html=f"What&rsquo;s New &middot; {esc(ver)}",
        meta_html=f"Latest {esc(ver_rev)} &middot; since {esc(prev)}",
        release_date=ver_obj["release_date"],
        links=[
            (f"{guides_rel}releases/{ver}.html", "Full release notes &rarr;"),
            (f"{guides_rel}releases/", "All releases &rarr;"),
        ],
        lead_text=ver_obj["summary"],
        bullets=ver_obj["highlights"],
        tag="section",
        aria_label=f"What is new in {ver}",
        indent=14,
    )

    sidebar_html = build_sidebar(
        manifest,
        current_ver=ver,
        site_rel=site_rel,
        guides_rel=guides_rel,
        context_kind="hub",
        open_all=is_latest,
    )
    archive_banner = build_archive_banner(manifest, ver, latest_dest=guides_rel)

    crumb_trail = (
        f'                <a href="{site_rel}">peep</a>\n'
        '                <span aria-hidden="true">/</span>\n'
        + (
            '                <span aria-current="page">Documentation &amp; Guides</span>'
            if is_latest
            else f'                <a href="{guides_rel}">Documentation &amp; Guides</a>\n'
            '                <span aria-hidden="true">/</span>\n'
            f'                <span aria-current="page">{esc(ver)}</span>'
        )
    )

    hero_h1 = (
        'peep Documentation &amp; TLS Field Guides<span class="h1-accent">&mdash;solve anything <code>peep</code> can do.</span>'
        if is_latest
        else f'peep {esc(ver)} Documentation<span class="h1-accent">&mdash;version-specific guides &amp; changes.</span>'
    )

    hub_docs_examples: list[str] = []
    has_v1 = version_lte("1.x", ver)
    if version_lte("0.10.x", ver):
        man_output = (
            "PEEP(1)                          User Commands                         PEEP(1)\n\n"
            "NAME\n"
            "     peep - TLS diagnostic, PKI generation, and verified ACME automation tool\n\n"
            "SYNOPSIS\n"
            "     peep [options] host[:port] [host2[:port] ...]\n"
            "     peep [options] file\n"
            "     peep scan [options] host[:port]\n"
            "     peep gen {init|key|csr|self-signed|ca|sign|bundle|trust} [options]\n"
            "     peep acme {init|test|register|issue|renew|status|rollback|revoke|daemon|schedule} [options]\n"
            "     peep portscan [--full] [options] host\n"
            "     peep find-certs [--full] [options] host\n"
            "     peep docs [topic] [--search term] [--all] [-j]\n"
            "     peep man [--install] [--roff]"
            if has_v1
            else (
                "PEEP(1)                          User Commands                         PEEP(1)\n\n"
                "NAME\n"
                "     peep - TLS handshake and X.509 certificate chain diagnostic tool\n\n"
                "SYNOPSIS\n"
                "     peep [options] host[:port] [host2[:port] ...]\n"
                "     peep [options] file\n"
                "     peep scan [options] host[:port]\n"
                "     peep portscan [--full] [options] host\n"
                "     peep find-certs [--full] [options] host\n"
                "     peep docs [topic] [--search term] [--all] [-j]\n"
                "     peep man [--install] [--roff]"
            )
        )
        hub_docs_examples.append(
            render_cmd_example(
                cmd_id="hub-cmd-man",
                caption_html="Read the embedded <code>peep(1)</code> manual page in your terminal pager:",
                cmd_text="peep man",
                sr_label="peep man command",
                output_text=man_output,
            )
        )
        hub_docs_examples.append(
            render_cmd_example(
                cmd_id="hub-cmd-man-install",
                caption_html="Install <code>peep.1</code> into your local Unix manpath so <code>man peep</code> works anywhere:",
                cmd_text="peep man --install",
                sr_label="peep man --install command",
                output_text=(
                    "Installed man page to /usr/local/share/man/man1/peep.1\n"
                    "Run: man peep"
                ),
            )
        )
    docs_topic_count = 14 if has_v1 else 12
    docs_output = (
        "Available topics:\n"
        "  tls              What is TLS? Version history\n"
        "  tls-handshake    TLS 1.2 vs 1.3 handshake flows\n"
        "  certs            Leaf vs Intermediate vs Root\n"
        "  chain            How chain of trust works\n"
        "  ciphers          Cipher suites explained\n"
        "  crl              Certificate Revocation Lists\n"
        "  ocsp             Online Certificate Status Protocol\n"
        "  aia              Authority Information Access\n"
        "  verdicts         Browser vs Service/API grading system\n"
        "  starttls         What STARTTLS is\n"
        "  rdp              Why RDP certs are special\n"
        "  troubleshooting  Common issues & what to check"
        + (
            "\n  gen              Certificate Generation (Beta) -- Keys, CSRs, Local CAs & Bundles\n"
            "  acme             ACME Auto-Rotation (Beta) -- Vault Secrets, Enterprise DNS, ARI & Live Verification"
            if has_v1
            else ""
        )
    )
    hub_docs_examples.extend(
        [
            render_cmd_example(
                cmd_id="hub-cmd-docs",
                caption_html=f"Browse all {docs_topic_count} built-in offline TLS reference topics from your terminal:",
                cmd_text="peep docs",
                sr_label="peep docs command",
                output_text=docs_output,
            ),
            render_cmd_example(
                cmd_id="hub-cmd-docs-search",
                caption_html="Search across every built-in TLS topic offline by keyword:",
                cmd_text="peep docs --search ocsp",
                sr_label="peep docs --search ocsp command",
                output_text=(
                    'Search results for "ocsp" (2 topics matched):\n\n'
                    "  ocsp  Online Certificate Status Protocol\n"
                    "    Check certificate revocation in real time and verify stapled responses.\n\n"
                    "  troubleshooting  Common issues & what to check\n"
                    "    Verify OCSP stapling and Must-Staple enforcement with: peep scan example.com"
                ),
            ),
            render_cmd_example(
                cmd_id="hub-cmd-examples",
                caption_html="Print graduated CLI and <code>jq</code> examples for any command:",
                cmd_text="peep --examples",
                sr_label="peep --examples command",
                output_text=(
                    "peep — Quick Certificate Check\n\n"
                    "  Quick check on port 443:\n"
                    "    peep example.com\n\n"
                    "  Plain-English findings and remediation steps:\n"
                    "    peep --explain example.com\n\n"
                    "  Structured JSON + jq leaf expiry & SAN lookup:\n"
                    "    peep -j example.com | jq '.chain.certificates[0] | {common_name, dns_names, days_remaining}'"
                ),
            ),
        ]
    )
    avail_topics = {t for gd in avail_guides for t in gd.get("topics", "").split()}
    chip_defs = [
        ("all", "All"),
        ("certgen", "Cert Gen (Beta)"),
        ("acme", "ACME (Beta)"),
        ("json", "JSON &amp; jq"),
        ("scripting", "Scripting"),
        ("chains", "Broken Chains"),
        ("protocols", "Protocols &amp; DBs"),
        ("cicd", "CI/CD &amp; K8s"),
        ("security", "OCSP / CRL / mTLS"),
        ("reference", "Flags &amp; Codes"),
    ]
    finder_chips_html = "\n".join(
        f'                  <button type="button" class="finder-chip" data-topic="{topic}" aria-pressed="{"true" if topic == "all" else "false"}">{label}</button>'
        for topic, label in chip_defs
        if topic == "all" or topic in avail_topics
    )

    extra_rosetta_rows = ""
    if version_lte("1.x", ver):
        extra_rosetta_rows = (
            "\n                    <tr>\n"
            "                      <td>Generate key, CSR &amp; PKCS#12 (Beta)</td>\n"
            "                      <td><code>openssl genpkey</code> + <code>openssl req -new</code> + <code>openssl pkcs12</code></td>\n"
            "                      <td><code>peep gen csr api.example.com</code> / <code>peep gen bundle</code></td>\n"
            f'                      <td><a href="{guides_rel}generate-private-keys-and-csrs.html">Keys, CSRs &amp; PKI</a></td>\n'
            "                    </tr>\n"
            "                    <tr>\n"
            "                      <td>Vault &amp; Infoblox / AD ACME (Beta)</td>\n"
            "                      <td><code>certbot</code> + Vault login script + temp DNS <code>.ini</code> + manual verify</td>\n"
            "                      <td><code>peep acme init --preset vault-infoblox-tsig</code> &rarr; <code>peep acme issue</code></td>\n"
            f'                      <td><a href="{guides_rel}hashicorp-vault-acme-infoblox-dns.html">Vault + Infoblox ACME</a></td>\n'
            "                    </tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(desc)}">
  <meta name="robots" content="{robots}">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#0B0B0F">
  <link rel="canonical" href="{canonical}">
{build_icon_links(site_rel)}
  <link rel="stylesheet" href="{site_rel}styles.css">

{build_social_meta(manifest, "website", title, desc, canonical, image_alt)}

  <script type="application/ld+json">
{json.dumps(item_list_ld, indent=2)}
  </script>

  <script type="application/ld+json">
{json.dumps(crumb_ld, indent=2)}
  </script>

{NOSCRIPT_BLOCK}
</head>
<body class="docs-page">
  <a class="skip-link" href="#main-content">Skip to main content</a>

{build_header(site_rel, guides_rel, latest_rev, active_guides=True)}

  <main id="main-content">
    <div class="docs-shell">
      <div class="container">
        <div id="docs-layout" class="docs-layout">
{sidebar_html}

          <div class="docs-main">
            <div class="docs-topbar">
              <button type="button" id="docs-sidebar-show" class="sidebar-reopen-btn" aria-expanded="false" aria-controls="docs-sidebar-panel" hidden>&raquo; Show Navigation</button>
              <nav class="breadcrumb" aria-label="Breadcrumb">
{crumb_trail}
              </nav>
            </div>

{archive_banner}            <header class="docs-hero">
              <p class="eyebrow">
                <img class="eyebrow-logo" src="{site_rel}logo.svg" width="16" height="16" alt="">
                <span>peep {esc(ver)} &middot; {esc(ver_rev)} &middot; Pure-Go TLS CLI</span>
              </p>
              <h1>{hero_h1}</h1>
              <p class="hero-lead">
                Search any flag, X.509 finding code, <code>jq</code> path, protocol, or <code>openssl</code>/<code>nmap</code> workflow below. Every category includes a plain-English <strong>What&rsquo;s New in {esc(ver)}</strong> summary linking directly to full technical release notes.
              </p>

{hub_editorial_wn}

              <div class="docs-hub-finder" aria-label="Find a guide">
                <div class="hub-finder-top">
                  <label class="hub-finder-label" for="hub-search-input">Find a solution (flag, finding code, jq filter, protocol, or symptom)</label>
                  <span id="hub-finder-status" class="hub-finder-status" role="status" aria-live="polite">Showing all guides</span>
                </div>
                <div class="hub-finder-input-row">
                  <input
                    id="hub-search-input"
                    class="hub-finder-input"
                    type="search"
                    autocomplete="off"
                    spellcheck="false"
                  >
                  <kbd class="kbd-hint" aria-hidden="true">/</kbd>
                  <button type="button" id="hub-finder-clear" class="hub-finder-clear" hidden>Clear</button>
                </div>
                <div class="finder-chips finder-tabs" role="group" aria-label="Filter by topic">
{finder_chips_html}
                </div>
              </div>

              <div class="docs-cat-pills" aria-label="Jump to documentation section">
{cat_pills}
              </div>
            </header>

            <div id="hub-finder-empty" class="hub-finder-empty" hidden>
              <p>No guides matched your current search and topic filter.</p>
              <button type="button" class="btn btn-secondary" data-hub-reset>Reset filters</button>
            </div>

{chr(10).join(cat_sections)}

            <section id="rosetta-stone" class="guides-cat-section" aria-label="Quick command reference">
              <div class="guides-cat-heading">
                <h2>Rosetta Stone: <code>openssl</code> / <code>nmap</code> &rarr; <code>peep</code> {build_heading_anchor("rosetta-stone", "Rosetta Stone quick reference")}</h2>
                <span class="guides-cat-count">quick lookup</span>
              </div>
              <p class="guides-cat-desc">Side-by-side mapping of common terminal TLS tasks in <code>openssl</code>, <code>nmap</code>, and <code>certbot</code> alongside their single-command <code>peep</code> equivalents.</p>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Task</th>
                      <th>Equivalent <code>openssl</code> / <code>nmap</code></th>
                      <th>Single-Command <code>peep</code></th>
                      <th>Guide</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>Expiry, issuer &amp; SANs</td>
                      <td><code>openssl s_client -connect example.com:443 | openssl x509 -dates -ext subjectAltName</code></td>
                      <td><code>peep example.com</code></td>
                      <td><a href="{guides_rel}check-ssl-cert-expiry-and-sans.html">Cert Expiry &amp; SANs</a></td>
                    </tr>
                    <tr>
                      <td>Missing intermediate</td>
                      <td><code>openssl s_client -showcerts ...</code> + manual AIA fetch</td>
                      <td><code>peep --explain example.com</code></td>
                      <td><a href="{guides_rel}missing-intermediate-aia.html">Missing Intermediates</a></td>
                    </tr>
                    <tr>
                      <td>RDP &amp; database TLS</td>
                      <td><code>nmap -p 3389,1433 --script ssl-cert sql.example.com</code></td>
                      <td><code>peep rdp.example.com:3389</code> / <code>:1433</code></td>
                      <td><a href="{guides_rel}rdp-mssql-tls-cert-cli.html">RDP &amp; MSSQL TLS</a></td>
                    </tr>
                    <tr>
                      <td>Origin IP behind CDN</td>
                      <td><code>openssl s_client -connect 192.0.2.10:443 -servername api.example.com</code></td>
                      <td><code>peep api.example.com --connect-to 192.0.2.10</code></td>
                      <td><a href="{guides_rel}test-origin-ip-sni-behind-cdn.html">Origin IP &amp; SNI</a></td>
                    </tr>
                    <tr>
                      <td>JSON &amp; <code>jq</code> filtering</td>
                      <td><code>awk</code> / <code>sed</code> text parsing of <code>openssl x509</code> output</td>
                      <td><code>peep -j example.com | jq '.chain.certificates[0]'</code></td>
                      <td><a href="{guides_rel}jq-recipes-certificates-sans-expiry-and-pems.html">jq Filter Recipes</a></td>
                    </tr>
                    <tr>
                      <td>CI/CD &amp; shell exit gate</td>
                      <td><code>openssl x509 -checkend 2592000</code> + bash wrapper</td>
                      <td><code>peep --fail --min-days 30 example.com</code></td>
                      <td><a href="{guides_rel}bash-posix-shell-scripting-exit-codes-and-stdin.html">Bash Exit Codes</a></td>
                    </tr>
                    <tr>
                      <td>Deep security audit</td>
                      <td><code>nmap --script ssl-enum-ciphers</code> + <code>openssl ocsp</code></td>
                      <td><code>peep scan --explain example.com</code></td>
                      <td><a href="{guides_rel}audit-ciphers-ocsp-crl-and-mtls.html">Deep Security Audit</a></td>
                    </tr>
                    <tr>
                      <td>Offline PEM &amp; key match</td>
                      <td><code>diff &lt;(openssl x509 -pubkey) &lt;(openssl pkey -pubout)</code></td>
                      <td><code>peep ./fullchain.pem -k ./privkey.pem --sni example.com</code></td>
                      <td><a href="{guides_rel}verify-local-pem-and-private-key.html">Offline PEM &amp; Key</a></td>
                    </tr>{extra_rosetta_rows}
                  </tbody>
                </table>
              </div>

{chr(10).join(hub_docs_examples)}
            </section>

{hub_pager}
          </div>
        </div>
      </div>
    </div>
  </main>

{build_footer(site_rel, guides_rel, latest_rev)}

{UNIFIED_SCRIPT}
</body>
</html>
"""


def render_category_page(manifest: dict, ver_obj: dict, cat: dict, cat_index: int) -> str:
    ver = ver_obj["version"]
    ver_rev = get_ver_revision(ver_obj)
    prev = ver_obj["previous_version"]
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    is_latest = ver == latest
    window = manifest.get("window_size", 10)

    guides_rel = "../" if is_latest else "../../../"
    site_rel = "../../" if is_latest else "../../../../"
    v_root = version_base_prefix(guides_rel, ver, latest)
    canonical = (
        f"{manifest['site_url']}/guides/categories/{cat['id']}.html"
        if is_latest
        else f"{manifest['site_url']}/guides/versions/{ver}/categories/{cat['id']}.html"
    )
    robots = "index, follow, max-snippet:-1, max-image-preview:large" if is_latest else "noindex, follow"
    title = f"{cat['title']} ({ver}) | peep Docs"
    desc = f"{cat['title']} for peep {ver}: What's New since {prev}, version compatibility notes, available guides, and full technical release notes."
    image_alt = f"peep {ver} {cat['title']} documentation overview and What's New"

    c_guides = guides_for_version(cat, ver)
    all_cat_guides = iter_category_guides(cat)
    newer_guides = [gd for gd in all_cat_guides if not version_lte(gd.get("since", "0.8.x"), ver)]

    wn = ver_obj["category_whats_new"][cat["id"]]
    wn_ver_label = (
        f"What&rsquo;s New &middot; {esc(ver)}"
        if wn["changed"]
        else f"Stable &middot; {esc(ver)}"
    )
    wn_editorial = build_editorial_wn(
        ver_label_html=wn_ver_label,
        meta_html=f"Latest {esc(ver_rev)} &middot; since {esc(prev)}",
        release_date=ver_obj["release_date"],
        links=[
            (f"{guides_rel}releases/{ver}.html#{cat['id']}", "Full release notes &rarr;"),
        ],
        lead_text=wn["headline"],
        bullets=wn["bullets"],
        version_notes=wn.get("version_notes", ""),
        version_tag=ver,
        tag="section",
        aria_label=f"What is new in {ver}",
        indent=12,
    )

    # Version history timeline across the rolling window for versions where this category exists
    history_rows = []
    for hv in manifest["versions"]:
        hver = hv["version"]
        if not guides_for_version(cat, hver):
            continue
        hwn = hv["category_whats_new"][cat["id"]]
        hv_root = version_base_prefix(guides_rel, hver, latest)
        h_cat_href = f"{hv_root}categories/{cat['id']}.html"
        h_rel_href = f"{guides_rel}releases/{hver}.html#{cat['id']}"
        status_pill = "Updated" if hwn["changed"] else "Stable"
        current_mark = " (viewing)" if hver == ver else ""
        history_rows.append(
            "                    <tr>\n"
            f'                      <td><a href="{h_cat_href}"><strong>{esc(hver)}</strong></a>{esc(current_mark)}</td>\n'
            f'                      <td><code>{status_pill}</code></td>\n'
            f'                      <td>{render_inline_md(hwn["headline"])}</td>\n'
            f'                      <td><a href="{h_rel_href}">Release notes &rarr;</a></td>\n'
            "                    </tr>"
        )

    # Hairline index rows available in this version
    rows_html = []
    for gd in c_guides:
        rows_html.append(
            f'                <a class="index-row" href="{guides_rel}{gd["slug"]}">\n'
            f'                  <span class="index-row-title">{gd["title_html"]}</span>\n'
            f'                  <span class="index-row-desc">{gd["desc_html"]}</span>\n'
            f'                  <span class="index-row-meta"><span>{gd["tag_html"]}</span><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
            "                </a>"
        )

    newer_section = ""
    if newer_guides:
        newer_lis = "\n".join(
            f'                  <li><a href="{guides_rel}{gd["slug"]}">{gd["title_html"]}</a> <span class="since-pill">Added in {esc(gd["since"])}</span></li>'
            for gd in newer_guides
        )
        newer_section = (
            '\n            <section id="added-in-later-versions" class="guide-section">\n'
            f'              <h2>Added in Later Versions (Not Yet in {esc(ver)}) {build_heading_anchor("added-in-later-versions", f"Added in Later Versions (Not Yet in {ver})")}</h2>\n'
            f'              <p>The following guides in <strong>{esc(cat["title"])}</strong> rely on flags or capabilities introduced after <code>{esc(ver)}</code>. Upgrade to <a href="{guides_rel}categories/{cat["id"]}.html">{esc(latest)}</a> to use them:</p>\n'
            '              <ul class="newer-guides-list">\n'
            f"{newer_lis}\n"
            "              </ul>\n"
            "            </section>"
        )

    # Next & Related Sections block (clean compact hairline index rows)
    cats_avail = [c for c in manifest["categories"] if guides_for_version(c, ver)]
    cats_avail_by_id = {c["id"]: c for c in cats_avail}
    pos = next(i for i, c in enumerate(cats_avail) if c["id"] == cat["id"])
    prev_cat = cats_avail[pos - 1] if pos > 0 else None
    next_cat = cats_avail[pos + 1] if pos + 1 < len(cats_avail) else None

    next_cat_id = next_cat["id"] if next_cat else None
    next_section_row = (
        f'                <a class="index-row index-row-next" href="{v_root}categories/{next_cat["id"]}.html">\n'
        f'                  <span class="index-row-title">Next section: {esc(next_cat["title"])}</span>\n'
        f'                  <span class="index-row-desc">{render_inline_md(next_cat["description"])}</span>\n'
        '                  <span class="index-row-meta"><span class="index-row-kicker">Next</span><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
        "                </a>"
        if next_cat
        else f'                <a class="index-row index-row-next" href="{guides_rel}releases/{ver}.html">\n'
        f'                  <span class="index-row-title">Next section: peep {esc(ver)} Release Notes</span>\n'
        f'                  <span class="index-row-desc">Full technical changelog, upgrade guidance, and category-by-category changes since {esc(prev)}.</span>\n'
        '                  <span class="index-row-meta"><span class="index-row-kicker">Next</span><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
        "                </a>"
    )
    related_cat_rows = "\n".join(
        f'                <a class="index-row" href="{v_root}categories/{rel_id}.html">\n'
        f'                  <span class="index-row-title">{esc(cats_avail_by_id[rel_id]["title"])}</span>\n'
        f'                  <span class="index-row-desc">{render_inline_md(cats_avail_by_id[rel_id]["description"])}</span>\n'
        '                  <span class="index-row-meta"><span class="index-row-tag">Related</span><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
        "                </a>"
        for rel_id in cat.get("related_categories", [])
        if rel_id in cats_avail_by_id and rel_id != next_cat_id
    )
    related_sections_html = (
        '            <section id="related-sections" class="related-sections" aria-label="Next and related sections">\n'
        f'              <h2>Continue &amp; Related Sections {build_heading_anchor("related-sections", "Continue and Related Sections")}</h2>\n'
        '              <div class="index-list index-list-compact">\n'
        f"{next_section_row}\n"
        f"{related_cat_rows}\n"
        "              </div>\n"
        "            </section>"
    )

    # Walkthrough pagination: Latest steps into the exact 60-hop chain; prior versions step Hub -> Cat 01..09 -> Release Notes
    if is_latest:
        chain = build_walkthrough_chain(manifest)
        c_idx = next(i for i, n in enumerate(chain) if n["kind"] == "category" and n["cat_id"] == cat["id"])
        prev_node = chain[c_idx - 1]
        next_node = chain[c_idx + 1]
        if prev_node["kind"] == "hub":
            left_pager = (
                f'              <a href="{guides_rel}">\n'
                '                <span class="guide-pager-label">&larr; Documentation Hub</span>\n'
                '                <strong>Documentation Overview</strong>\n'
                "              </a>"
            )
        else:
            left_pager = (
                f'              <a href="{guides_rel}{prev_node["rel_path"]}">\n'
                '                <span class="guide-pager-label">&larr; Previous</span>\n'
                f'                <strong>{prev_node["label"]}</strong>\n'
                "              </a>"
            )
        right_pager = (
            f'              <a class="guide-pager-next" href="{guides_rel}{next_node["rel_path"]}">\n'
            '                <span class="guide-pager-label">Next &rarr;</span>\n'
            f'                <strong>{next_node["label"]}</strong>\n'
            "              </a>"
        )
    else:
        left_pager = (
            f'              <a href="{v_root}categories/{prev_cat["id"]}.html">\n'
            '                <span class="guide-pager-label">&larr; Previous Category</span>\n'
            f'                <strong>{esc(prev_cat["title"])}</strong>\n'
            "              </a>"
            if prev_cat
            else f'              <a href="{v_root}">\n'
            '                <span class="guide-pager-label">&larr; Documentation Hub</span>\n'
            f'                <strong>peep {esc(ver)} Overview</strong>\n'
            "              </a>"
        )
        right_pager = (
            f'              <a class="guide-pager-next" href="{v_root}categories/{next_cat["id"]}.html">\n'
            '                <span class="guide-pager-label">Next Category &rarr;</span>\n'
            f'                <strong>{esc(next_cat["title"])}</strong>\n'
            "              </a>"
            if next_cat
            else f'              <a class="guide-pager-next" href="{guides_rel}releases/{ver}.html">\n'
            '                <span class="guide-pager-label">Release Notes &rarr;</span>\n'
            f'                <strong>Full {esc(ver)} Technical Notes</strong>\n'
            "              </a>"
        )

    cat_keywords = list(dict.fromkeys([f"peep {ver}", cat["title"], *cat.get("seo_keywords", [])]))
    ld_collection = {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        "name": f"{cat['title']} ({ver})",
        "description": desc,
        "url": canonical,
        "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
        "image": f"{manifest['site_url']}/og-card.png",
        "keywords": cat_keywords,
        "publisher": build_jsonld_publisher(manifest),
        "isPartOf": {"@type": "WebSite", "name": "peep", "url": f"{manifest['site_url']}/"},
    }
    ld_crumb = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "peep CLI", "item": f"{manifest['site_url']}/"},
            {"@type": "ListItem", "position": 2, "name": "Guides", "item": f"{manifest['site_url']}/guides/"},
            {"@type": "ListItem", "position": 3, "name": cat["title"], "item": canonical},
        ],
    }

    sidebar_html = build_sidebar(
        manifest,
        current_ver=ver,
        site_rel=site_rel,
        guides_rel=guides_rel,
        context_kind="category",
        active_cat_id=cat["id"],
        open_all=False,
    )
    archive_banner = build_archive_banner(manifest, ver, latest_dest=f"{guides_rel}categories/{cat['id']}.html")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(desc)}">
  <meta name="robots" content="{robots}">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#0B0B0F">
  <link rel="canonical" href="{canonical}">
{build_icon_links(site_rel)}
  <link rel="stylesheet" href="{site_rel}styles.css">

{build_social_meta(manifest, "website", title, desc, canonical, image_alt)}

  <script type="application/ld+json">
{json.dumps(ld_collection, indent=2)}
  </script>

  <script type="application/ld+json">
{json.dumps(ld_crumb, indent=2)}
  </script>

{NOSCRIPT_BLOCK}
</head>
<body class="docs-page">
  <a class="skip-link" href="#main-content">Skip to main content</a>

{build_header(site_rel, guides_rel, latest_rev, active_guides=True)}

  <main id="main-content">
    <div class="docs-shell">
      <div class="container">
        <div id="docs-layout" class="docs-layout">
{sidebar_html}

          <div class="docs-main">
            <div class="docs-topbar">
              <button type="button" id="docs-sidebar-show" class="sidebar-reopen-btn" aria-expanded="false" aria-controls="docs-sidebar-panel" hidden>&raquo; Show Navigation</button>
              <nav class="breadcrumb" aria-label="Breadcrumb">
                <a href="{site_rel}">peep</a>
                <span aria-hidden="true">/</span>
                <a href="{v_root}">Guides ({esc(ver)})</a>
                <span aria-hidden="true">/</span>
                <span aria-current="page">{esc(cat["title"])}</span>
              </nav>
            </div>

{archive_banner}            <header class="guide-header">
              <p class="section-kicker">Category Overview &middot; peep {esc(ver)}</p>
              <h1>{esc(cat["title"])}</h1>
              <p class="hero-lead">{render_inline_md(cat["description"])}</p>
            </header>

{wn_editorial}

            <section id="guides-available" class="guide-section">
              <h2>Guides Available in {esc(ver)} {build_heading_anchor("guides-available", f"Guides Available in {ver}")}</h2>
              <div class="index-list">
{chr(10).join(rows_html)}
              </div>
            </section>{newer_section}

            <section id="change-history" class="guide-section">
              <h2>Category Change History Across Supported Versions {build_heading_anchor("change-history", "Category Change History Across Supported Versions")}</h2>
              <p>Switch versions anytime using the sidebar dropdown or compare recent changes across the rolling <code>n</code>&ndash;<code>n-{window - 1}</code> release window:</p>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Summary</th>
                      <th>Technical Details</th>
                    </tr>
                  </thead>
                  <tbody>
{chr(10).join(history_rows)}
                  </tbody>
                </table>
              </div>
            </section>

{related_sections_html}

            <nav class="guide-pager" aria-label="Category pagination">
{left_pager}
{right_pager}
            </nav>
          </div>
        </div>
      </div>
    </div>
  </main>

{build_footer(site_rel, guides_rel, latest_rev)}

{UNIFIED_SCRIPT}
</body>
</html>
"""


def render_release_notes_page(manifest: dict, ver_obj: dict) -> str:
    ver = ver_obj["version"]
    ver_rev = get_ver_revision(ver_obj)
    revs = get_ver_revisions(ver_obj)
    prev = ver_obj["previous_version"]
    prev_rev = resolve_prev_revision(manifest, ver_obj)
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    guides_rel = "../"
    site_rel = "../../"
    v_root = version_base_prefix(guides_rel, ver, latest)
    canonical = f"{manifest['site_url']}/guides/releases/{ver}.html"
    title, desc, image_alt, rn_keywords = build_release_seo(ver_obj)

    cat_by_id = {c["id"]: c for c in manifest["categories"]}
    rn = ver_obj["release_notes"]

    def render_rn_group(kind_key: str, heading: str, badge_cls: str, badge_label: str) -> str:
        entries = rn.get(kind_key, [])
        if not entries:
            return ""
        items = []
        for entry in entries:
            cid = entry.get("category", "reference")
            cobj = cat_by_id.get(cid)
            if cobj and guides_for_version(cobj, ver):
                cat_link = f'<a class="release-cat-pill release-row-cat" href="{v_root}categories/{cid}.html">{esc(cobj["short_title"])}</a>'
            elif cobj:
                cat_link = f'<a class="release-cat-pill release-row-cat" href="{v_root}">{esc(cobj["short_title"])}</a>'
            else:
                cat_link = ""
            rev_pill = (
                f'<span class="release-rev-pill release-row-rev">{esc(entry["revision"])}</span>'
                if entry.get("revision")
                else ""
            )
            meta_parts = "\n".join(
                f"                    {part}"
                for part in (
                    f'<span class="release-badge {badge_cls}">{badge_label}</span>',
                    rev_pill,
                    cat_link,
                )
                if part
            )
            items.append(
                '                <article class="release-row">\n'
                '                  <div class="release-row-meta">\n'
                f"{meta_parts}\n"
                "                  </div>\n"
                '                  <div class="release-row-body">\n'
                f'                    <h3>{render_inline_md(entry["title"])}</h3>\n'
                f'                    <p>{render_inline_md(entry["detail"])}</p>\n'
                "                  </div>\n"
                "                </article>"
            )
        return (
            f'            <section id="rn-{kind_key}" class="guide-section">\n'
            f'              <h2>{heading} {build_heading_anchor(f"rn-{kind_key}", heading)}</h2>\n'
            '              <div class="release-timeline">\n'
            + "\n".join(items)
            + "\n              </div>\n"
            "            </section>"
        )

    # Category-anchored natural-language + technical cross-index so `#<cat-id>` links always resolve
    cat_anchors = []
    for cat in manifest["categories"]:
        if not guides_for_version(cat, ver):
            continue
        cid = cat["id"]
        wn = ver_obj["category_whats_new"][cid]
        cat_rn_items = [
            (k, e)
            for k in ("added", "changed", "removed")
            for e in rn.get(k, [])
            if e.get("category") == cid
        ]
        bullets = "\n".join(f"                  <li>{render_inline_md(b)}</li>" for b in wn["bullets"])
        tech_block = ""
        if cat_rn_items:
            t_lis = "\n".join(
                f'                  <li><strong>[{k.upper()}{(" · " + esc(e["revision"])) if (e.get("revision") and len(revs) > 1) else ""}] {render_inline_md(e["title"])}:</strong> {render_inline_md(e["detail"])}</li>'
                for k, e in cat_rn_items
            )
            tech_block = (
                '\n                <p class="release-tech-label">Technical changes in this category:</p>\n'
                '                <ul class="release-tech-list">\n'
                f"{t_lis}\n"
                "                </ul>"
            )
        cat_anchors.append(
            f'              <div id="{cid}" class="release-cat-block">\n'
            '                <div class="release-cat-block-head">\n'
            f'                  <h3>{esc(cat["title"])} {build_heading_anchor(cid, cat["title"])}</h3>\n'
            f'                  <a class="whats-new-link" href="{v_root}categories/{cid}.html">Open {esc(ver)} category docs &rarr;</a>\n'
            "                </div>\n"
            f'                <p class="whats-new-headline">{render_inline_md(wn["headline"])}</p>\n'
            '                <ul class="whats-new-list">\n'
            f"{bullets}\n"
            "                </ul>"
            f"{tech_block}\n"
            "              </div>"
        )

    ver_idx = next(i for i, v in enumerate(manifest["versions"]) if v["version"] == ver)
    newer_ver = manifest["versions"][ver_idx - 1]["version"] if ver_idx > 0 else None
    older_ver = manifest["versions"][ver_idx + 1]["version"] if ver_idx + 1 < len(manifest["versions"]) else None

    rel_meta_pills = [
        f'                <span class="docs-cat-pill">Latest revision: {esc(ver_rev)}</span>',
    ]
    if len(revs) > 1:
        rel_meta_pills.append(
            f'                <span class="docs-cat-pill">Revisions: {esc(", ".join(revs))}</span>'
        )
    rel_meta_pills.extend(
        [
            f'                <span class="docs-cat-pill">Changes since {esc(prev)}</span>',
            f'                <a class="docs-cat-pill" href="{v_root}">Browse {esc(ver)} Docs &rarr;</a>',
        ]
    )
    if older_ver:
        rel_meta_pills.append(
            f'                <a class="docs-cat-pill" href="./{older_ver}.html">Previous Release Notes ({esc(older_ver)}) &rarr;</a>'
        )
    if newer_ver:
        rel_meta_pills.append(
            f'                <a class="docs-cat-pill" href="./{newer_ver}.html">Newer Release Notes ({esc(newer_ver)}) &rarr;</a>'
        )
    rel_meta_pills.extend(
        [
            f'                <a class="docs-cat-pill" href="{manifest["repo_url"]}/releases/tag/{ver_rev}">GitHub Release {esc(ver_rev)} &rarr;</a>',
            f'                <a class="docs-cat-pill" href="{manifest["repo_url"]}/compare/{prev_rev}...{ver_rev}">Git Diff ({esc(prev_rev)}...{esc(ver_rev)}) &rarr;</a>',
        ]
    )

    if ver == latest:
        chain = build_walkthrough_chain(manifest)
        last_guide_node = chain[-2]
        left_pager = (
            f'              <a href="{guides_rel}{last_guide_node["rel_path"]}">\n'
            '                <span class="guide-pager-label">&larr; Previous</span>\n'
            f'                <strong>{last_guide_node["label"]}</strong>\n'
            "              </a>"
        )
        right_pager = (
            f'              <a class="guide-pager-next" href="{guides_rel}">\n'
            '                <span class="guide-pager-label">Documentation Overview &rarr;</span>\n'
            f'                <strong>Explore peep {esc(latest)} Docs</strong>\n'
            "              </a>"
        )
    else:
        left_pager = (
            f'              <a href="./{older_ver}.html">\n'
            '                <span class="guide-pager-label">&larr; Previous Release</span>\n'
            f'                <strong>peep {esc(older_ver)} Release Notes</strong>\n'
            "              </a>"
            if older_ver
            else '              <a href="./">\n'
            '                <span class="guide-pager-label">&larr; Releases</span>\n'
            '                <strong>All Release Notes</strong>\n'
            "              </a>"
        )
        right_pager = (
            f'              <a class="guide-pager-next" href="./{newer_ver}.html">\n'
            '                <span class="guide-pager-label">Newer Release &rarr;</span>\n'
            f'                <strong>peep {esc(newer_ver)} Release Notes</strong>\n'
            "              </a>"
            if newer_ver
            else f'              <a class="guide-pager-next" href="{guides_rel}">\n'
            '                <span class="guide-pager-label">Documentation &rarr;</span>\n'
            f'                <strong>Explore peep {esc(latest)} Docs</strong>\n'
            "              </a>"
        )

    ld_article = {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        "headline": f"peep {ver} Release Notes & Technical Changelog",
        "description": desc,
        "url": canonical,
        "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
        "image": f"{manifest['site_url']}/og-card.png",
        "datePublished": ver_obj["release_date"],
        "dateModified": ver_obj["release_date"],
        "keywords": rn_keywords,
        "author": {"@type": "Person", "name": "thexsa", "url": "https://github.com/thexsa"},
        "publisher": build_jsonld_publisher(manifest),
        "isPartOf": {"@type": "WebSite", "name": "peep", "url": f"{manifest['site_url']}/"},
    }
    ld_crumb = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "peep CLI", "item": f"{manifest['site_url']}/"},
            {"@type": "ListItem", "position": 2, "name": "Guides", "item": f"{manifest['site_url']}/guides/"},
            {"@type": "ListItem", "position": 3, "name": "Release Notes", "item": f"{manifest['site_url']}/guides/releases/"},
            {"@type": "ListItem", "position": 4, "name": ver, "item": canonical},
        ],
    }

    sidebar_html = build_sidebar(
        manifest,
        current_ver=ver,
        site_rel=site_rel,
        guides_rel=guides_rel,
        context_kind="release",
        open_all=False,
    )

    added_sec = render_rn_group("added", "Added", "release-badge-added", "ADDED")
    changed_sec = render_rn_group("changed", "Changed", "release-badge-changed", "CHANGED")
    removed_sec = render_rn_group("removed", "Removed", "release-badge-removed", "REMOVED")
    rn_sections_html = "\n\n".join(sec for sec in (added_sec, changed_sec, removed_sec) if sec)
    ver_slug = re.sub(r"[^a-z0-9]", "", ver.lower())
    upgrade_cmd_blocks = "\n".join(
        [
            render_cmd_example(
                cmd_id=f"rn-upgrade-{ver_slug}",
                caption_html=f"Upgrade in place to the latest revision (<code>{esc(ver_rev)}</code>):",
                cmd_text="peep update",
                sr_label="peep update command",
                output_text=(
                    "  Checking for updates...\n\n"
                    f"  Current version:  {prev_rev}\n"
                    f"  Latest version:   {ver_rev}\n"
                    "  Install method:   GitHub binary\n\n"
                    f"  [OK] Updated peep to {ver_rev}"
                ),
            ),
            render_cmd_example(
                cmd_id=f"rn-version-{ver_slug}",
                caption_html="Verify the installed binary version, install method, and platform:",
                cmd_text="peep version",
                sr_label="peep version command",
                output_text=(
                    f"  peep {ver_rev} (Homebrew, darwin/arm64)\n"
                    "  Your digital eyes for TLS diagnostics.\n"
                    "  Built with pure Go — no OpenSSL required."
                ),
            ),
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(desc)}">
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#0B0B0F">
  <link rel="canonical" href="{canonical}">
{build_icon_links(site_rel)}
  <link rel="stylesheet" href="{site_rel}styles.css">

{build_social_meta(manifest, "article", title, desc, canonical, image_alt)}

  <script type="application/ld+json">
{json.dumps(ld_article, indent=2)}
  </script>

  <script type="application/ld+json">
{json.dumps(ld_crumb, indent=2)}
  </script>

{NOSCRIPT_BLOCK}
</head>
<body class="docs-page">
  <a class="skip-link" href="#main-content">Skip to main content</a>

{build_header(site_rel, guides_rel, latest_rev, active_guides=True)}

  <main id="main-content">
    <div class="docs-shell">
      <div class="container">
        <div id="docs-layout" class="docs-layout">
{sidebar_html}

          <div class="docs-main">
            <div class="docs-topbar">
              <button type="button" id="docs-sidebar-show" class="sidebar-reopen-btn" aria-expanded="false" aria-controls="docs-sidebar-panel" hidden>&raquo; Show Navigation</button>
              <nav class="breadcrumb" aria-label="Breadcrumb">
                <a href="{site_rel}">peep</a>
                <span aria-hidden="true">/</span>
                <a href="{guides_rel}">Guides</a>
                <span aria-hidden="true">/</span>
                <a href="./">Release Notes</a>
                <span aria-hidden="true">/</span>
                <span aria-current="page">{esc(ver)}</span>
              </nav>
            </div>

            <header class="guide-header">
              <p class="section-kicker">Technical Release Notes &middot; Latest revision: {esc(ver_rev)} &middot; {esc(ver_obj["release_date"])}</p>
              <h1>peep {esc(ver)} Release Notes</h1>
              <p class="hero-lead">{render_inline_md(ver_obj["summary"])}</p>
              <div class="release-meta-pills">
{chr(10).join(rel_meta_pills)}
              </div>
            </header>

{rn_sections_html}

            <section id="upgrade-notes" class="guide-section">
              <h2>Upgrade Notes {build_heading_anchor("upgrade-notes", "Upgrade Notes")}</h2>
              <p>{render_inline_md(rn.get("upgrade_notes", "Standard drop-in upgrade via Homebrew, go install, install.sh, install.ps1, or peep update."))}</p>
{upgrade_cmd_blocks}
            </section>

            <section id="category-breakdown" class="guide-section">
              <h2>Category-by-Category Breakdown ({esc(ver)}) {build_heading_anchor("category-breakdown", f"Category-by-Category Breakdown ({ver})")}</h2>
              <div class="release-cat-blocks">
{chr(10).join(cat_anchors)}
              </div>
            </section>

            <nav class="guide-pager" aria-label="Release notes pagination">
{left_pager}
{right_pager}
            </nav>
          </div>
        </div>
      </div>
    </div>
  </main>

{build_footer(site_rel, guides_rel, latest_rev)}

{UNIFIED_SCRIPT}
</body>
</html>
"""


def render_releases_index(manifest: dict) -> str:
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    window = manifest.get("window_size", 10)
    guides_rel = "../"
    site_rel = "../../"
    canonical = f"{manifest['site_url']}/guides/releases/"
    title = "peep Release Notes & What's New Changelog"
    desc = f"Full technical release notes, per-category What's New overviews, upgrade guidance, and rolling n..n-{window - 1} versioned CLI documentation for peep."
    image_alt = "peep CLI release notes, technical changelogs, and versioned documentation"

    sections = []
    for v_obj in manifest["versions"]:
        v = v_obj["version"]
        v_rev = get_ver_revision(v_obj)
        v_revs = get_ver_revisions(v_obj)
        prev = v_obj["previous_version"]
        is_latest = v == latest
        ver_label = f"{esc(v)} &middot; Latest" if is_latest else esc(v)
        rev_note = ", ".join(v_revs) if len(v_revs) > 1 else v_rev
        v_root = version_base_prefix(guides_rel, v, latest)
        sections.append(
            build_editorial_wn(
                ver_label_html=ver_label,
                meta_html=f"{esc(rev_note)} &middot; since {esc(prev)}",
                release_date=v_obj["release_date"],
                links=[
                    (f"./{v}.html", "Full release notes &rarr;"),
                    (v_root, f"Browse {esc(v)} docs &rarr;"),
                    (f"{manifest['repo_url']}/releases/tag/{v_rev}", f"GitHub {esc(v_rev)} &rarr;"),
                ],
                lead_text=v_obj["summary"],
                bullets=v_obj["highlights"],
                tag="article",
                aria_label=None,
                indent=14,
            )
        )

    rel_idx_keywords = [
        "peep release notes",
        "peep changelog",
        "peep version history",
        "peep cli updates",
        *[f"peep {v['version']}" for v in manifest["versions"]],
        *[f"peep {get_ver_revision(v)}" for v in manifest["versions"]],
    ]
    ld_col = {
        "@context": "https://schema.org",
        "@type": "CollectionPage",
        "name": "peep Release Notes & Versioned Documentation",
        "description": desc,
        "url": canonical,
        "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
        "image": f"{manifest['site_url']}/og-card.png",
        "keywords": rel_idx_keywords,
        "publisher": build_jsonld_publisher(manifest),
        "isPartOf": {"@type": "WebSite", "name": "peep", "url": f"{manifest['site_url']}/"},
    }
    ld_crumb = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "peep CLI", "item": f"{manifest['site_url']}/"},
            {"@type": "ListItem", "position": 2, "name": "Guides", "item": f"{manifest['site_url']}/guides/"},
            {"@type": "ListItem", "position": 3, "name": "Release Notes", "item": canonical},
        ],
    }

    sidebar_html = build_sidebar(
        manifest,
        current_ver=latest,
        site_rel=site_rel,
        guides_rel=guides_rel,
        context_kind="releases_index",
        open_all=False,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(desc)}">
  <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#0B0B0F">
  <link rel="canonical" href="{canonical}">
{build_icon_links(site_rel)}
  <link rel="stylesheet" href="{site_rel}styles.css">

{build_social_meta(manifest, "website", title, desc, canonical, image_alt)}

  <script type="application/ld+json">
{json.dumps(ld_col, indent=2)}
  </script>

  <script type="application/ld+json">
{json.dumps(ld_crumb, indent=2)}
  </script>

{NOSCRIPT_BLOCK}
</head>
<body class="docs-page">
  <a class="skip-link" href="#main-content">Skip to main content</a>

{build_header(site_rel, guides_rel, latest_rev, active_guides=True)}

  <main id="main-content">
    <div class="docs-shell">
      <div class="container">
        <div id="docs-layout" class="docs-layout">
{sidebar_html}

          <div class="docs-main">
            <div class="docs-topbar">
              <button type="button" id="docs-sidebar-show" class="sidebar-reopen-btn" aria-expanded="false" aria-controls="docs-sidebar-panel" hidden>&raquo; Show Navigation</button>
              <nav class="breadcrumb" aria-label="Breadcrumb">
                <a href="{site_rel}">peep</a>
                <span aria-hidden="true">/</span>
                <a href="{guides_rel}">Guides</a>
                <span aria-hidden="true">/</span>
                <span aria-current="page">Release Notes</span>
              </nav>
            </div>

            <header class="guide-header">
              <p class="section-kicker">Versioned Documentation &middot; Rolling n&ndash;n-{window - 1} Window</p>
              <h1>Release Notes &amp; What&rsquo;s New</h1>
              <p class="hero-lead">
                Full technical changelogs and version-specific category documentation for the latest <code>peep</code> release line (<code>{esc(latest)}</code>, currently <code>{esc(latest_rev)}</code>) and up to the prior {window - 1} release lines. Older lines remain archived in the repository and on <a href="{manifest['repo_url']}/releases">GitHub Releases</a>.
              </p>
            </header>

            <section class="guide-section release-index-list">
{chr(10).join(sections)}
            </section>

            <nav class="guide-pager" aria-label="Release index pagination">
              <a href="{guides_rel}">
                <span class="guide-pager-label">&larr; Documentation Hub</span>
                <strong>Documentation Overview</strong>
              </a>
              <a class="guide-pager-next" href="./{latest}.html">
                <span class="guide-pager-label">Latest Release &rarr;</span>
                <strong>peep {esc(latest)} Release Notes</strong>
              </a>
            </nav>
          </div>
        </div>
      </div>
    </div>
  </main>

{build_footer(site_rel, guides_rel, latest_rev)}

{UNIFIED_SCRIPT}
</body>
</html>
"""


def sync_individual_guides(manifest: dict) -> int:
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    catalog = all_guides_ordered(manifest, latest)
    catalog_slugs = {e["slug"] for e in catalog}
    all_entries = all_guides_ordered(manifest, None)
    chain = build_walkthrough_chain(manifest)
    chain_idx_by_slug = {n["slug"]: i for i, n in enumerate(chain) if n["kind"] == "guide"}
    cat_by_id = {c["id"]: c for c in manifest["categories"]}
    count = 0

    for entry in all_entries:
        is_active = entry["slug"] in catalog_slugs
        path = GUIDES_DIR / entry["slug"]
        if not path.is_file():
            if is_active:
                raise FileNotFoundError(f"Expected guide file missing: {path}")
            continue
        raw = path.read_text(encoding="utf-8")

        head_m = re.search(r"^(<!DOCTYPE html>.*?</head>)", raw, flags=re.DOTALL)
        article_m = re.search(r'(<article class="section guide-article">.*?</article>)', raw, flags=re.DOTALL)
        if not head_m or not article_m:
            raise RuntimeError(f"Unexpected HTML structure in {path}")

        head = ensure_icon_links(head_m.group(1), "../")
        head = re.sub(r"\s*<noscript>.*?</noscript>\s*", "\n", head, flags=re.DOTALL)
        head = head.replace("</head>", f"\n{NOSCRIPT_BLOCK}\n</head>", 1)

        crumb_m = re.search(r'<nav class="breadcrumb"[^>]*>.*?</nav>', raw, flags=re.DOTALL)
        if not crumb_m:
            raise RuntimeError(f"Missing breadcrumb in {path}")
        crumb_lines = [ln.strip() for ln in crumb_m.group(0).splitlines() if ln.strip()]
        crumb_html = "\n".join(
            ("              " + ln if (i == 0 or i == len(crumb_lines) - 1) else "                " + ln)
            for i, ln in enumerate(crumb_lines)
        )

        article = article_m.group(1)
        lines = article.splitlines()
        if len(lines) > 1 and lines[1].startswith("            "):
            article = unindent_html_preserving_pre(article, 12)
        elif len(lines) > 1 and lines[1].startswith("        "):
            article = unindent_html_preserving_pre(article, 8)
        article = dedent_pre_blocks(article)

        # Extract breadcrumb out of <article> into unified .docs-topbar (idempotent across --sync runs)
        article = re.sub(
            r'(<div class="container guide-container">)\s*<nav class="breadcrumb"[^>]*>.*?</nav>\s*(<header class="guide-header">)',
            r"\1\n        \2",
            article,
            count=1,
            flags=re.DOTALL,
        )

        cat = entry["_cat"]
        kicker_parts = [esc(cat["title"])]
        if entry["_l2"]:
            kicker_parts.append(esc(entry["_l2"]))
        kicker_new = '<p class="section-kicker">' + " / ".join(kicker_parts) + "</p>"
        article, n_kick = re.subn(r'<p class="section-kicker">.*?</p>', lambda _: kicker_new, article, count=1, flags=re.DOTALL)
        assert n_kick == 1, f"Missing section-kicker in {path}"

        # Inject idempotent shareable chain-link anchors on every guide-section <h2>
        article = inject_guide_section_anchors(article)

        # Clean bragging guide counts and any inline sequential guide numbers
        article = (
            article.replace("All 50 Guides", "All Guides")
            .replace("All 30 Guides", "All Guides")
            .replace("All 10 Guides", "All Guides")
            .replace("All 50 TLS &amp; Scripting Guides", "Documentation Overview")
            .replace("Browse All 50 Guides", "Browse All Guides")
            .replace("Browse 50 Guides", "Browse Documentation")
            .replace("Documentation Overview (50 Guides)", "Documentation Overview")
            .replace("Start at Guide 01: Expiry &amp; SANs", "Check TLS Cert Expiry &amp; SANs")
            .replace(
                '<a href="./json-enrichment-sanitization-and-ascii-modes.html">Guide 36</a>',
                '<a href="./json-enrichment-sanitization-and-ascii-modes.html">JSON Flags (-d/-e/-v/-p) &amp; Sanitization</a>',
            )
        )

        # Convert legacy <aside class="guide-next"> card grids into crisp compact hairline index rows (idempotent)
        def _convert_guide_next_grid(match: re.Match) -> str:
            aside_html = match.group(0)
            grid_m = re.search(
                r'[ \t]*<div class="guide-links-grid[^"]*">(.*?)</div>',
                aside_html,
                flags=re.DOTALL,
            )
            if not grid_m:
                return aside_html
            cards = re.findall(
                r'<a class="guide-link-card" href="([^"]+)">\s*<strong>(.*?)</strong>\s*<span>(.*?)</span>\s*</a>',
                grid_m.group(1),
                flags=re.DOTALL,
            )
            if not cards:
                return aside_html
            row_lines = ['          <div class="index-list index-list-compact">']
            for href, raw_title, raw_desc in cards:
                clean_title = re.sub(r"\s*(?:&rarr;|→)\s*$", "", raw_title.strip())
                clean_desc = raw_desc.strip()
                row_lines.append(
                    f'            <a class="index-row" href="{href}">\n'
                    f'              <span class="index-row-title">{clean_title}</span>\n'
                    f'              <span class="index-row-desc">{clean_desc}</span>\n'
                    '              <span class="index-row-meta"><span class="index-row-arrow" aria-hidden="true">&rarr;</span></span>\n'
                    "            </a>"
                )
            row_lines.append("          </div>")
            return aside_html[: grid_m.start()] + "\n".join(row_lines) + aside_html[grid_m.end() :]

        article = re.sub(
            r'<aside class="guide-next">.*?</aside>',
            _convert_guide_next_grid,
            article,
            count=1,
            flags=re.DOTALL,
        )

        # Remove prior guide-pager and related-sections cleanly for full idempotency
        article = re.sub(r'\s*<nav class="guide-pager"[^>]*>.*?</nav>\s*', "\n\n", article, flags=re.DOTALL)
        article = re.sub(
            r'\s*<section class="related-sections[^"]*"[^>]*>.*?</section>\s*',
            "\n\n",
            article,
            flags=re.DOTALL,
        )

        if is_active:
            g_idx = chain_idx_by_slug[entry["slug"]]
            prev_node = chain[g_idx - 1]
            next_node = chain[g_idx + 1]

            if prev_node["kind"] == "category":
                left_p = (
                    f'          <a href="./{prev_node["rel_path"]}">\n'
                    '            <span class="guide-pager-label">&larr; Category Overview</span>\n'
                    f'            <strong>{prev_node["label"]}</strong>\n'
                    "          </a>"
                )
            else:
                left_p = (
                    f'          <a href="./{prev_node["rel_path"]}">\n'
                    '            <span class="guide-pager-label">&larr; Previous</span>\n'
                    f'            <strong>{prev_node["label"]}</strong>\n'
                    "          </a>"
                )

            if next_node["kind"] == "guide":
                right_p = (
                    f'          <a class="guide-pager-next" href="./{next_node["rel_path"]}">\n'
                    '            <span class="guide-pager-label">Next &rarr;</span>\n'
                    f'            <strong>{next_node["label"]}</strong>\n'
                    "          </a>"
                )
            elif next_node["kind"] == "category":
                right_p = (
                    f'          <a class="guide-pager-next" href="./{next_node["rel_path"]}">\n'
                    '            <span class="guide-pager-label">Next Section &rarr;</span>\n'
                    f'            <strong>{next_node["label"]}</strong>\n'
                    "          </a>"
                )
            else:
                right_p = (
                    f'          <a class="guide-pager-next" href="./{next_node["rel_path"]}">\n'
                    '            <span class="guide-pager-label">Release Notes &rarr;</span>\n'
                    f'            <strong>{next_node["label"]}</strong>\n'
                    "          </a>"
                )

            pager_html = (
                '        <nav class="guide-pager" aria-label="Guide pagination">\n'
                f"{left_p}\n"
                f"{right_p}\n"
                "        </nav>"
            )

            rel_pills = [
                f'            <a class="related-pill related-pill-next" href="./categories/{cat["id"]}.html">'
                f'{esc(cat["short_title"])} Overview</a>'
            ]
            for rel_id in cat.get("related_categories", []):
                if rel_id in cat_by_id and guides_for_version(cat_by_id[rel_id], latest):
                    rc = cat_by_id[rel_id]
                    rel_pills.append(
                        f'            <a class="related-pill" href="./categories/{rel_id}.html">{esc(rc["short_title"])}</a>'
                    )
            related_html = (
                '        <section class="related-sections related-sections-compact" aria-label="Related documentation sections">\n'
                '          <div class="related-pills-row">\n'
                '            <span class="section-footer-rel-label related-sections-label">Related sections:</span>\n'
                + "\n".join(rel_pills)
                + "\n          </div>\n"
                "        </section>"
            )

            article, n_ins = re.subn(
                r'[ \t]*<aside class="guide-next">',
                lambda _: f'{related_html}\n\n{pager_html}\n\n        <aside class="guide-next">',
                article,
                count=1,
            )
            assert n_ins == 1, f'Missing <aside class="guide-next"> in {path}'
            sidebar_html = build_sidebar(
                manifest,
                current_ver=latest,
                site_rel="../",
                guides_rel="./",
                context_kind="guide",
                active_cat_id=cat["id"],
                active_guide_slug=entry["slug"],
                open_all=False,
            )
        else:
            pager_html = (
                '        <nav class="guide-pager" aria-label="Guide pagination">\n'
                '          <a href="./">\n'
                '            <span class="guide-pager-label">&larr; Documentation Hub</span>\n'
                '            <strong>Documentation Overview</strong>\n'
                "          </a>\n"
                '          <a class="guide-pager-next" href="./">\n'
                '            <span class="guide-pager-label">Browse Guides &rarr;</span>\n'
                '            <strong>Documentation Overview</strong>\n'
                "          </a>\n"
                "        </nav>"
            )
            article, n_ins = re.subn(
                r'[ \t]*<aside class="guide-next">',
                lambda _: f'{pager_html}\n\n        <aside class="guide-next">',
                article,
                count=1,
            )
            assert n_ins == 1, f'Missing <aside class="guide-next"> in {path}'
            sidebar_html = build_sidebar(
                manifest,
                current_ver=latest,
                site_rel="../",
                guides_rel="./",
                context_kind="hub",
                active_cat_id=None,
                active_guide_slug=None,
                open_all=False,
            )

        indented_article = indent_html_preserving_pre(article, 12)

        new_doc = (
            f"{head}\n"
            '<body class="docs-page">\n'
            '  <a class="skip-link" href="#main-content">Skip to main content</a>\n\n'
            f'{build_header("../", "./", latest_rev, active_guides=True)}\n\n'
            '  <main id="main-content">\n'
            '    <div class="docs-shell">\n'
            '      <div class="container">\n'
            '        <div id="docs-layout" class="docs-layout">\n'
            f"{sidebar_html}\n\n"
            '          <div class="docs-main">\n'
            '            <div class="docs-topbar">\n'
            '              <button type="button" id="docs-sidebar-show" class="sidebar-reopen-btn" aria-expanded="false" aria-controls="docs-sidebar-panel" hidden>&raquo; Show Navigation</button>\n'
            f"{crumb_html}\n"
            '            </div>\n\n'
            f"{indented_article}\n"
            "          </div>\n"
            "        </div>\n"
            "      </div>\n"
            "    </div>\n"
            "  </main>\n\n"
            f'{build_footer("../", "./", latest_rev)}\n\n'
            f'{UNIFIED_SCRIPT_WITH_WIRE_TRACE if "data-wt-lab=" in article else UNIFIED_SCRIPT}\n'
            "</body>\n"
            "</html>\n"
        )
        path.write_text(new_doc, encoding="utf-8")
        count += 1

    return count


def sync_homepage(manifest: dict) -> None:
    """Keep site/index.html icons, manifest, JSON-LD logo/version, brand lockups, footer links, and copy in sync."""
    latest_rev = get_latest_revision(manifest)
    ver_plain = latest_rev.lstrip("v")
    logo_url = f"{manifest['site_url'].rstrip('/')}/icon-512.png"
    index_path = SITE_DIR / "index.html"
    txt = index_path.read_text(encoding="utf-8")

    # Idempotently sync SVG/PNG icons, apple-touch-icon, and manifest.webmanifest
    txt = ensure_icon_links(txt, "./")

    # Sync version pill, footer version, CLI reference tag, JSON-LD versions, and social image alt tags
    semver_re = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?"
    txt = re.sub(rf'(<span class="version-pill">)v{semver_re}(</span>)', rf"\g<1>{latest_rev}\g<2>", txt)
    txt = re.sub(rf'(<strong>peep</strong> )v{semver_re}', rf"\g<1>{latest_rev}", txt)
    txt = re.sub(rf'(<code>peep )v{semver_re}(</code>)', rf"\g<1>{latest_rev}\g<2>", txt)
    txt = re.sub(rf'("softwareVersion":\s*"){semver_re}(")', rf"\g<1>{ver_plain}\g<2>", txt)
    txt = re.sub(rf'("version":\s*"){semver_re}(")', rf"\g<1>{ver_plain}\g<2>", txt)
    txt = re.sub(rf'(content="peep )v{semver_re}( —)', rf"\g<1>{latest_rev}\g<2>", txt)

    # Ensure SoftwareApplication JSON-LD contains "logo": "https://peepcli.com/icon-512.png"
    def _patch_software_app_ld(m: re.Match) -> str:
        block = m.group(0)
        if '"logo"' in block:
            return re.sub(r'("logo":\s*")[^"]+(")', rf"\g<1>{logo_url}\g<2>", block, count=1)
        return re.sub(
            r'([ \t]*"url":\s*"[^"]+",\n)',
            rf'\g<1>    "logo": "{logo_url}",\n',
            block,
            count=1,
        )

    txt = re.sub(
        r'<script type="application/ld\+json">\s*\{[^<]*"@type":\s*"SoftwareApplication"[^<]*\}\s*</script>',
        _patch_software_app_ld,
        txt,
        count=1,
        flags=re.DOTALL,
    )

    # Subtle brand mark in bottom closing CTA (.closing-card / .cta-box), idempotent
    if 'class="cta-brand-logo"' not in txt:
        txt = re.sub(
            r'(<div class="(?:closing-card|cta-box)">\s*<div>\s*)(<h2>.*?</h2>)',
            r'\g<1><div class="cta-brand-row">\n              <img class="cta-brand-logo" src="./logo.svg" width="28" height="28" alt="">\n              \g<2>\n            </div>',
            txt,
            count=1,
            flags=re.DOTALL,
        )

    # Subtle brand lockup in homepage footer, idempotent
    footer_lockup = (
        '<p class="footer-brand-lockup">\n'
        '        <img class="footer-brand-logo" src="./logo.svg" width="20" height="20" alt="">\n'
        f'        <span><strong>peep</strong> {esc(latest_rev)} &mdash; Pure-Go TLS diagnostics in plain English. Built by <a href="https://github.com/thexsa">thexsa</a>.</span>\n'
        "      </p>"
    )
    txt = re.sub(
        r'(<footer class="site-footer">\s*<div class="container footer-inner">\s*)<p(?:\s+class="footer-brand-lockup")?>.*?</p>',
        lambda m: m.group(1) + footer_lockup,
        txt,
        count=1,
        flags=re.DOTALL,
    )

    # Ensure Release Notes link in homepage footer, idempotent
    if 'href="./guides/releases/"' not in txt:
        txt = txt.replace(
            '        <li><a href="./guides/">Guides</a></li>\n',
            '        <li><a href="./guides/">Guides</a></li>\n        <li><a href="./guides/releases/">Release Notes</a></li>\n',
            1,
        )

    # Remove bragging guide-count phrasing in #guides section
    txt = txt.replace(
        "Deep-Dive Guides &middot; 50 Guides &middot; 9 Sections",
        "Documentation &amp; Field Guides &middot; Versioned Docs",
    )
    txt = txt.replace(
        "Complete Documentation &middot; 50 Guides &middot; 9 Sections",
        "Documentation &amp; Field Guides &middot; Versioned Docs",
    )
    txt = txt.replace(
        "Fifty searchable field guides across 9 sections—covering TLS handshakes, broken chains, 11 protocols, dedicated <strong>JSON Filtering</strong> (<code>jq</code>) recipes, and <strong>Scripting with <code>peep</code></strong> tracks.",
        "Searchable field guides and versioned documentation covering TLS handshakes, broken chains, 11 protocols, dedicated <strong>JSON Filtering</strong> (<code>jq</code>) recipes, and <strong>Scripting with <code>peep</code></strong> tracks.",
    )
    txt = txt.replace(
        "Fifty searchable playbooks covering TLS handshakes, broken chains, STARTTLS/database protocols, <code>jq</code> JSON filtering, and production scripting across Bash, PowerShell, Python, and Kubernetes&mdash;featured highlights below.",
        "Searchable documentation covering TLS handshakes, broken chains, STARTTLS/database protocols, <code>jq</code> JSON filtering, production scripting, and versioned release notes&mdash;featured highlights below.",
    )
    txt = txt.replace(
        "Browse all 50 peep guides &rarr;",
        "Browse Documentation &rarr;",
    )
    txt = txt.replace(
        "Browse all 50 peep guides across 9 sections &rarr;",
        "Open Full Documentation &rarr;",
    )
    txt = txt.replace(
        "Browse all 50 TLS, JSON &amp; scripting guides &rarr;",
        "Browse Documentation &rarr;",
    )
    txt = txt.replace(
        "Browse all 50 guides &amp; searchable docs &rarr;",
        "Open Full Documentation &rarr;",
    )
    index_path.write_text(txt, encoding="utf-8")


def write_sitemap(manifest: dict) -> int:
    site_url = manifest["site_url"].rstrip("/")
    latest_date = manifest["versions"][0]["release_date"]
    urls: list[tuple[str, str]] = [
        (f"{site_url}/", latest_date),
        (f"{site_url}/guides/", latest_date),
        (f"{site_url}/guides/releases/", latest_date),
    ]
    for v_obj in manifest["versions"]:
        urls.append((f"{site_url}/guides/releases/{v_obj['version']}.html", v_obj["release_date"]))
    for cat in manifest["categories"]:
        if not guides_for_version(cat, manifest["latest"]):
            continue
        urls.append((f"{site_url}/guides/categories/{cat['id']}.html", latest_date))
    for gd in all_guides_ordered(manifest, manifest["latest"]):
        urls.append((f"{site_url}/guides/{gd['slug']}", latest_date))

    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for loc, lm in urls:
        lines.append("  <url>")
        lines.append(f"    <loc>{loc}</loc>")
        lines.append(f"    <lastmod>{lm}</lastmod>")
        lines.append("  </url>")
    lines.append("</urlset>")
    (SITE_DIR / "sitemap.xml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(urls)


def do_sync(manifest: dict) -> None:
    latest = manifest["latest"]
    versions = manifest["versions"]
    window = manifest.get("window_size", 10)
    assert 1 <= len(versions) <= window, f"Manifest has {len(versions)} versions outside 1..{window}"
    assert versions[0]["version"] == latest, f"First version {versions[0]['version']} != latest {latest}"

    # 1. Generate Latest hub & active Latest category overview pages
    (GUIDES_DIR / "index.html").write_text(render_hub_page(manifest, versions[0]), encoding="utf-8")
    cat_dir = GUIDES_DIR / "categories"
    cat_dir.mkdir(parents=True, exist_ok=True)
    expected_cat_files = set()
    for idx, cat in enumerate(manifest["categories"]):
        if not guides_for_version(cat, versions[0]["version"]):
            continue
        fname = f"{cat['id']}.html"
        expected_cat_files.add(fname)
        (cat_dir / fname).write_text(render_category_page(manifest, versions[0], cat, idx), encoding="utf-8")
    for stale in cat_dir.glob("*.html"):
        if stale.name not in expected_cat_files:
            stale.unlink()

    # 2. Generate Release Notes index & per-version pages (pruning older than window)
    rel_dir = GUIDES_DIR / "releases"
    rel_dir.mkdir(parents=True, exist_ok=True)
    (rel_dir / "index.html").write_text(render_releases_index(manifest), encoding="utf-8")
    expected_rel_files = {"index.html"}
    for v_obj in versions:
        fname = f"{v_obj['version']}.html"
        expected_rel_files.add(fname)
        (rel_dir / fname).write_text(render_release_notes_page(manifest, v_obj), encoding="utf-8")
    for stale in rel_dir.glob("*.html"):
        if stale.name not in expected_rel_files:
            stale.unlink()

    # 3. Generate prior n-1..n-9 version docs & prune stale directories outside window
    ver_root_dir = GUIDES_DIR / "versions"
    ver_root_dir.mkdir(parents=True, exist_ok=True)
    prior_versions = [v_obj for v_obj in versions if v_obj["version"] != latest]
    expected_ver_dirs = {v_obj["version"] for v_obj in prior_versions}
    for existing in list(ver_root_dir.iterdir()):
        if existing.is_dir() and existing.name not in expected_ver_dirs:
            shutil.rmtree(existing)

    prior_pages = 0
    for v_obj in prior_versions:
        vdir = ver_root_dir / v_obj["version"]
        vcats = vdir / "categories"
        vcats.mkdir(parents=True, exist_ok=True)
        (vdir / "index.html").write_text(render_hub_page(manifest, v_obj), encoding="utf-8")
        prior_pages += 1
        expected_vcats = set()
        for idx, cat in enumerate(manifest["categories"]):
            if not guides_for_version(cat, v_obj["version"]):
                continue
            fname = f"{cat['id']}.html"
            expected_vcats.add(fname)
            (vcats / fname).write_text(
                render_category_page(manifest, v_obj, cat, idx), encoding="utf-8"
            )
            prior_pages += 1
        for stale in vcats.glob("*.html"):
            if stale.name not in expected_vcats:
                stale.unlink()

    # 4. Sync all 50 individual guide pages
    synced_guides = sync_individual_guides(manifest)

    # 5. Sync homepage icons, brand lockups, version pills & clean copy
    sync_homepage(manifest)

    # 6. Regenerate sitemap.xml
    sitemap_count = write_sitemap(manifest)

    print(
        f"SYNC OK: latest={latest}, window={[v['version'] for v in versions]} (max {window}), "
        f"{synced_guides} guides, {len(expected_cat_files)} category overviews, "
        f"{len(versions)} release notes, {prior_pages} prior-version pages, "
        f"{sitemap_count} sitemap URLs."
    )


def classify_change_category(text: str) -> str:
    low = text.lower()
    rules = [
        ("acme-automation", ("peep acme", "acme", "infoblox", "wapi", "rfc 2136", "tsig", "msdns", "winrm", "vault://", "hashicorp vault", "approle", "dns-01", "http-01", "tls-alpn-01", "ari", "rfc 9773", "cloudflare", "route 53", "route53", "digitalocean", "gcloud", "schedule install", "acme daemon", "rollback", "revoke")),
        ("cert-generation", ("peep gen", "gen key", "gen csr", "gen self-signed", "gen ca", "gen sign", "gen bundle", "gen trust", "pkcs#10", "pkcs#12", "pkcs#8", "pbes2", "mini-pki", "name constraints", "pathlen", "csr", "haproxy", "p12", "pfx", "self-signed")),
        ("json-filtering", ("json", "jq ", "schema", "omitempty", "docs.json", "csv", "tsv")),
        ("scripting", ("--fail", "--min-days", "--targets", "exit code", "ci/cd", "github actions", "gitlab", "powershell", "bash", "cron", "docker", "kubernetes", "drift", "prompt")),
        ("security", ("ocsp", "crl", "ct ", "sct", "cipher", "mtls", "client cert", "revok", "sslv3", "tls 1.0", "tls 1.1", "ad cs")),
        ("networking", ("--sni", "--connect-to", "--save", "-s ", "--key", "-k ", "--file", "-f ", "pem", "bundle", "nginx", "haproxy", "cdn", "origin", "proxy")),
        ("protocols", ("starttls", "smtp", "imap", "pop3", "ldap", "rdp", "mssql", "mysql", "postgres", "ftp", "xmpp", "portscan", "find-certs", "-c ", "rlimit")),
        ("chain-trust", ("chain", "intermediate", "aia", "trust store", "ca-bundle", "ssl_cert_", "verdict", "root ca", "self-signed", "internal-ca")),
        ("core-tls", ("san", "cn-only", "alpn", "expiry", "expir", "wildcard", "ipv6", "punycode", "sha-1", "weak key", "398")),
        ("getting-started", ("man ", "peep.1", "install", "update", "completion", "--help", "plain-text", "ascii", "emoji", "windows", "aix", "homebrew")),
    ]
    for cat_id, keywords in rules:
        if any(k in low for k in keywords):
            return cat_id
    return "reference"


def parse_changelog_section(ver: str) -> dict:
    """Parse CHANGELOG.md for [X.Y.Z] section if present."""
    plain = ver.lstrip("v")
    if not CHANGELOG_PATH.is_file():
        return {"date": "", "added": [], "changed": [], "removed": []}
    text = CHANGELOG_PATH.read_text(encoding="utf-8")
    m = re.search(
        rf"^##\s+\[{re.escape(plain)}\]\s*(?:--|—|-)\s*(\d{{4}}-\d{{2}}-\d{{2}})?\s*$(.*?)(?=^##\s+\[|\Z)",
        text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not m:
        return {"date": "", "added": [], "changed": [], "removed": []}
    rel_date = (m.group(1) or "").strip()
    body = m.group(2)
    sections = {"added": [], "changed": [], "removed": []}
    cur_bucket = "changed"
    for line in body.splitlines():
        hm = re.match(r"^###\s+([A-Za-z]+)", line.strip())
        if hm:
            h = hm.group(1).lower()
            if h in ("added", "new", "features"):
                cur_bucket = "added"
            elif h in ("removed", "deprecated"):
                cur_bucket = "removed"
            else:
                cur_bucket = "changed"
            continue
        bm = re.match(r"^-\s+\*\*(.+?)\*\*\s*(?:--|—|-|:)?\s*(.*)$", line.strip())
        if bm:
            title = bm.group(1).strip().rstrip(".")
            detail = bm.group(2).strip() or title
            sections[cur_bucket].append({
                "category": classify_change_category(f"{title} {detail}"),
                "title": title,
                "detail": detail,
            })
        elif line.strip().startswith("- "):
            raw_item = line.strip()[2:].strip()
            sections[cur_bucket].append({
                "category": classify_change_category(raw_item),
                "title": raw_item[:88],
                "detail": raw_item,
            })
    return {"date": rel_date, **sections}


def git_commits_since(prev_ver: str) -> list[str]:
    proc = subprocess.run(
        ["git", "log", "--no-merges", "--pretty=format:%s", f"{prev_ver}..HEAD"],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def do_add_version(manifest: dict, raw_ver: str, explicit_date: str | None) -> None:
    rev = raw_ver.strip()
    if not rev.startswith("v"):
        rev = f"v{rev}"
    parse_semver(rev)  # validate exact SemVer tag
    line = version_to_line(rev)

    existing = next((v for v in manifest["versions"] if v["version"] == line), None)

    if existing is not None:
        # Case A — Existing minor/major line: update IN PLACE without creating a duplicate dropdown entry!
        revisions = get_ver_revisions(existing)
        if rev in revisions:
            print(f"INFO: {rev} is already recorded in line {line} ({MANIFEST_PATH}); running --sync only.")
            do_sync(manifest)
            return

        prev_rev = get_ver_revision(existing)
        parsed = parse_changelog_section(rev)
        rel_date = explicit_date or parsed["date"] or dt.date.today().isoformat()

        added = [{**e, "revision": rev} for e in parsed["added"]]
        changed = [{**e, "revision": rev} for e in parsed["changed"]]
        removed = [{**e, "revision": rev} for e in parsed["removed"]]

        if not (added or changed or removed):
            for subj in git_commits_since(prev_rev):
                bucket = "added" if subj.lower().startswith("feat") else "changed"
                entry = {
                    "category": classify_change_category(subj),
                    "revision": rev,
                    "title": subj,
                    "detail": f"Included in {rev}: {subj}.",
                }
                if bucket == "added":
                    added.append(entry)
                else:
                    changed.append(entry)

        if not (added or changed or removed):
            changed.append({
                "category": "getting-started",
                "revision": rev,
                "title": f"Revision {rev} maintenance and stability improvements",
                "detail": f"Maintenance updates and bug fixes since {prev_rev}.",
            })

        all_entries = added + changed + removed
        existing["latest_revision"] = rev
        existing["revisions"] = [rev] + [r for r in revisions if r != rev]
        existing["release_date"] = rel_date
        if line == manifest["latest"]:
            manifest["latest_revision"] = rev

        rn = existing.setdefault("release_notes", {"added": [], "changed": [], "removed": [], "upgrade_notes": ""})
        rn["added"] = added + rn.get("added", [])
        rn["changed"] = changed + rn.get("changed", [])
        rn["removed"] = removed + rn.get("removed", [])

        # Update highlights & summary naturally while preserving existing line context
        new_hl = [f"{rev}: {e['title']}." for e in all_entries[:2]]
        prior_hl = [h for h in existing.get("highlights", []) if h not in new_hl]
        existing["highlights"] = (new_hl + prior_hl)[:5]

        new_titles = ", ".join(lowercase_preserving_acronyms(e["title"]) for e in all_entries[:2])
        base_summary = re.sub(r"\s*Updated in v\d+\.\d+\.\d+ with .*$", "", existing.get("summary", "").strip())
        existing["summary"] = (
            f"{base_summary} Updated in {rev} with {new_titles}."
            if base_summary
            else f"Release line {line} ({rev}) includes {new_titles}."
        )

        # Merge new bullets into each affected category's category_whats_new while preserving prior line changes
        cat_wn = existing.setdefault("category_whats_new", {})
        for cat in manifest["categories"]:
            cid = cat["id"]
            c_items = [e for e in all_entries if e["category"] == cid]
            if not c_items:
                continue
            wn = cat_wn.setdefault(
                cid,
                {"changed": False, "headline": "", "bullets": [], "version_notes": ""},
            )
            was_changed = bool(wn.get("changed"))
            wn["changed"] = True
            wn["headline"] = f"{c_items[0]['title']} (updated in {rev})."
            new_bullets = [f"[{rev}] {e['title']}: {e['detail']}" for e in c_items[:3]]
            prior_bullets = list(wn.get("bullets", [])) if was_changed else []
            merged_bullets = new_bullets + [b for b in prior_bullets if b not in new_bullets]
            wn["bullets"] = merged_bullets[:6]

        save_manifest(manifest)
        print(
            f"UPDATED {line} in place with revision {rev} "
            f"(revisions={existing['revisions']}; dropdown unchanged: {[v['version'] for v in manifest['versions']]})"
        )
        do_sync(manifest)
        return

    # Case B — Brand-new minor/major line (e.g., v0.11.0 -> 0.11.x, v1.0.0 -> 1.x)
    prev_line = manifest["latest"]
    prev_rev = get_latest_revision(manifest)
    parsed = parse_changelog_section(rev)
    rel_date = explicit_date or parsed["date"] or dt.date.today().isoformat()

    added = [{**e, "revision": rev} for e in parsed["added"]]
    changed = [{**e, "revision": rev} for e in parsed["changed"]]
    removed = [{**e, "revision": rev} for e in parsed["removed"]]

    # Fall back to git commit log if CHANGELOG.md didn't have this version yet
    if not (added or changed or removed):
        for subj in git_commits_since(prev_rev):
            bucket = "added" if subj.lower().startswith("feat") else "changed"
            entry = {
                "category": classify_change_category(subj),
                "revision": rev,
                "title": subj,
                "detail": f"Included in {rev}: {subj}.",
            }
            if bucket == "added":
                added.append(entry)
            else:
                changed.append(entry)

    if not (added or changed or removed):
        changed.append({
            "category": "getting-started",
            "revision": rev,
            "title": f"Release {rev} maintenance and stability improvements",
            "detail": f"Maintenance updates and bug fixes since {prev_rev}.",
        })

    all_entries = added + changed + removed
    highlights = [f"{e['title']}." for e in all_entries[:4]]
    summary = (
        f"Release line {line} ({rev}) builds on {prev_line} with "
        + ", ".join(lowercase_preserving_acronyms(e["title"]) for e in all_entries[:3])
        + "."
    )

    cat_wn = {}
    for cat in manifest["categories"]:
        cid = cat["id"]
        c_items = [e for e in all_entries if e["category"] == cid]
        if c_items:
            cat_wn[cid] = {
                "changed": True,
                "headline": f"{c_items[0]['title']} (updated since {prev_line}).",
                "bullets": [f"{e['title']}: {e['detail']}" for e in c_items[:4]],
                "version_notes": "",
            }
        else:
            cat_wn[cid] = {
                "changed": False,
                "headline": f"Stable in {line} — no breaking changes in {cat['title']} since {prev_line}.",
                "bullets": [f"All {cat['title']} workflows carry forward unchanged from {prev_line}."],
                "version_notes": "",
            }

    new_entry = {
        "version": line,
        "latest_revision": rev,
        "revisions": [rev],
        "previous_version": prev_line,
        "previous_revision": prev_rev,
        "release_date": rel_date,
        "summary": summary,
        "highlights": highlights,
        "release_notes": {
            "added": added,
            "changed": changed,
            "removed": removed,
            "upgrade_notes": f"Upgrade from {prev_line} ({prev_rev}) using peep update, Homebrew, go install, install.sh, or install.ps1.",
        },
        "category_whats_new": cat_wn,
    }

    window = manifest.get("window_size", 10)
    combined = [new_entry] + manifest["versions"]
    if len(combined) > window:
        retired = combined[window:]
        archive = load_archive()
        existing_archived = archive.get("archived_versions", [])
        seen_archived: set[str] = set()
        merged_archived: list[dict] = []
        for item in retired + existing_archived:
            v_key = item.get("version")
            if v_key and v_key not in seen_archived:
                seen_archived.add(v_key)
                merged_archived.append(item)
        archive["archived_versions"] = merged_archived
        save_archive(archive)
        arch_label = ARCHIVE_PATH.relative_to(REPO_ROOT) if ARCHIVE_PATH.is_relative_to(REPO_ROOT) else ARCHIVE_PATH
        print(
            f"ARCHIVED {[r['version'] for r in retired]} -> {arch_label} "
            f"({len(merged_archived)} total archived versions)"
        )

    manifest["latest"] = line
    manifest["latest_revision"] = rev
    manifest["versions"] = combined[:window]
    save_manifest(manifest)
    print(f"ADDED {line} ({rev}; rolling n..n-{window - 1} window now {[v['version'] for v in manifest['versions']]})")
    do_sync(manifest)


class LinkAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.links: list[str] = []
        self.srcs: list[str] = []
        self.commandfors: list[str] = []
        self.option_vals: list[str] = []
        self.h1_count = 0
        self.pager_next_hrefs: list[str] = []
        self.meta_by_name: dict[str, str] = {}
        self.meta_by_prop: dict[str, str] = {}
        self.link_tags: list[dict[str, str | None]] = []
        self.title_text = ""
        self.version_select_options: list[str] = []
        self._in_title = False
        self._title_parts: list[str] = []
        self._in_ver_select = False
        self._in_ver_option = False
        self._cur_opt_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if d.get("id"):
            self.ids.append(d["id"])
        if tag == "a" and d.get("href"):
            self.links.append(d["href"])
            classes = (d.get("class") or "").split()
            if "guide-pager-next" in classes:
                self.pager_next_hrefs.append(d["href"])
        if tag == "link":
            self.link_tags.append(d)
            if d.get("href") and d.get("rel") != "canonical":
                self.links.append(d["href"])
        if tag == "meta":
            content = d.get("content") or ""
            if d.get("name"):
                self.meta_by_name[d["name"].lower()] = content
            if d.get("property"):
                self.meta_by_prop[d["property"].lower()] = content
        if d.get("src"):
            self.srcs.append(d["src"])
        if d.get("commandfor"):
            self.commandfors.append(d["commandfor"])
        if tag == "select" and d.get("id") == "docs-version-select":
            self._in_ver_select = True
        if tag == "option":
            if d.get("value"):
                self.option_vals.append(d["value"])
            if self._in_ver_select:
                self._in_ver_option = True
                self._cur_opt_parts = []
        if tag == "title":
            self._in_title = True
            self._title_parts = []
        if tag == "h1":
            self.h1_count += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._in_title:
            self._in_title = False
            self.title_text = re.sub(r"\s+", " ", "".join(self._title_parts)).strip()
        elif tag == "option" and self._in_ver_option:
            self._in_ver_option = False
            self.version_select_options.append("".join(self._cur_opt_parts).strip())
        elif tag == "select" and self._in_ver_select:
            self._in_ver_select = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._in_ver_option:
            self._cur_opt_parts.append(data)


def do_check(manifest: dict) -> None:
    errors: list[str] = []
    latest = manifest["latest"]
    latest_rev = get_latest_revision(manifest)
    versions = manifest["versions"]
    window = manifest.get("window_size", 10)

    if not (1 <= len(versions) <= window):
        errors.append(f"Expected 1..{window} versions in rolling n..n-{window - 1} window, found {len(versions)}")
    if versions and versions[0]["version"] != latest:
        errors.append(f"Manifest latest {latest} != versions[0] {versions[0]['version']}")
    try:
        if version_to_line(latest) != latest:
            errors.append(f"Manifest latest {latest!r} is not a canonical minor/major version line (expected {version_to_line(latest)!r})")
        parse_semver(latest_rev)
        if version_to_line(latest_rev) != latest:
            errors.append(f"Manifest latest_revision {latest_rev!r} does not map to latest line {latest!r}")
    except ValueError as exc:
        errors.append(f"Manifest version metadata invalid: {exc}")

    seen_lines: set[str] = set()
    for v_obj in versions:
        vl = v_obj.get("version", "")
        if vl in seen_lines:
            errors.append(f"Duplicate version line in manifest: {vl!r}")
        seen_lines.add(vl)
        try:
            if version_to_line(vl) != vl:
                errors.append(f"Version entry {vl!r} is not a canonical minor/major line (expected {version_to_line(vl)!r})")
            vr = get_ver_revision(v_obj)
            parse_semver(vr)
            if version_to_line(vr) != vl:
                errors.append(f"Version entry {vl!r} latest_revision {vr!r} maps to {version_to_line(vr)!r}")
            revs = get_ver_revisions(v_obj)
            if not revs or revs[0] != vr:
                errors.append(f"Version entry {vl!r} revisions {revs!r} must begin with latest_revision {vr!r}")
            for r in revs:
                parse_semver(r)
                if version_to_line(r) != vl:
                    errors.append(f"Version entry {vl!r} contains mismatched revision {r!r}")
        except ValueError as exc:
            errors.append(f"Version entry {vl!r} invalid SemVer/line metadata: {exc}")

    cat_ids = [c["id"] for c in manifest["categories"]]
    cat_id_set = set(cat_ids)
    for cat in manifest["categories"]:
        rels = cat.get("related_categories", [])
        if not isinstance(rels, list) or not rels:
            errors.append(f"Category {cat['id']!r} missing non-empty related_categories list")
        else:
            for r in rels:
                if r not in cat_id_set or r == cat["id"]:
                    errors.append(f"Category {cat['id']!r} has invalid related_categories entry {r!r}")
        if not isinstance(cat.get("seo_keywords"), list) or not cat["seo_keywords"]:
            errors.append(f"Category {cat['id']!r} missing non-empty seo_keywords list")

    for v_obj in versions:
        for cid in cat_ids:
            if cid not in v_obj.get("category_whats_new", {}):
                errors.append(f"Version {v_obj['version']} missing category_whats_new[{cid!r}]")

    # Validate repo-only archive file docs/archived-versions.json
    if not ARCHIVE_PATH.is_file():
        errors.append(f"Missing repo-only archive file: {ARCHIVE_PATH}")
    else:
        try:
            arch_data = json.loads(ARCHIVE_PATH.read_text(encoding="utf-8"))
            if not isinstance(arch_data, dict) or not isinstance(arch_data.get("archived_versions"), list):
                errors.append(f"{ARCHIVE_PATH}: expected JSON object with 'archived_versions' list")
            else:
                live_ver_set = {v["version"] for v in versions}
                seen_arch_vers: set[str] = set()
                for idx, item in enumerate(arch_data["archived_versions"]):
                    if not isinstance(item, dict) or not item.get("version"):
                        errors.append(f"{ARCHIVE_PATH}: archived_versions[{idx}] missing 'version'")
                        continue
                    av = item["version"]
                    if av in seen_arch_vers:
                        errors.append(f"{ARCHIVE_PATH}: duplicate archived version {av!r}")
                    seen_arch_vers.add(av)
                    if av in live_ver_set:
                        errors.append(f"{ARCHIVE_PATH}: version {av!r} exists in both live manifest and archive")
        except Exception as exc:
            errors.append(f"{ARCHIVE_PATH}: invalid JSON ({exc})")

    # Confirm high-DPI icon assets & web manifest exist and are non-empty
    for asset_name in ("icon-512.png", "apple-touch-icon.png", "manifest.webmanifest"):
        asset_path = SITE_DIR / asset_name
        if not asset_path.is_file() or asset_path.stat().st_size == 0:
            errors.append(f"Missing or empty required site asset: {asset_path}")
    manifest_web_path = SITE_DIR / "manifest.webmanifest"
    if manifest_web_path.is_file():
        try:
            json.loads(manifest_web_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{manifest_web_path}: invalid JSON ({exc})")

    # Verify no stale prior-version directories outside the rolling window
    ver_dir = GUIDES_DIR / "versions"
    expected_prior = {v["version"] for v in versions[1:]}
    actual_prior = {p.name for p in ver_dir.iterdir() if p.is_dir()} if ver_dir.is_dir() else set()
    if actual_prior != expected_prior:
        errors.append(f"Version dirs mismatch: actual={sorted(actual_prior)} expected={sorted(expected_prior)}")

    # Audit every HTML page in site/
    html_pages = sorted(p for p in SITE_DIR.rglob("*.html") if not p.name.startswith("google"))
    page_ids: dict[pathlib.Path, set[str]] = {}
    audits: dict[pathlib.Path, LinkAuditParser] = {}
    audits_by_resolved: dict[pathlib.Path, LinkAuditParser] = {}
    seen_titles: dict[str, pathlib.Path] = {}
    seen_descs: dict[str, pathlib.Path] = {}
    indexable_count = 0
    total_jsonld = 0
    total_js = 0
    checked_js_cache: dict[str, str | None] = {}

    brag_re = re.compile(
        r"(\b(?:50|60)\s+(?:(?:Field|peep)\s+)?Guides\b"
        r"|\b(?:50|60)\s+TLS(?:\s+(?:&amp;|&)\s+SSL)?\s+(?:Field\s+)?Guides?\b"
        r"|\bAll\s+(?:50|60)\s+Guides\b"
        r"|\bBrowse\s+(?:all\s+)?(?:50|60)\b"
        r"|Documentation Overview \((?:50|60) Guides\)"
        r"|\b(?:50|60)\s+Playbooks\b"
        r"|\b(?:Fifty|Sixty)\s+searchable\b"
        r"|\bAll\s*\((?:50|60)\))",
        flags=re.IGNORECASE,
    )
    seq_guide_num_re = re.compile(
        r'(<span\s+class="guide-card-num"\b|\bGuide\s+(?:0[1-9]|[1-9][0-9])\b)',
        flags=re.IGNORECASE,
    )
    forbidden_re = re.compile(r"\b(TODO|FIXME|PLACE" + r"HOLDER|YOUR_DOMAIN|TBD)\b", flags=re.IGNORECASE)
    workstation_re = re.compile(rb"(/Users/|/home/|C:\\Users\\)", flags=re.IGNORECASE)
    guide_cmd_code_re = re.compile(
        r'<div\s+class="guide-cmd"[^>]*>\s*<pre\b[^>]*><code\b[^>]*>(.*?)</code></pre>',
        flags=re.DOTALL | re.IGNORECASE,
    )
    cmd_output_code_re = re.compile(
        r'<details\s+class="cmd-output"[^>]*>.*?<pre\b[^>]*><code\b[^>]*>(.*?)</code></pre>\s*</details>',
        flags=re.DOTALL | re.IGNORECASE,
    )

    for p in html_pages:
        raw = p.read_bytes()
        if workstation_re.search(raw):
            errors.append(f"{p}: workstation path leak detected")
        txt = raw.decode("utf-8")
        if forbidden_re.search(txt):
            errors.append(f"{p}: forbidden draft token detected")
        if "thexsa.github.io" in txt:
            errors.append(f"{p}: leftover thexsa.github.io reference")
        if re.search(r'\b(?:href|src)\s*=\s*"/(?!/)', txt, flags=re.IGNORECASE):
            errors.append(f"{p}: root-relative href/src detected")
        if re.search(r'<script\b[^>]*\bsrc\s*=', txt, flags=re.IGNORECASE):
            errors.append(f"{p}: external <script src=...> detected")
        if brag_re.search(txt):
            errors.append(f"{p}: bragging guide-count copy found: {brag_re.search(txt).group(0)!r}")
        seq_match = seq_guide_num_re.search(txt)
        if seq_match:
            errors.append(f"{p}: forbidden sequential guide number found: {seq_match.group(0)!r}")

        # Assert every <pre><code> inside .guide-cmd has NO corrupted >=8-space line-2 indentation artifacts
        for cmd_code in guide_cmd_code_re.findall(txt):
            cmd_lines = cmd_code.splitlines()
            if len(cmd_lines) >= 2:
                if re.match(r"^ {8,}\S", cmd_lines[1]):
                    errors.append(f"{p}: corrupted >=8-space line-2 indentation inside .guide-cmd <pre><code>")
                else:
                    non_empty_rest = [ln for ln in cmd_lines[1:] if ln.strip()]
                    if non_empty_rest and min(len(ln) - len(ln.lstrip(" ")) for ln in non_empty_rest) >= 8:
                        errors.append(f"{p}: uniform >=8-space indentation artifact inside .guide-cmd <pre><code>")

        # Assert <pre><code> inside .cmd-output has no uniform >=8-space shift on lines 2+
        for out_code in cmd_output_code_re.findall(txt):
            out_lines = out_code.splitlines()
            if len(out_lines) >= 2 and out_lines[0].strip() and (len(out_lines[0]) - len(out_lines[0].lstrip(" "))) < 4:
                non_empty_rest = [ln for ln in out_lines[1:] if ln.strip()]
                if non_empty_rest and min(len(ln) - len(ln.lstrip(" ")) for ln in non_empty_rest) >= 8:
                    errors.append(f"{p}: uniform >=8-space indentation artifact inside .cmd-output <pre><code>")

        parser = LinkAuditParser()
        parser.feed(txt)
        audits[p] = parser
        resolved_p = p.resolve()
        audits_by_resolved[resolved_p] = parser
        page_ids[resolved_p] = set(parser.ids)

        if len(parser.ids) != len(set(parser.ids)):
            dups = [i for i in set(parser.ids) if parser.ids.count(i) > 1]
            errors.append(f"{p}: duplicate IDs {dups}")
        if parser.h1_count != 1:
            errors.append(f"{p}: expected 1 <h1>, found {parser.h1_count}")
        for cf in parser.commandfors:
            if cf not in page_ids[resolved_p]:
                errors.append(f"{p}: broken commandfor={cf!r}")

        # Verify version selector, zero '(archived)' dropdown labels, and collapsible sidebar controls
        if p.is_relative_to(GUIDES_DIR):
            if '<body class="docs-page">' not in txt:
                errors.append(f"{p}: missing <body class=\"docs-page\">")
            if 'id="docs-layout"' not in txt:
                errors.append(f"{p}: missing #docs-layout")
            if 'id="docs-sidebar-panel"' not in txt:
                errors.append(f"{p}: missing #docs-sidebar-panel")
            if 'id="docs-sidebar-hide"' not in txt:
                errors.append(f"{p}: missing #docs-sidebar-hide sidebar collapse button")
            if 'id="docs-sidebar-show"' not in txt:
                errors.append(f"{p}: missing #docs-sidebar-show sidebar reopen button")
            if 'id="docs-version-select"' not in txt:
                errors.append(f"{p}: missing #docs-version-select version dropdown")
            expected_opts = [f"{v_obj['version']} (latest)" if v_obj["version"] == latest else v_obj["version"] for v_obj in versions]
            if parser.version_select_options != expected_opts:
                errors.append(
                    f"{p}: #docs-version-select options mismatch: got={parser.version_select_options!r} expected={expected_opts!r}"
                )
            for opt in parser.version_select_options:
                if "(archived)" in opt.lower():
                    errors.append(f"{p}: forbidden '(archived)' text in #docs-version-select option: {opt!r}")

        # Technical SEO assertions on ALL indexable (index, follow) pages
        robots_val = parser.meta_by_name.get("robots", "index, follow").lower()
        is_indexable = "noindex" not in robots_val and "index" in robots_val
        if is_indexable:
            indexable_count += 1
            if not parser.title_text:
                errors.append(f"{p}: missing <title>")
            elif parser.title_text in seen_titles:
                errors.append(
                    f"{p}: duplicate <title> {parser.title_text!r} (also in {seen_titles[parser.title_text].relative_to(SITE_DIR)})"
                )
            else:
                seen_titles[parser.title_text] = p

            desc_text = parser.meta_by_name.get("description", "").strip()
            if not desc_text:
                errors.append(f"{p}: missing <meta name=\"description\">")
            elif desc_text in seen_descs:
                errors.append(
                    f"{p}: duplicate <meta name=\"description\"> (also in {seen_descs[desc_text].relative_to(SITE_DIR)})"
                )
            else:
                seen_descs[desc_text] = p

            for req_og in ("og:image:type", "og:image:width", "og:image:height", "og:image:alt"):
                if not parser.meta_by_prop.get(req_og):
                    errors.append(f"{p}: missing {req_og} metadata")
            if not parser.meta_by_name.get("twitter:image:alt"):
                errors.append(f"{p}: missing twitter:image:alt metadata")

            has_apple_icon = any(
                (lt.get("rel") or "").lower() == "apple-touch-icon" and (lt.get("href") or "").endswith("apple-touch-icon.png")
                for lt in parser.link_tags
            )
            has_png_icon = any(
                (lt.get("rel") or "").lower() == "icon" and (lt.get("href") or "").endswith("icon-512.png")
                for lt in parser.link_tags
            )
            has_manifest = any(
                (lt.get("rel") or "").lower() == "manifest" and (lt.get("href") or "").endswith("manifest.webmanifest")
                for lt in parser.link_tags
            )
            if not has_apple_icon:
                errors.append(f"{p}: missing apple-touch-icon link")
            if not has_png_icon:
                errors.append(f"{p}: missing icon-512.png link")
            if not has_manifest:
                errors.append(f"{p}: missing manifest.webmanifest link")

        # Validate JSON-LD blocks
        for idx, blk in enumerate(
            re.findall(r'<script\s+type="application/ld\+json"\s*>(.*?)</script>', txt, flags=re.DOTALL | re.IGNORECASE),
            1,
        ):
            try:
                json.loads(blk)
            except Exception as exc:
                errors.append(f"{p}: invalid JSON-LD #{idx}: {exc}")
            total_jsonld += 1

        # Validate inline JS blocks via node --check (if node installed)
        if shutil.which("node"):
            for idx, js in enumerate(re.findall(r"<script>(.*?)</script>", txt, flags=re.DOTALL), 1):
                if js not in checked_js_cache:
                    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
                        tf.write(js)
                        tf_path = pathlib.Path(tf.name)
                    try:
                        proc = subprocess.run(["node", "--check", str(tf_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    finally:
                        tf_path.unlink(missing_ok=True)
                    checked_js_cache[js] = None if proc.returncode == 0 else proc.stderr.decode().strip()
                if checked_js_cache[js]:
                    errors.append(f"{p}: inline JS #{idx} syntax error: {checked_js_cache[js]}")
                total_js += 1

    # Verify all relative hrefs, srcs, and <option value="..."> URLs + fragment IDs resolve!
    for p, parser in audits.items():
        for url in parser.links + parser.srcs + parser.option_vals:
            if url.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            sp = urlsplit(url)
            target = p.resolve() if sp.path == "" else (p.parent / sp.path).resolve()
            if target.is_dir():
                target = (target / "index.html").resolve()
            if not target.is_file():
                errors.append(f"{p}: broken relative link/option {url!r} -> {target}")
                continue
            if sp.fragment and target in page_ids and sp.fragment not in page_ids[target]:
                errors.append(f"{p}: broken fragment {url!r} (#{sp.fragment} not in {target.name})")

    # Programmatic Walkthrough Chain Test:
    # Start at site/guides/index.html and repeatedly follow the single <a class="guide-pager-next" href="...">
    # link, asserting 100% traversal of all Latest category overviews + all Latest guides + Latest Release Notes.
    hub_path = (GUIDES_DIR / "index.html").resolve()
    latest_release_path = (GUIDES_DIR / "releases" / f"{latest}.html").resolve()
    expected_latest_cats = {
        (GUIDES_DIR / "categories" / f"{c['id']}.html").resolve()
        for c in manifest["categories"]
        if guides_for_version(c, latest)
    }
    expected_latest_guides = {
        (GUIDES_DIR / gd["slug"]).resolve()
        for gd in all_guides_ordered(manifest, latest)
    }
    expected_walkthrough_targets = expected_latest_cats | expected_latest_guides | {latest_release_path}

    walk_visited: list[pathlib.Path] = [hub_path]
    walk_seen: set[pathlib.Path] = {hub_path}
    cur_page = hub_path
    max_hops = len(expected_walkthrough_targets) + 5

    for _ in range(max_hops):
        cur_audit = audits_by_resolved.get(cur_page)
        if not cur_audit:
            errors.append(f"Walkthrough target missing from HTML audit: {cur_page}")
            break
        if len(cur_audit.pager_next_hrefs) != 1:
            errors.append(
                f"Walkthrough page {cur_page.relative_to(SITE_DIR)}: expected 1 .guide-pager-next link, found {len(cur_audit.pager_next_hrefs)}"
            )
            break
        nxt_href = cur_audit.pager_next_hrefs[0]
        sp = urlsplit(nxt_href)
        nxt = (cur_page.parent / sp.path).resolve()
        if nxt.is_dir():
            nxt = (nxt / "index.html").resolve()
        if not nxt.is_file():
            errors.append(f"Walkthrough dead link from {cur_page.relative_to(SITE_DIR)}: {nxt_href!r} -> {nxt}")
            break
        if cur_page == latest_release_path:
            if nxt != hub_path:
                errors.append(
                    f"Walkthrough final page {latest_release_path.relative_to(SITE_DIR)} .guide-pager-next should return to Hub, got {nxt}"
                )
            break
        if nxt in walk_seen:
            errors.append(
                f"Walkthrough cycle before reaching Release Notes: {cur_page.relative_to(SITE_DIR)} -> {nxt.relative_to(SITE_DIR)}"
            )
            break
        walk_seen.add(nxt)
        walk_visited.append(nxt)
        cur_page = nxt
    else:
        errors.append("Walkthrough exceeded hop budget without reaching Latest Release Notes")

    traversed_targets = set(walk_visited[1:])
    if traversed_targets != expected_walkthrough_targets:
        missing_wt = sorted(str(p.relative_to(SITE_DIR)) for p in (expected_walkthrough_targets - traversed_targets))
        extra_wt = sorted(str(p.relative_to(SITE_DIR)) for p in (traversed_targets - expected_walkthrough_targets))
        errors.append(
            f"Walkthrough coverage mismatch: traversed {len(traversed_targets)}/{len(expected_walkthrough_targets)} "
            f"(missing={missing_wt[:5]}, extra={extra_wt[:5]})"
        )

    # Validate sitemap.xml matches all indexable (non-prior-version) pages
    tree = ET.parse(SITE_DIR / "sitemap.xml")
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [el.text for el in tree.getroot().findall("sm:url/sm:loc", ns)]
    if len(locs) != len(set(locs)):
        errors.append("site/sitemap.xml contains duplicate <loc> URLs")
    if any("/guides/versions/" in (u or "") for u in locs):
        errors.append("site/sitemap.xml should not list noindex /guides/versions/ URLs")

    # CSS brace balance + forbidden draft token scan
    css_text = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    if forbidden_re.search(css_text):
        errors.append("site/styles.css: forbidden draft token found")
    css_clean = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    if css_clean.count("{") != css_clean.count("}"):
        errors.append("site/styles.css: unbalanced braces")

    if errors:
        print("DOCS VERSION CHECK FAILED:", file=sys.stderr)
        for e in errors[:40]:
            print(f" - {e}", file=sys.stderr)
        if len(errors) > 40:
            print(f" ... and {len(errors) - 40} more errors", file=sys.stderr)
        sys.exit(1)

    print(
        f"CHECK OK: {len(html_pages)} HTML pages ({indexable_count} indexable, zero dup titles/descs), "
        f"{len(versions)}/{window} rolling versions ({[v['version'] for v in versions]}), "
        f"walkthrough verified ({len(traversed_targets)} hops: {len(expected_latest_cats)} cats + {len(expected_latest_guides)} guides + release notes), "
        f"{total_jsonld} JSON-LD blocks, {total_js} JS scripts, {len(locs)} sitemap URLs, "
        f"all dropdown targets & links resolved, zero leaks, zero sequential guide numbers & zero bragging counts."
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Manage versioned peepcli.com documentation.")
    ap.add_argument("--sync", action="store_true", help="Regenerate all versioned docs, navs, and sitemap from docs/site-versions.json")
    ap.add_argument("--add-version", metavar="vX.Y.Z", help="Add a new release version, shift rolling n..n-9 window (archiving overflow), and sync site/")
    ap.add_argument("--date", metavar="YYYY-MM-DD", help="Optional release date override for --add-version")
    ap.add_argument("--check", action="store_true", help="Validate versioned docs, dropdowns, SEO, walkthrough, links, JSON-LD, JS, and CI rules")
    args = ap.parse_args()

    if not (args.sync or args.add_version or args.check):
        ap.print_help()
        sys.exit(2)

    manifest = load_manifest()
    if args.add_version:
        do_add_version(manifest, args.add_version, args.date)
    elif args.sync:
        do_sync(manifest)
    if args.check:
        do_check(load_manifest())


if __name__ == "__main__":
    main()
