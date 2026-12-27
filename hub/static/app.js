/* Ops Command Center — CSP-safe UI interactions (no eval, no raw DOM HTML injection) */
(function () {
  "use strict";

  var root = document.documentElement;
  var storageKey = "occ_theme";
  var viewKey = "cc_view_mode";
  var prefersReducedMotion = !!(
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );

  function preferredTheme() {
    try {
      var saved = localStorage.getItem(storageKey);
      if (saved === "dark" || saved === "light") {
        return saved;
      }
    } catch (_err) {
      // Ignore storage errors (private browsing)
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    var btns = document.querySelectorAll("[data-theme-toggle]");
    btns.forEach(function (btn) {
      var isDark = theme === "dark";
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
      btn.textContent = isDark ? "Light" : "Dark";
      btn.setAttribute("title", isDark ? "Switch to light mode" : "Switch to dark mode");
    });
  }

  function fallbackClosedByClick(dialog) {
    if (!dialog || (typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype)) {
      return;
    }
    dialog.addEventListener("click", function (ev) {
      if (ev.target !== dialog) {
        return;
      }
      var rect = dialog.getBoundingClientRect();
      var inside = (
        rect.top <= ev.clientY &&
        ev.clientY <= rect.top + rect.height &&
        rect.left <= ev.clientX &&
        ev.clientX <= rect.left + rect.width
      );
      if (!inside) {
        dialog.close();
      }
    });
  }

  function resetFormSubmittingState(form) {
    if (!form) {
      return;
    }
    delete form.dataset.submitting;
    delete form.dataset.confirmed;
    form.removeAttribute("aria-busy");
    form.querySelectorAll("button[type='submit'], input[type='submit']").forEach(function (btn) {
      btn.disabled = false;
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
        delete btn.dataset.origLabel;
      }
    });
  }

  applyTheme(preferredTheme());

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(root.getAttribute("data-theme") || "light");

    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        try {
          localStorage.setItem(storageKey, next);
        } catch (_err) {
          // Ignore storage errors
        }
        applyTheme(next);
      });
    });

    // Cards | List view toggle (persisted in localStorage, CSP-safe)
    var viewBtns = document.querySelectorAll("[data-view-btn]");
    var viewContainers = document.querySelectorAll("[data-view-container]");

    function applyViewMode(mode) {
      var normalized = mode === "list" ? "list" : "cards";
      viewContainers.forEach(function (c) {
        c.classList.toggle("view-list", normalized === "list");
      });
      viewBtns.forEach(function (b) {
        var active = b.getAttribute("data-view-btn") === normalized;
        b.classList.toggle("active", active);
        b.setAttribute("aria-pressed", active ? "true" : "false");
      });
    }

    if (viewBtns.length || viewContainers.length) {
      var savedView = "cards";
      try {
        var stored = localStorage.getItem(viewKey);
        if (stored === "list" || stored === "cards") {
          savedView = stored;
        }
      } catch (_err) {
        // Ignore storage errors
      }
      applyViewMode(savedView);
      viewBtns.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var next = btn.getAttribute("data-view-btn") === "list" ? "list" : "cards";
          try {
            localStorage.setItem(viewKey, next);
          } catch (_err) {
            // Ignore storage errors
          }
          applyViewMode(next);
        });
      });
    }

    // Close open <details class="nav-menu"> on outside click or Escape
    var navMenus = document.querySelectorAll("details.nav-menu");
    function closeNavMenus(restoreFocus) {
      navMenus.forEach(function (menu) {
        if (!menu.hasAttribute("open")) {
          return;
        }
        var hadFocus = restoreFocus && menu.contains(document.activeElement);
        menu.removeAttribute("open");
        if (hadFocus) {
          var trigger = menu.querySelector("summary");
          if (trigger && typeof trigger.focus === "function") {
            trigger.focus();
          }
        }
      });
    }
    if (navMenus.length) {
      document.addEventListener("click", function (ev) {
        navMenus.forEach(function (menu) {
          if (menu.hasAttribute("open") && !menu.contains(ev.target)) {
            menu.removeAttribute("open");
          }
        });
      });
    }

    // Show custom interval input only when recurrence rule is custom_days
    document.querySelectorAll("[data-recurrence-select]").forEach(function (sel) {
      var form = sel.closest("form");
      var wrap = form ? form.querySelector("[data-recurrence-interval-wrap]") : null;
      if (!wrap) {
        return;
      }
      function syncRecurrenceWrap() {
        var isCustom = sel.value === "custom_days";
        wrap.classList.toggle("hidden", !isCustom);
      }
      syncRecurrenceWrap();
      sel.addEventListener("change", syncRecurrenceWrap);
    });

    // Focus/jump to New To-Do form (respecting prefers-reduced-motion)
    var addBtn = document.getElementById("toggle-new-todo");
    var todoCard = document.getElementById("new-todo-card");
    if (addBtn && todoCard) {
      addBtn.addEventListener("click", function () {
        var input = document.getElementById("new-todo-title");
        todoCard.scrollIntoView({
          behavior: prefersReducedMotion ? "auto" : "smooth",
          block: "center"
        });
        if (input && typeof input.focus === "function") {
          window.setTimeout(function () { input.focus(); }, prefersReducedMotion ? 0 : 120);
        }
      });
    }

    // Shared confirmation <dialog> + double-submit guard + loading labels on POST forms
    var readerDialog = document.getElementById("reader-dialog");
    var confirmDialog = document.getElementById("confirm-dialog");
    var confirmTitle = document.getElementById("confirm-title");
    var confirmMessage = document.getElementById("confirm-message");
    var confirmAccept = document.getElementById("confirm-accept");
    var pendingConfirmForm = null;
    var pendingConfirmOpener = null;

    if (confirmDialog && typeof confirmDialog.showModal === "function") {
      fallbackClosedByClick(confirmDialog);

      if (confirmAccept) {
        confirmAccept.addEventListener("click", function () {
          var form = pendingConfirmForm;
          pendingConfirmForm = null;
          pendingConfirmOpener = null;
          if (confirmDialog.open) {
            confirmDialog.close();
          }
          if (form) {
            form.dataset.confirmed = "1";
            if (typeof form.requestSubmit === "function") {
              form.requestSubmit();
            } else {
              form.submit();
            }
          }
        });
      }

      confirmDialog.addEventListener("close", function () {
        var opener = pendingConfirmOpener;
        pendingConfirmForm = null;
        pendingConfirmOpener = null;
        if (opener && opener.isConnected && typeof opener.focus === "function") {
          opener.focus();
        }
      });
    }

    document.addEventListener("submit", function (ev) {
      var form = ev.target;
      if (!form || !form.tagName || form.tagName.toUpperCase() !== "FORM") {
        return;
      }
      var method = (form.getAttribute("method") || "get").toLowerCase();
      if (method !== "post") {
        return;
      }

      if (form.hasAttribute("data-confirm-message") && form.dataset.confirmed !== "1") {
        if (confirmDialog && typeof confirmDialog.showModal === "function") {
          ev.preventDefault();
          pendingConfirmForm = form;
          pendingConfirmOpener = ev.submitter || document.activeElement;
          if (confirmTitle) {
            confirmTitle.textContent = form.getAttribute("data-confirm-title") || "Confirm Action";
          }
          if (confirmMessage) {
            confirmMessage.textContent = form.getAttribute("data-confirm-message") || "Are you sure?";
          }
          if (!confirmDialog.open) {
            confirmDialog.showModal();
          }
          return;
        }
        if (typeof window.confirm === "function") {
          if (!window.confirm(form.getAttribute("data-confirm-message") || "Are you sure?")) {
            ev.preventDefault();
            return;
          }
        }
      }

      if (form.dataset.submitting === "1") {
        ev.preventDefault();
        return;
      }

      form.dataset.submitting = "1";
      form.setAttribute("aria-busy", "true");
      var submitter = ev.submitter || form.querySelector("button[type='submit'], input[type='submit']");
      if (submitter && submitter.hasAttribute("data-loading-label")) {
        submitter.dataset.origLabel = submitter.textContent || "";
        submitter.textContent = submitter.getAttribute("data-loading-label") || submitter.textContent;
      }
      window.setTimeout(function () {
        form.querySelectorAll("button[type='submit'], input[type='submit']").forEach(function (btn) {
          btn.disabled = true;
        });
      }, 0);
    });

    window.addEventListener("pageshow", function () {
      document.querySelectorAll("form[data-submitting='1'], form[data-confirmed='1']").forEach(function (form) {
        resetFormSubmittingState(form);
      });
    });

    // CSP-safe Copy buttons for one-time API keys, TOTP secrets, and recovery codes
    document.querySelectorAll("[data-copy-target], [data-copy-join]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var text = "";
        var targetId = btn.getAttribute("data-copy-target");
        var joinId = btn.getAttribute("data-copy-join");
        if (targetId) {
          var node = document.getElementById(targetId);
          text = node ? (node.textContent || "").trim() : "";
        } else if (joinId) {
          var container = document.getElementById(joinId);
          if (container) {
            var lines = [];
            container.querySelectorAll(".code-pill").forEach(function (pill) {
              var val = (pill.textContent || "").trim();
              if (val) {
                lines.push(val);
              }
            });
            text = lines.join("\n");
          }
        }
        if (!text) {
          return;
        }
        var origLabel = btn.dataset.origCopyLabel || btn.textContent || "Copy";
        btn.dataset.origCopyLabel = origLabel;

        function showFeedback(label) {
          btn.textContent = label;
          window.setTimeout(function () {
            btn.textContent = origLabel;
          }, 1800);
        }

        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(text).then(
            function () { showFeedback("Copied"); },
            function () { showFeedback("Copy failed"); }
          );
        } else {
          showFeedback("Copy unavailable");
        }
      });
    });

    // CSP-safe clickable calendar date picker outputting DD-MM-YYYY
    var MONTHS = [
      "January", "February", "March", "April", "May", "June",
      "July", "August", "September", "October", "November", "December"
    ];
    var WEEKDAYS = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];

    function pad2(n) {
      return n < 10 ? "0" + n : String(n);
    }

    function formatDMY(d) {
      return pad2(d.getDate()) + "-" + pad2(d.getMonth() + 1) + "-" + d.getFullYear();
    }

    function makeValidDate(y, m, d) {
      var candidate = new Date(y, m - 1, d);
      if (
        candidate.getFullYear() !== y ||
        candidate.getMonth() !== m - 1 ||
        candidate.getDate() !== d
      ) {
        return null;
      }
      return candidate;
    }

    function parseDMY(str) {
      var s = (str || "").trim();
      var m = /^(\d{2})[-/](\d{2})[-/](\d{4})$/.exec(s);
      if (m) {
        return makeValidDate(Number(m[3]), Number(m[2]), Number(m[1]));
      }
      var iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
      if (iso) {
        return makeValidDate(Number(iso[1]), Number(iso[2]), Number(iso[3]));
      }
      return null;
    }

    function isSameDay(a, b) {
      return !!a && !!b &&
        a.getFullYear() === b.getFullYear() &&
        a.getMonth() === b.getMonth() &&
        a.getDate() === b.getDate();
    }

    function el(tag, className, text) {
      var node = document.createElement(tag);
      if (className) {
        node.className = className;
      }
      if (typeof text === "string") {
        node.textContent = text;
      }
      return node;
    }

    var dateFields = document.querySelectorAll(".date-field");
    var openClosers = [];

    function closeAllPickers(except, restoreFocus) {
      openClosers.forEach(function (entry) {
        if (entry.field !== except) {
          entry.close(restoreFocus);
        }
      });
    }

    dateFields.forEach(function (field) {
      var input = field.querySelector("[data-date-input]");
      var trigger = field.querySelector("[data-date-trigger]");
      var popover = field.querySelector("[data-date-popover]");
      if (!input || !trigger || !popover) {
        return;
      }

      var viewYear = new Date().getFullYear();
      var viewMonth = new Date().getMonth();

      function close(restoreTriggerFocus) {
        if (popover.classList.contains("hidden")) {
          return;
        }
        popover.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
        if (restoreTriggerFocus && typeof trigger.focus === "function") {
          trigger.focus();
        }
      }

      function clearNode(node) {
        while (node.firstChild) {
          node.removeChild(node.firstChild);
        }
      }

      function selectDate(chosen) {
        input.value = formatDMY(chosen);
        close(false);
        if (typeof input.focus === "function") {
          input.focus();
        }
      }

      function render(focusTarget) {
        clearNode(popover);
        var today = new Date();
        today = new Date(today.getFullYear(), today.getMonth(), today.getDate());
        var selected = parseDMY(input.value);

        var head = el("div", "cal-head");
        var prevBtn = el("button", "btn btn-sm cal-nav", "‹");
        prevBtn.type = "button";
        prevBtn.setAttribute("aria-label", "Previous month");
        prevBtn.addEventListener("click", function () {
          viewMonth -= 1;
          if (viewMonth < 0) {
            viewMonth = 11;
            viewYear -= 1;
          }
          render("prev");
        });

        var title = el("span", "cal-title", MONTHS[viewMonth] + " " + viewYear);

        var nextBtn = el("button", "btn btn-sm cal-nav", "›");
        nextBtn.type = "button";
        nextBtn.setAttribute("aria-label", "Next month");
        nextBtn.addEventListener("click", function () {
          viewMonth += 1;
          if (viewMonth > 11) {
            viewMonth = 0;
            viewYear += 1;
          }
          render("next");
        });

        head.appendChild(prevBtn);
        head.appendChild(title);
        head.appendChild(nextBtn);
        popover.appendChild(head);

        var grid = el("div", "cal-grid");
        WEEKDAYS.forEach(function (wd) {
          grid.appendChild(el("div", "cal-wd", wd));
        });

        var firstDay = new Date(viewYear, viewMonth, 1);
        var startOffset = (firstDay.getDay() + 6) % 7; // Monday = 0
        var startDate = new Date(viewYear, viewMonth, 1 - startOffset);

        for (var i = 0; i < 42; i += 1) {
          var cellDate = new Date(startDate.getFullYear(), startDate.getMonth(), startDate.getDate() + i);
          var classes = "cal-day";
          if (cellDate.getMonth() !== viewMonth) {
            classes += " outside";
          }
          if (isSameDay(cellDate, today)) {
            classes += " today";
          }
          if (isSameDay(cellDate, selected)) {
            classes += " selected";
          }
          var dayBtn = el("button", classes, String(cellDate.getDate()));
          dayBtn.type = "button";
          dayBtn.setAttribute("aria-label", formatDMY(cellDate));
          (function (chosen) {
            dayBtn.addEventListener("click", function () {
              selectDate(chosen);
            });
          })(cellDate);
          grid.appendChild(dayBtn);
        }
        popover.appendChild(grid);

        var foot = el("div", "cal-foot");
        var todayBtn = el("button", "btn btn-sm", "Today");
        todayBtn.type = "button";
        todayBtn.addEventListener("click", function () {
          viewYear = today.getFullYear();
          viewMonth = today.getMonth();
          selectDate(today);
        });

        var clearBtn = el("button", "btn btn-sm", "Clear");
        clearBtn.type = "button";
        clearBtn.addEventListener("click", function () {
          input.value = "";
          close(false);
          if (typeof input.focus === "function") {
            input.focus();
          }
        });

        foot.appendChild(todayBtn);
        foot.appendChild(clearBtn);
        popover.appendChild(foot);

        if (focusTarget === "prev" && typeof prevBtn.focus === "function") {
          prevBtn.focus();
        } else if (focusTarget === "next" && typeof nextBtn.focus === "function") {
          nextBtn.focus();
        }
      }

      function open() {
        closeAllPickers(field, false);
        var base = parseDMY(input.value) || new Date();
        viewYear = base.getFullYear();
        viewMonth = base.getMonth();
        render();
        popover.classList.remove("hidden");
        trigger.setAttribute("aria-expanded", "true");
      }

      openClosers.push({ field: field, close: close });

      trigger.addEventListener("click", function (ev) {
        ev.preventDefault();
        if (popover.classList.contains("hidden")) {
          open();
        } else {
          close(false);
        }
      });

      input.addEventListener("keydown", function (ev) {
        if (ev.key === "ArrowDown" && popover.classList.contains("hidden")) {
          ev.preventDefault();
          open();
        }
      });

      input.addEventListener("input", function () {
        var parsed = parseDMY(input.value);
        if (parsed && !popover.classList.contains("hidden")) {
          viewYear = parsed.getFullYear();
          viewMonth = parsed.getMonth();
          render();
        }
      });

      field.addEventListener("focusout", function () {
        window.setTimeout(function () {
          if (!field.contains(document.activeElement)) {
            close(false);
          }
        }, 0);
      });
    });

    document.addEventListener("click", function (ev) {
      openClosers.forEach(function (entry) {
        if (!entry.field.contains(ev.target)) {
          entry.close(false);
        }
      });
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") {
        return;
      }
      if ((readerDialog && readerDialog.open) || (confirmDialog && confirmDialog.open)) {
        return;
      }
      closeAllPickers(null, true);
      closeNavMenus(true);
    });

    // Native <dialog> full-content reader modal (CSP-safe, clones server-escaped <template>)
    if (readerDialog && typeof readerDialog.showModal === "function") {
      var readerPill = document.getElementById("reader-pill");
      var readerDate = document.getElementById("reader-date");
      var readerTitle = document.getElementById("reader-title");
      var readerMeta = document.getElementById("reader-meta");
      var readerBody = document.getElementById("reader-body");
      var readerFoot = document.getElementById("reader-foot");
      var lastReaderOpener = null;

      var ALLOWED_PILL_CLASSES = {
        "pill-policy": true,
        "pill-security": true,
        "pill-enforcement": true,
        "pill-markets": true,
        "pill-hardware": true,
        "pill-safety": true,
        "pill-concept": true,
        "badge-bad": true
      };

      function emptyNode(node) {
        while (node.firstChild) {
          node.removeChild(node.firstChild);
        }
      }

      function openReader(card) {
        var pillText = card.getAttribute("data-reader-pill") || "";
        var rawPillCls = card.getAttribute("data-reader-pill-cls") || "";
        var pillCls = Object.prototype.hasOwnProperty.call(ALLOWED_PILL_CLASSES, rawPillCls) ? rawPillCls : "";
        var dateText = card.getAttribute("data-reader-date") || "";
        var titleText = card.getAttribute("data-reader-title") || "";
        var metaText = card.getAttribute("data-reader-meta") || "";

        lastReaderOpener = card.querySelector("[data-open-reader]") || document.activeElement;

        if (readerPill) {
          readerPill.className = "pill" + (pillCls ? " " + pillCls : "");
          readerPill.textContent = pillText;
          readerPill.classList.toggle("hidden", !pillText);
        }
        if (readerDate) {
          readerDate.textContent = dateText;
          readerDate.classList.toggle("hidden", !dateText);
        }
        if (readerTitle) {
          readerTitle.textContent = titleText;
        }
        if (readerMeta) {
          readerMeta.textContent = metaText;
          readerMeta.classList.toggle("hidden", !metaText);
        }
        if (readerBody) {
          emptyNode(readerBody);
          var tpl = card.querySelector("template.reader-tpl");
          if (tpl && tpl.content) {
            readerBody.appendChild(tpl.content.cloneNode(true));
          }
        }
        if (readerFoot) {
          emptyNode(readerFoot);
          var footTpl = card.querySelector("template.reader-foot-tpl");
          if (footTpl && footTpl.content) {
            readerFoot.appendChild(footTpl.content.cloneNode(true));
            readerFoot.classList.remove("hidden");
          } else {
            readerFoot.classList.add("hidden");
          }
        }
        if (!readerDialog.open) {
          readerDialog.showModal();
        }
        if (readerBody) {
          readerBody.scrollTop = 0;
        }
      }

      readerDialog.addEventListener("close", function () {
        var opener = lastReaderOpener;
        lastReaderOpener = null;
        if (opener && opener.isConnected && typeof opener.focus === "function") {
          opener.focus();
        }
      });

      document.querySelectorAll("[data-reader-card]").forEach(function (card) {
        var openBtn = card.querySelector("[data-open-reader]");
        if (openBtn) {
          openBtn.addEventListener("click", function (ev) {
            ev.stopPropagation();
            openReader(card);
          });
        }
        card.addEventListener("click", function (ev) {
          if (ev.target && ev.target.closest("a, button, form, input, select, textarea")) {
            return;
          }
          var sel = window.getSelection ? String(window.getSelection() || "") : "";
          if (sel.length > 0) {
            return;
          }
          openReader(card);
        });
      });

      fallbackClosedByClick(readerDialog);
    }
  });
})();
