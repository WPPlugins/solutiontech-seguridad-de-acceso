document.addEventListener('DOMContentLoaded', function () {
  var navButtons = Array.prototype.slice.call(document.querySelectorAll('[data-st-nav]'));
  var panels = Array.prototype.slice.call(document.querySelectorAll('[data-st-panel]'));
  var sidebar = document.getElementById('st-security-navigation');
  var mobileToggle = document.querySelector('.st-mobile-nav-toggle');
  var savebar = document.querySelector('[data-st-savebar]');
  var storageKey = 'solutiontech-security-active-section';
  var validSections = navButtons.map(function (button) {
    return button.getAttribute('data-st-nav');
  });

  function isValidSection(section) {
    return validSections.indexOf(section) !== -1;
  }

  function closeMobileNavigation() {
    if (!sidebar || !mobileToggle) {
      return;
    }

    sidebar.classList.remove('is-open');
    mobileToggle.setAttribute('aria-expanded', 'false');
  }

  function showSection(section, updateUrl) {
    if (!isValidSection(section)) {
      section = 'overview';
    }

    navButtons.forEach(function (button) {
      var isActive = button.getAttribute('data-st-nav') === section;
      button.classList.toggle('is-active', isActive);

      if (isActive) {
        button.setAttribute('aria-current', 'page');
      } else {
        button.removeAttribute('aria-current');
      }
    });

    panels.forEach(function (panel) {
      panel.hidden = panel.getAttribute('data-st-panel') !== section;
    });

    if (savebar) {
      var hasSettings = document.querySelector('[data-st-settings-panel][data-st-panel="' + section + '"]') !== null;
      savebar.hidden = !hasSettings;
    }

    try {
      window.sessionStorage.setItem(storageKey, section);
    } catch (error) {
      // sessionStorage can be unavailable in hardened browser contexts.
    }

    if (updateUrl && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', '#' + section);
    }

    closeMobileNavigation();
  }

  function scrollToAndHighlight(targetElement) {
    if (!targetElement) {
      return;
    }

    window.requestAnimationFrame(function () {
      var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      var adminBar = document.getElementById('wpadminbar');
      var adminBarHeight = adminBar ? adminBar.offsetHeight : 32;
      var elementRect = targetElement.getBoundingClientRect();
      var absoluteElementTop = elementRect.top + window.pageYOffset;
      var scrollToPosition = Math.max(0, absoluteElementTop - adminBarHeight - 16);

      window.scrollTo({
        top: scrollToPosition,
        behavior: reduceMotion ? 'auto' : 'smooth'
      });

      targetElement.classList.remove('st-target-highlight');
      void targetElement.offsetWidth;
      targetElement.classList.add('st-target-highlight');
      window.setTimeout(function () {
        targetElement.classList.remove('st-target-highlight');
      }, 2400);

      var heading = targetElement.querySelector('h2, h3') || targetElement;
      if (heading) {
        heading.setAttribute('tabindex', '-1');
        try {
          heading.focus({ preventScroll: true });
        } catch (error) {
          heading.focus();
        }
      }
    });
  }

  var rawHash = window.location.hash.replace(/^#/, '');
  var hashSection = rawHash;
  var initialTarget = null;
  var storedSection = '';

  if (!isValidSection(hashSection) && rawHash) {
    var elemByHash = document.getElementById(rawHash);
    if (elemByHash) {
      var panelParent = elemByHash.closest('[data-st-panel]');
      if (panelParent && isValidSection(panelParent.getAttribute('data-st-panel'))) {
        hashSection = panelParent.getAttribute('data-st-panel');
        initialTarget = elemByHash;
      }
    }
  }

  try {
    storedSection = window.sessionStorage.getItem(storageKey) || '';
  } catch (error) {
    storedSection = '';
  }

  // Activar pestaña agency si existen parámetros de paginación o filtro de telemetría en la URL
  if (!isValidSection(hashSection) && window.location.search) {
    if (window.location.search.indexOf('threat_paged') !== -1 ||
        window.location.search.indexOf('threat_date_from') !== -1 ||
        window.location.search.indexOf('threat_date_to') !== -1) {
      hashSection = 'agency';
    }
  }

  showSection(isValidSection(hashSection) ? hashSection : storedSection, false);
  if (initialTarget) {
    scrollToAndHighlight(initialTarget);
  }

  navButtons.forEach(function (button) {
    button.addEventListener('click', function () {
      showSection(button.getAttribute('data-st-nav'), true);
    });
  });

  document.querySelectorAll('[data-st-status-link]').forEach(function (button) {
    button.addEventListener('click', function () {
      var section = button.getAttribute('data-st-status-link');
      var targetSelector = button.getAttribute('data-st-target');
      if (!isValidSection(section)) {
        return;
      }

      showSection(section, true);

      var targetElement = null;
      if (targetSelector) {
        try {
          targetElement = document.querySelector(targetSelector);
        } catch (e) {
          targetElement = null;
        }
      }

      if (!targetElement) {
        targetElement = panels.find(function (panel) {
          return panel.getAttribute('data-st-panel') === section && !panel.hidden;
        });
      }

      scrollToAndHighlight(targetElement);
    });
  });

  window.addEventListener('hashchange', function () {
    var raw = window.location.hash.replace(/^#/, '');
    var section = raw;
    var targetElem = null;

    if (!isValidSection(section) && raw) {
      var el = document.getElementById(raw);
      if (el) {
        var p = el.closest('[data-st-panel]');
        if (p && isValidSection(p.getAttribute('data-st-panel'))) {
          section = p.getAttribute('data-st-panel');
          targetElem = el;
        }
      }
    }

    if (isValidSection(section)) {
      showSection(section, false);
      if (targetElem) {
        scrollToAndHighlight(targetElem);
      }
    }
  });

  if (mobileToggle && sidebar) {
    mobileToggle.addEventListener('click', function () {
      var isOpen = sidebar.classList.toggle('is-open');
      mobileToggle.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && sidebar.classList.contains('is-open')) {
        closeMobileNavigation();
        mobileToggle.focus();
      }
    });
  }

  function fallbackCopyText(text) {
    var textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    textarea.style.pointerEvents = 'none';
    document.body.appendChild(textarea);
    textarea.select();
    textarea.setSelectionRange(0, textarea.value.length);

    var copied = false;
    try {
      copied = document.execCommand('copy');
    } catch (error) {
      copied = false;
    }
    document.body.removeChild(textarea);
    return copied;
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        return navigator.clipboard.writeText(text).then(function () {
          return true;
        }).catch(function () {
          return fallbackCopyText(text);
        });
      } catch (error) {
        return Promise.resolve(fallbackCopyText(text));
      }
    }
    return Promise.resolve(fallbackCopyText(text));
  }

  document.querySelectorAll('[data-copy-target]').forEach(function (button) {
    button.addEventListener('click', function () {
      var element = document.querySelector(button.getAttribute('data-copy-target'));
      if (!element) {
        return;
      }

      var original = button.getAttribute('data-st-copy-label') || button.textContent;
      button.setAttribute('data-st-copy-label', original);
      copyText(element.textContent.trim()).then(function (copied) {
        button.textContent = copied ? 'Copiado' : 'No se pudo copiar';
        button.classList.toggle('st-copied', copied);
        button.classList.toggle('st-copy-error', !copied);
        window.setTimeout(function () {
          button.textContent = original;
          button.classList.remove('st-copied');
          button.classList.remove('st-copy-error');
        }, 2500);
      });
    });
  });

  document.querySelectorAll('[data-st-copy-key]').forEach(function (button) {
    button.addEventListener('click', function () {
      var keyText = button.getAttribute('data-st-copy-key');
      if (!keyText) {
        return;
      }
      var original = button.getAttribute('data-st-copy-label') || button.textContent;
      button.setAttribute('data-st-copy-label', original);
      copyText(keyText).then(function (copied) {
        button.textContent = copied ? '¡Copiada!' : 'Error';
        button.classList.toggle('st-copied', copied);
        button.classList.toggle('st-copy-error', !copied);
        window.setTimeout(function () {
          button.textContent = original;
          button.classList.remove('st-copied');
          button.classList.remove('st-copy-error');
        }, 2500);
      });
    });
  });

  var redirectSearch = document.querySelector('[data-st-redirect-search]');
  if (redirectSearch) {
    redirectSearch.addEventListener('input', function () {
      var query = redirectSearch.value.trim().toLowerCase();
      var visibleRows = 0;

      document.querySelectorAll('[data-st-redirect-row]').forEach(function (row) {
        var text = row.getAttribute('data-st-redirect-search-text') || '';
        var matches = !query || text.indexOf(query) !== -1;
        row.hidden = !matches;
        if (matches) {
          visibleRows += 1;
        }
      });

      var noResults = document.querySelector('.st-redirect-no-results');
      if (noResults) {
        noResults.hidden = visibleRows !== 0;
      }
    });
  }

  var notFoundSearch = document.querySelector('[data-st-404-search]');
  if (notFoundSearch) {
    notFoundSearch.addEventListener('input', function () {
      var query = notFoundSearch.value.trim().toLowerCase();
      var visibleRows = 0;

      document.querySelectorAll('[data-st-404-row]').forEach(function (row) {
        var searchableText = row.getAttribute('data-st-404-search-text') || '';
        var matches = !query || searchableText.indexOf(query) !== -1;
        row.hidden = !matches;
        if (matches) {
          visibleRows += 1;
        }
      });

      var noResults = document.querySelector('.st-404-no-results');
      if (noResults) {
        noResults.hidden = visibleRows !== 0;
      }
    });
  }

  var logSearchInput = document.getElementById('st-log-search-input');
  var logFilterSelect = document.getElementById('st-log-category-filter');
  var logsTable = document.getElementById('st-audit-logs-table');
  if (logsTable && logSearchInput && logFilterSelect) {
    var logRows = Array.prototype.slice.call(logsTable.querySelectorAll('tbody tr'));
    function filterLogs() {
      var query = (logSearchInput.value || '').trim().toLowerCase();
      var category = (logFilterSelect.value || '').trim().toLowerCase();
      logRows.forEach(function (row) {
        var rowText = row.getAttribute('data-search-text') || '';
        var eventType = row.getAttribute('data-event') || '';
        var matchesQuery = !query || rowText.indexOf(query) !== -1;
        var matchesCategory = !category || eventType.indexOf(category) !== -1;
        row.style.display = (matchesQuery && matchesCategory) ? '' : 'none';
      });
    }
    logSearchInput.addEventListener('input', filterLogs);
    logFilterSelect.addEventListener('change', filterLogs);
  }

  var threatSearchInput = document.getElementById('st-threat-search-input');
  var threatFilterSelect = document.getElementById('st-threat-category-filter');
  var threatsTable = document.getElementById('st-threat-logs-table');
  if (threatsTable && threatSearchInput && threatFilterSelect) {
    var threatRows = Array.prototype.slice.call(threatsTable.querySelectorAll('tbody tr'));
    function filterThreats() {
      var query = (threatSearchInput.value || '').trim().toLowerCase();
      var category = (threatFilterSelect.value || '').trim().toLowerCase();
      threatRows.forEach(function (row) {
        var rowText = (row.getAttribute('data-search') || '').toLowerCase();
        var cat = (row.getAttribute('data-cat') || '').toLowerCase();
        var matchesQuery = !query || rowText.indexOf(query) !== -1;
        var matchesCategory = !category || cat.indexOf(category) !== -1;
        row.style.display = (matchesQuery && matchesCategory) ? '' : 'none';
      });
    }
    threatSearchInput.addEventListener('input', filterThreats);
    threatFilterSelect.addEventListener('change', filterThreats);
  }

  // Dynamic switcher for Webhook platforms (Telegram vs Webhook URL)
  var webhookPlatform = document.getElementById('st-webhook-platform');
  var telegramGroup = document.getElementById('st-telegram-fields-group');
  var webhookUrlGroup = document.getElementById('st-webhook-url-group');

  if (webhookPlatform && telegramGroup && webhookUrlGroup) {
    function updateWebhookPlatformUI() {
      var isTelegram = webhookPlatform.value === 'telegram';
      telegramGroup.style.display = isTelegram ? 'grid' : 'none';
      webhookUrlGroup.style.display = isTelegram ? 'none' : 'block';
    }
    webhookPlatform.addEventListener('change', updateWebhookPlatformUI);
    updateWebhookPlatformUI();
  }
});
