(function () {
  'use strict';

  var config = window.SolutiontechContentProtection || {};

  function isEditable(target) {
    if (!target || !target.closest) {
      return false;
    }
    var editable = target.closest('input, textarea, select, [contenteditable]');
    if (!editable) {
      return false;
    }
    return !editable.hasAttribute('contenteditable') || String(editable.getAttribute('contenteditable')).toLowerCase() !== 'false';
  }

  function isImage(target) {
    return Boolean(target && target.closest && target.closest('img, picture'));
  }

  if (config.protectImages) {
    document.documentElement.classList.add('st-protect-images');
  }

  if (config.protectText) {
    document.documentElement.classList.add('st-protect-text');

    document.addEventListener('copy', function (event) {
      if (!isEditable(event.target)) {
        event.preventDefault();
      }
    });

    document.addEventListener('cut', function (event) {
      if (!isEditable(event.target)) {
        event.preventDefault();
      }
    });
  }

  if (config.blockImageDrag) {
    document.addEventListener('dragstart', function (event) {
      if (isImage(event.target)) {
        event.preventDefault();
      }
    });
  }

  if (config.blockContextMenu) {
    document.addEventListener('contextmenu', function (event) {
      if (!isEditable(event.target)) {
        event.preventDefault();
      }
    });
  }

  if (config.blockCopyShortcuts) {
    document.addEventListener('keydown', function (event) {
      if (isEditable(event.target) || !(event.ctrlKey || event.metaKey)) {
        return;
      }

      var key = String(event.key || '').toLowerCase();
      if (['c', 's', 'u', 'p'].indexOf(key) !== -1) {
        event.preventDefault();
      }
    });
  }
})();
