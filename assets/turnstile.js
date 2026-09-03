(function () {
  'use strict';

  function initTurnstile() {
    if (document.getElementById('solutiontech-turnstile-script')) {
      return;
    }
    var widget = document.querySelector('.cf-turnstile');
    if (!widget) {
      return;
    }

    var script = document.createElement('script');
    script.id = 'solutiontech-turnstile-script';
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
    script.async = true;
    script.defer = true;
    document.head.appendChild(script);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initTurnstile);
  } else {
    initTurnstile();
  }
})();
