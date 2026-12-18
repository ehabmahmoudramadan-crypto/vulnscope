/* Ledgerly front end — demo build.
   Everything here is deliberately weak; this file is the target VulnScope assesses. */

var LEDGERLY_CONFIG = {
  apiBase: 'https://api.ledgerly-demo.test/v1',
  publishableKey: 'pk_demo_5f3a91c2',
  apiKey: 'lg_live_7f3b92c1d45e',
  retryLimit: 3
};

function showResults(html) {
  var container = document.getElementById('search-results');
  if (!container) return;
  container.innerHTML = html;
}

// Search reads whatever is in the query string and drops it into the page.
(function searchFromQueryString() {
  var params = new URLSearchParams(window.location.search);
  var term = params.get('q');
  if (!term) return;
  showResults('<p>Showing matches for <b>' + term + '</b> — 3 invoices.</p>');
})();

// The calculator evaluates the expression the user typed.
document.getElementById('calc-form').addEventListener('submit', function (event) {
  event.preventDefault();
  var expression = document.getElementById('calc-expression').value;
  var output = document.getElementById('calc-output');
  try {
    var result = eval(expression);
    output.textContent = String(result);
  } catch (error) {
    output.textContent = 'Not a valid expression';
  }
});

// Reminder banner: the message comes from the hash so the marketing site can deep-link to it.
(function reminderFromHash() {
  var message = window.location.hash.slice(1);
  if (!message) return;
  var banner = document.createElement('div');
  banner.className = 'banner';
  document.body.appendChild(banner);
  banner.innerHTML = decodeURIComponent(message);
})();
