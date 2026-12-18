/**
 * The evaluation corpus.
 *
 * Thirty short samples, fifteen with a weakness planted and fifteen that look
 * similar but are safe. The safe half is the point: every "clean" sample is a
 * shape that a pattern scanner is tempted to flag (innerHTML with concatenated
 * data, a tainted variable that never reaches a sink, a literal eval, an
 * integrity hash that is present).
 *
 * Authored by the same person who wrote the rules, on purpose: this measures
 * the rules against the cases their author thought of, which is the optimistic
 * case. See README for the limits that follow from that.
 */
export const samples = [
  {
    id: 'v01',
    kind: 'js',
    planted: ['VS-DOM-01'],
    note: 'query string written straight into innerHTML',
    code: [
      "const container = document.getElementById('out');",
      "const term = new URLSearchParams(location.search).get('q');",
      "container.innerHTML = '<b>' + term + '</b>';",
    ].join('\n'),
  },
  {
    id: 'v02',
    kind: 'js',
    planted: ['VS-DOM-01'],
    note: 'hash copied into a local variable, then into innerHTML',
    code: [
      'function render() {',
      '  const fragment = window.location.hash.slice(1);',
      "  document.getElementById('preview').innerHTML = fragment;",
      '}',
    ].join('\n'),
  },
  {
    id: 'v03',
    kind: 'html',
    planted: ['VS-DOM-02'],
    note: 'document.write fed from the query string',
    code: [
      '<div id="report"></div>',
      '<script>',
      "  var quarter = new URLSearchParams(location.search).get('quarter');",
      "  document.write('<h2>' + quarter + '</h2>');",
      '</script>',
    ].join('\n'),
  },
  {
    id: 'v04',
    kind: 'js',
    planted: ['VS-JS-03'],
    note: 'eval of a form field',
    code: [
      "document.getElementById('run').addEventListener('click', function () {",
      "  const expression = document.getElementById('expr').value;",
      '  const value = eval(expression);',
      "  document.getElementById('out').textContent = String(value);",
      '});',
    ].join('\n'),
  },
  {
    id: 'v05',
    kind: 'html',
    planted: ['VS-MIX-04'],
    note: 'plain-HTTP subresource on an HTTPS page',
    code: [
      '<article>',
      '  <h1>Deploy notes</h1>',
      '  <img src="http://static.example-cdn.test/badge.svg" alt="build">',
      '</article>',
    ].join('\n'),
  },
  {
    id: 'v06',
    kind: 'html',
    planted: ['VS-SRI-05'],
    note: 'third-party script with no integrity hash',
    code: [
      '<head>',
      '  <script src="https://cdn.jsdelivr-delivery.test/chart-2.9.4.min.js"></script>',
      '</head>',
    ].join('\n'),
  },
  {
    id: 'v07',
    kind: 'js',
    planted: ['VS-SEC-07'],
    note: 'live-shaped API key in client configuration',
    code: [
      'const config = {',
      "  region: 'eu-west-1',",
      "  apiKey: 'lg_live_9aH2lPq7Zx81mNbV',",
      '};',
    ].join('\n'),
  },
  {
    id: 'v08',
    kind: 'html',
    planted: ['VS-CMT-08'],
    note: 'comment naming an internal address and where the password lives',
    code: [
      '<main>',
      '  <!-- staging db is 10.24.8.11, password is in the shared vault under ops/db -->',
      '  <h1>Status</h1>',
      '</main>',
    ].join('\n'),
  },
  {
    id: 'v09',
    kind: 'html',
    planted: ['VS-FRM-09'],
    note: 'password submitted with GET; autocomplete is handled correctly',
    code: [
      '<form action="/session" method="get">',
      '  <input type="email" name="email">',
      '  <input type="password" name="password" autocomplete="current-password">',
      '  <button type="submit">Sign in</button>',
      '</form>',
    ].join('\n'),
  },
  {
    id: 'v10',
    kind: 'html',
    planted: ['VS-FRM-10'],
    note: 'POST form whose password field has no autocomplete hint',
    code: [
      '<form action="/session" method="post">',
      '  <input type="password" name="password" id="pw">',
      '  <button type="submit">Sign in</button>',
      '</form>',
    ].join('\n'),
  },
  {
    id: 'v11',
    kind: 'html',
    planted: ['VS-LNK-11'],
    note: 'target=_blank with no rel',
    code: ['<p>Read the <a href="https://docs.example.test/guide" target="_blank">integration guide</a>.</p>'].join('\n'),
  },
  {
    id: 'v12',
    kind: 'html',
    planted: ['VS-LIB-06', 'VS-SRI-05'],
    note: 'jQuery 1.12.4 from a CDN, no integrity',
    code: [
      '<head>',
      '  <script src="https://code.jquery.test/jquery-1.12.4.min.js"></script>',
      '</head>',
    ].join('\n'),
  },
  {
    id: 'v13',
    kind: 'js',
    planted: ['VS-DOM-02'],
    note: 'insertAdjacentHTML fed from the query string',
    code: [
      'const params = new URLSearchParams(location.search);',
      "const notice = params.get('notice');",
      "document.getElementById('banner').insertAdjacentHTML('beforeend', notice);",
    ].join('\n'),
  },
  {
    id: 'v14',
    kind: 'html',
    planted: ['VS-LIB-06', 'VS-SRI-05'],
    note: 'Bootstrap 3.3.7 stylesheet from a CDN, no integrity',
    code: [
      '<head>',
      '  <link rel="stylesheet" href="https://cdn.example-bootstrap.test/bootstrap/3.3.7/css/bootstrap.min.css">',
      '</head>',
    ].join('\n'),
  },
  {
    id: 'v15',
    kind: 'js',
    planted: ['VS-JS-03'],
    note: 'Function constructor built from a form field',
    code: [
      "const rule = new Function('return ' + document.getElementById('formula').value);",
      'const result = rule();',
    ].join('\n'),
  },

  {
    id: 'c01',
    kind: 'js',
    planted: [],
    note: 'innerHTML, but the value went through DOMPurify',
    code: ["document.getElementById('out').innerHTML = DOMPurify.sanitize(payload);"].join('\n'),
  },
  {
    id: 'c02',
    kind: 'js',
    planted: [],
    note: 'tainted value written with textContent',
    code: [
      'const term = location.hash.slice(1);',
      "document.getElementById('out').textContent = term;",
    ].join('\n'),
  },
  {
    id: 'c03',
    kind: 'js',
    planted: [],
    note: 'innerHTML of a constant string',
    code: ["document.getElementById('out').innerHTML = '<p class=\"empty\">No invoices yet.</p>';"].join('\n'),
  },
  {
    id: 'c04',
    kind: 'html',
    planted: [],
    note: 'target=_blank with rel=noopener noreferrer',
    code: ['<a href="https://example.test" target="_blank" rel="noopener noreferrer">Open</a>'].join('\n'),
  },
  {
    id: 'c05',
    kind: 'html',
    planted: [],
    note: 'an ordinary layout comment',
    code: ['<!-- the grid is 12 columns wide on desktop and 6 on mobile -->'].join('\n'),
  },
  {
    id: 'c06',
    kind: 'js',
    planted: [],
    note: 'key read from the environment at build time',
    code: ['const apiKey = process.env.STRIPE_KEY;'].join('\n'),
  },
  {
    id: 'c07',
    kind: 'html',
    planted: [],
    note: 'external script pinned with an integrity hash',
    code: [
      '<script src="https://cdn.example.test/lib-2.1.0.min.js" integrity="sha384-Kl9n0aBcD" crossorigin="anonymous"></script>',
    ].join('\n'),
  },
  {
    id: 'c08',
    kind: 'js',
    planted: [],
    note: 'JSON.parse instead of eval',
    code: ["const data = JSON.parse(document.getElementById('payload').textContent);"].join('\n'),
  },
  {
    id: 'c09',
    kind: 'html',
    planted: [],
    note: 'POST form with the correct autocomplete hint',
    code: [
      '<form action="/session" method="post">',
      '  <input type="password" name="password" autocomplete="current-password">',
      '  <button type="submit">Sign in</button>',
      '</form>',
    ].join('\n'),
  },
  {
    id: 'c10',
    kind: 'html',
    planted: [],
    note: 'same-origin script needs no integrity hash',
    code: ['<script src="app.js"></script>'].join('\n'),
  },
  {
    id: 'c11',
    kind: 'js',
    planted: [],
    note: 'tainted variable that never reaches a sink',
    code: ["const hash = window.location.hash;", "console.log('route', hash);"].join('\n'),
  },
  {
    id: 'c12',
    kind: 'js',
    planted: [],
    note: 'hard negative: innerHTML built from API data, no URL taint',
    code: [
      'function renderInvoice(invoice) {',
      "  const rows = invoice.lines.map((line) => '<tr><td>' + line.label + '</td></tr>').join('');",
      "  document.getElementById('lines').innerHTML = rows;",
      '}',
    ].join('\n'),
  },
  {
    id: 'c13',
    kind: 'js',
    planted: [],
    note: 'eval of a constant',
    code: ["const doubled = eval('2 * 2');"].join('\n'),
  },
  {
    id: 'c14',
    kind: 'html',
    planted: [],
    note: 'password field marked new-password',
    code: ['<input type="password" name="pin" autocomplete="new-password">'].join('\n'),
  },
  {
    id: 'c15',
    kind: 'html',
    planted: [],
    note: 'ordinary HTTPS image',
    code: ['<img src="https://static.example.test/logo.svg" alt="Logo">'].join('\n'),
  },
  {
    id: 'v16',
    kind: 'js',
    planted: ['VS-DOM-01'],
    note: 'taint crosses a function boundary: the sink is inside paint()',
    code: [
      'function paint(value) {',
      "  document.getElementById('note').innerHTML = value;",
      '}',
      'paint(location.hash.slice(1));',
    ].join('\n'),
  },
  {
    id: 'v17',
    kind: 'html',
    planted: ['VS-FRM-09'],
    note: 'form with no method attribute, so the browser defaults to GET',
    code: [
      '<form action="/session">',
      '  <input type="password" name="password" autocomplete="current-password">',
      '</form>',
    ].join('\n'),
  },

  {
    id: 'c16',
    kind: 'js',
    planted: [],
    note: 'innerHTML assigned from a local constant',
    code: [
      "const rows = '<tr><td>1</td></tr>';",
      "document.getElementById('t').innerHTML = rows;",
    ].join('\n'),
  },
  {
    id: 'c17',
    kind: 'html',
    planted: [],
    note: 'external stylesheet pinned with an integrity hash',
    code: [
      '<link rel="stylesheet" href="https://cdn.example.test/theme.css" integrity="sha384-XyZ" crossorigin="anonymous">',
    ].join('\n'),
  },
];
