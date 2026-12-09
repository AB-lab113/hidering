/* HIDERING — shared site behaviour: scroll reveal + mobile nav toggle */
(function () {
  // Scroll reveal
  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && reveals.length) {
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (e, i) {
        if (e.isIntersecting) {
          setTimeout(function () { e.target.classList.add('visible'); }, i * 70);
          observer.unobserve(e.target);
        }
      });
    }, { threshold: 0.1 });
    reveals.forEach(function (el) { observer.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add('visible'); });
  }

  // Mobile nav toggle
  var toggle = document.querySelector('.nav-toggle');
  var links = document.querySelector('.nav-links');
  if (toggle && links) {
    toggle.addEventListener('click', function () {
      links.classList.toggle('open');
    });
    links.addEventListener('click', function (e) {
      if (e.target.tagName === 'A') links.classList.remove('open');
    });
  }
})();

/* HIDERING — end-of-project notice (December 2026).
   Shows a dialog on the first page of each visit, then a small reopen button. */
(function () {
  if (document.getElementById('hrg-closing')) return;

  var KEY = 'hrg-closing-seen-v1';
  var GITHUB = 'https://github.com/AB-lab113/hidering';
  var TELEGRAM = 'https://t.me/hidering';

  var TEXT = {
    en: {
      badge: 'Project status',
      title: 'HIDERING is closing',
      lead: 'This website and the last public node will shut down around <strong>15&nbsp;May&nbsp;2027</strong> if no new miners join the network. The project has not been maintained since December 2026.',
      whyTitle: 'Why',
      why: [
        'There are not enough miners to keep the network alive.',
        'Making post-quantum transactions untraceable (anonymous post-quantum signatures) is a research problem that is too complex for a single developer.'
      ],
      doneTitle: 'What has already been closed',
      done: [
        '<strong>Mining pool</strong> — closed. Every miner was paid in full.',
        '<strong>OTC bot</strong> — closed. Every open order was refunded.',
        '<strong>Flash Chat</strong> and <strong>block explorer</strong> — closed.'
      ],
      stillTitle: 'What you can still do',
      still: [
        '<strong>Mine solo:</strong> download the binaries from <a href="' + GITHUB + '/releases" target="_blank" rel="noopener">GitHub</a> and run your own node. The seed nodes point to the last public node.',
        '<strong>Keep developing:</strong> the code is open source on <a href="' + GITHUB + '" target="_blank" rel="noopener">GitHub</a>. Anyone interested can continue the work on anonymous post-quantum signatures.',
        '<strong>Talk to us:</strong> the Telegram group stays open — <a href="' + TELEGRAM + '" target="_blank" rel="noopener">t.me/hidering</a>.'
      ],
      github: 'GitHub',
      close: 'I understand',
      pill: 'Closing in May 2027 — details',
      lang: 'Français'
    },
    fr: {
      badge: 'État du projet',
      title: 'HIDERING ferme',
      lead: 'Ce site et le dernier nœud public seront arrêtés vers le <strong>15&nbsp;mai&nbsp;2027</strong> si aucun nouveau mineur ne rejoint le réseau. Le projet n’est plus maintenu depuis décembre 2026.',
      whyTitle: 'Pourquoi',
      why: [
        'Il n’y a pas assez de mineurs pour faire vivre le réseau.',
        'Rendre les transactions post-quantiques intraçables (signatures post-quantiques anonymes) est un problème de recherche trop complexe pour un développeur seul.'
      ],
      doneTitle: 'Ce qui est déjà fermé',
      done: [
        '<strong>Pool de minage</strong> — fermée. Tous les mineurs ont été payés intégralement.',
        '<strong>Bot OTC</strong> — fermé. Tous les ordres ouverts ont été remboursés.',
        '<strong>Flash Chat</strong> et <strong>explorateur de blocs</strong> — fermés.'
      ],
      stillTitle: 'Ce que vous pouvez encore faire',
      still: [
        '<strong>Miner en solo :</strong> téléchargez les binaires sur <a href="' + GITHUB + '/releases" target="_blank" rel="noopener">GitHub</a> et lancez votre propre nœud. Les seed nodes mènent au dernier nœud public.',
        '<strong>Continuer le développement :</strong> le code est open source sur <a href="' + GITHUB + '" target="_blank" rel="noopener">GitHub</a>. Toute personne intéressée peut poursuivre le travail sur les signatures post-quantiques anonymes.',
        '<strong>Nous écrire :</strong> le groupe Telegram reste ouvert — <a href="' + TELEGRAM + '" target="_blank" rel="noopener">t.me/hidering</a>.'
      ],
      github: 'GitHub',
      close: 'J’ai compris',
      pill: 'Fermeture en mai 2027 — détails',
      lang: 'English'
    }
  };

  var css = '' +
    '#hrg-closing{position:fixed;inset:0;z-index:1000;display:none;align-items:center;justify-content:center;padding:1.25rem;background:rgba(0,0,0,.78);backdrop-filter:blur(4px)}' +
    '#hrg-closing.open{display:flex}' +
    '#hrg-closing .hc-box{position:relative;width:100%;max-width:640px;max-height:calc(100vh - 2.5rem);overflow-y:auto;background:#0E0E0E;border:1px solid rgba(201,150,76,.5);border-radius:6px;padding:2rem 2rem 1.5rem;color:#D4CFC0;font-family:Inter,sans-serif;font-weight:300;line-height:1.6;box-shadow:0 0 60px rgba(201,150,76,.12)}' +
    '#hrg-closing .hc-top{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:.9rem}' +
    '#hrg-closing .hc-badge{font-family:"Fira Mono",monospace;font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;color:#E8BB7A;border:1px solid rgba(201,150,76,.5);padding:.2rem .6rem;border-radius:3px}' +
    '#hrg-closing .hc-lang{background:none;border:0;color:#C9964C;font:inherit;font-size:.85rem;cursor:pointer;text-decoration:underline;padding:.2rem}' +
    '#hrg-closing h2{font-family:Cinzel,serif;font-weight:700;color:#F0ECE0;font-size:1.7rem;line-height:1.25;margin:0 0 .8rem}' +
    '#hrg-closing h3{font-family:Cinzel,serif;font-weight:600;color:#E8BB7A;font-size:1rem;margin:1.2rem 0 .4rem}' +
    '#hrg-closing p{margin:0;font-size:.98rem}' +
    '#hrg-closing ul{margin:0;padding-left:1.2rem}' +
    '#hrg-closing li{margin:.3rem 0;font-size:.95rem}' +
    '#hrg-closing strong{color:#F0ECE0;font-weight:500}' +
    '#hrg-closing a{color:#E8BB7A}' +
    '#hrg-closing .hc-actions{display:flex;justify-content:flex-end;flex-wrap:wrap;gap:.7rem;margin-top:1.6rem}' +
    '#hrg-closing .hc-btn{display:inline-block;font-family:Inter,sans-serif;font-size:.9rem;font-weight:500;padding:.6rem 1.3rem;border-radius:3px;cursor:pointer;text-decoration:none;border:1px solid #C9964C}' +
    '#hrg-closing .hc-ghost{background:transparent;color:#E8BB7A}' +
    '#hrg-closing .hc-main{background:#C9964C;color:#080808}' +
    '#hrg-closing .hc-main:hover{background:#E8BB7A}' +
    '#hrg-closing .hc-btn:focus-visible,#hrg-closing .hc-lang:focus-visible,#hrg-closing-pill:focus-visible{outline:2px solid #E8BB7A;outline-offset:2px}' +
    '#hrg-closing-pill{position:fixed;left:50%;bottom:1rem;transform:translateX(-50%);z-index:999;display:none;max-width:calc(100% - 2rem);background:#0E0E0E;color:#E8BB7A;border:1px solid rgba(201,150,76,.5);border-radius:999px;padding:.5rem 1.1rem;font-family:Inter,sans-serif;font-size:.85rem;cursor:pointer;box-shadow:0 4px 20px rgba(0,0,0,.6)}' +
    '#hrg-closing-pill.show{display:block}' +
    'body.hc-lock{overflow:hidden}' +
    '@media(max-width:600px){#hrg-closing .hc-box{padding:1.5rem 1.2rem 1.2rem}#hrg-closing h2{font-size:1.35rem}}';

  var style = document.createElement('style');
  style.id = 'hrg-closing-style';
  style.textContent = css;
  document.head.appendChild(style);

  var overlay = document.createElement('div');
  overlay.id = 'hrg-closing';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-labelledby', 'hrg-closing-title');
  document.body.appendChild(overlay);

  var pill = document.createElement('button');
  pill.id = 'hrg-closing-pill';
  pill.type = 'button';
  document.body.appendChild(pill);

  var lang = /^fr\b/i.test(navigator.language || '') ? 'fr' : 'en';

  function list(items) {
    return '<ul>' + items.map(function (t) { return '<li>' + t + '</li>'; }).join('') + '</ul>';
  }

  function render() {
    var t = TEXT[lang];
    overlay.innerHTML =
      '<div class="hc-box">' +
        '<div class="hc-top"><span class="hc-badge">' + t.badge + '</span>' +
        '<button type="button" class="hc-lang">' + t.lang + '</button></div>' +
        '<h2 id="hrg-closing-title">' + t.title + '</h2>' +
        '<p>' + t.lead + '</p>' +
        '<h3>' + t.whyTitle + '</h3>' + list(t.why) +
        '<h3>' + t.doneTitle + '</h3>' + list(t.done) +
        '<h3>' + t.stillTitle + '</h3>' + list(t.still) +
        '<div class="hc-actions">' +
          '<a class="hc-btn hc-ghost" href="' + GITHUB + '" target="_blank" rel="noopener">' + t.github + '</a>' +
          '<button type="button" class="hc-btn hc-main hc-close">' + t.close + '</button>' +
        '</div>' +
      '</div>';
    document.documentElement.setAttribute('data-hc-lang', lang);
    pill.textContent = '⚠ ' + t.pill;
    overlay.querySelector('.hc-lang').addEventListener('click', function () {
      lang = lang === 'en' ? 'fr' : 'en';
      render();
      overlay.querySelector('.hc-lang').focus();
    });
    overlay.querySelector('.hc-close').addEventListener('click', close);
  }

  function open() {
    overlay.classList.add('open');
    pill.classList.remove('show');
    document.body.classList.add('hc-lock');
    var box = overlay.querySelector('.hc-box');
    if (box) box.scrollTop = 0;
    var btn = overlay.querySelector('.hc-close');
    if (btn) { try { btn.focus({ preventScroll: true }); } catch (e) { btn.focus(); } }
  }

  function close() {
    overlay.classList.remove('open');
    document.body.classList.remove('hc-lock');
    pill.classList.add('show');
    try { sessionStorage.setItem(KEY, '1'); } catch (e) {}
  }

  overlay.addEventListener('click', function (e) { if (e.target === overlay) close(); });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && overlay.classList.contains('open')) close();
  });
  pill.addEventListener('click', open);

  render();
  var seen = false;
  try { seen = sessionStorage.getItem(KEY) === '1'; } catch (e) {}
  if (seen) { pill.classList.add('show'); } else { open(); }
})();
