#!/usr/bin/env python3
"""Page Haute disponibilité 1.9.7 (schéma unique « Raccordement ») avec un état d'API simulé : deux nœuds, kstore-01a
en maintenance (réplication et lien HA coupés), puis en resynchronisation (lien rétabli, ~400 Mo/s sur la
réplication) ; kstore-01b actif ; débits inventés, cartes inversées entre les nœuds comme sur un vrai cluster. Adresses de
documentation RFC 5737. Pour montrer le résultat avant toute construction.

Usage : ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier> [port]   (dans un autre terminal)
        ~/.local/kstore-tools/venv/bin/python tools/demo/captures-ha-schema-unique.py <dossier> [port] [sortie] [largeurs]
        largeurs : px séparés par des virgules (défaut 1440) ; KSTORE_ETATS : états à prendre (défaut maintenance,resynchro,normal ;
        aussi aa = actif / actif avec témoin, n3 = 3 nœuds, vlan = stockage en VLAN sur la carte de management)
Sortie par défaut ~/captures/kstore-1.9.7 : ha-schema-unique-<état>-<largeur>-<langue>-<thème>.png. Affiche les erreurs JS,
le défilement horizontal du schéma (« coupé » : 0 attendu dès 1280 px) et de la page, et les textes qui sortent du schéma.
"""
import json
import os
import sys
import time

from playwright.sync_api import sync_playwright

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, RACINE)
from kstore import debits as dbt  # noqa: E402
from kstore import majcluster as mc  # noqa: E402

DOSSIER = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19100
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.expanduser('~/captures/kstore-1.9.7')
URL = f'http://127.0.0.1:{PORT}'
PRET = "document.querySelector('#main .page h1') && !document.querySelector('#main .chargement, #main .kst > .loading') && document.querySelector('.ha-schema')"

T = time.time()
LIENS = {'mgmt': True, 'st': True, 'rep': True}
# cartes inversées entre les deux nœuds, comme sur un vrai cluster : 01a ens192 = management, ens224 = stockage ;
# 01b l'inverse ; réplication ens256 des deux côtés


def etat(quoi: str) -> dict:
    if quoi in ('aa', 'n3', 'vlan'):
        return AUTRES[quoi]()
    resync, normal = quoi == 'resynchro', quoi == 'normal'
    agent = {
        'enabled': True, 'mode': 'ap', 'cluster': 'cl-demo', 'node': 'kstore-01b', 'peer': 'kstore-01a', 'role': 'active',
        'maintenance': False, 'coupe_lien': False, 'coupe_repl': False, 'arret': False,
        'pairs_coupes': [] if resync or normal else ['kstore-01a'],
        'vip': '192.0.2.222/24', 'st_ip': '192.0.2.21/24', 'iface': 'ens192', 'mgmt_ip': '198.51.100.21',
        'mgmt_iface': 'ens224', 'mgmt_net': '198.51.100.0/24', 'local_ip': '203.0.113.21', 'peer_ip': '203.0.113.20',
        'peer_mgmt': '198.51.100.20', 'rep_iface': 'ens256', 'port_drbd': 7789, 'port_ha': 7795, 'since': T - 3 * 3600,
        'liens': LIENS, 'roles': {}, 'state_hash': 'abc', 'ressources': {},
        'drbd': ({'cs': 'Connected', 'role': 'Primary', 'disk': 'UpToDate', 'peer_disk': 'UpToDate', 'oos_kib': 0} if normal else
                 {'cs': 'SyncSource', 'role': 'Primary', 'disk': 'UpToDate', 'peer_disk': 'Inconsistent', 'sync': 45.2,
                  'finish': '0:05:40', 'oos_kib': 7_700_000} if resync else
                 {'cs': 'StandAlone', 'role': 'Primary', 'disk': 'UpToDate', 'peer_disk': 'DUnknown', 'oos_kib': 14_050_000}),
    }
    # resynchronisation : ~400 Mo/s sur la réplication des deux nœuds, débit client modéré sur le stockage de l'actif
    ici = {'ens224': 220_000, 'ens192': 60_000_000 if resync else 45_000_000, 'ens256': 405_000_000 if resync else 32_000_000 if normal else 0}
    pair = {'ens192': 180_000, 'ens224': 0, 'ens256': 404_000_000 if resync else 32_000_000 if normal else 0}
    daemon = {
        'peer_alive': True, 'seen': {'repl': 1 if resync or normal else None, 'mgmt': 1}, 'alert': '', 'ecart': '', 'en_cours': resync,
        'proc': {}, 'debits': {'if': ici, 'drbd': {}},
        'peer': {'role': 'passive', 'maint': not normal, 'mgmt_iface': 'ens192', 'iface': 'ens224', 'rep_iface': 'ens256',
                 'st_ip': '192.0.2.20/24', 'since': T - 3600, 'liens': LIENS, 'roles': {}, 'hash': 'abc',
                 'deb': {'if': pair, 'drbd': {}}},
        'events': [{'t': T - 3600, 'msg': 'kstore-01a en maintenance : réplication et lien HA coupés volontairement, ce nœud sert seul et ne décide plus rien à son sujet'},
                   {'t': T - 3 * 3600, 'msg': 'kstore-ha démarré : nœud kstore-01b, pair kstore-01a (203.0.113.20 / 198.51.100.20)'}],
    }
    if resync:
        daemon['events'].insert(0, {'t': T - 120, 'msg': 'kstore-01a rétablit le lien HA (sortie de maintenance)'})
    return {'agent': agent, 'daemon': daemon, 'vise': mc.noeud_vise(agent, daemon), 'noeuds': mc.etat_noeuds(agent, daemon),
            'debits_liens': dbt.par_noeud(agent, daemon), 'actions': mc.actions_noeuds(agent, daemon, True), 'immuable': True}


def _complet(agent, daemon):
    return {'agent': agent, 'daemon': daemon, 'vise': mc.noeud_vise(agent, daemon), 'noeuds': mc.etat_noeuds(agent, daemon),
            'debits_liens': dbt.par_noeud(agent, daemon), 'actions': mc.actions_noeuds(agent, daemon, True), 'immuable': True}


def _vlan() -> dict:
    e = etat('normal')
    e['agent'].update({'mgmt_iface': 'ens192', 'iface': 'ens192.1030'})
    e['daemon']['peer'].update({'mgmt_iface': 'ens192', 'iface': 'ens192.1030'})
    return _complet(e['agent'], e['daemon'])


def _aa() -> dict:
    e = etat('normal')
    a, d = e['agent'], e['daemon']
    ok = {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate', 'oos_kib': 0}
    a.update({'mode': 'aa', 'vip_b': '192.0.2.223/24', 'temoin': '198.51.100.33',
              'ressources': {'kha': {'role': 'passive', 'pref': 'kstore-01a', 'drbd': {**ok, 'role': 'Secondary'}},
                             'khb': {'role': 'active', 'pref': 'kstore-01b', 'drbd': {**ok, 'role': 'Primary'}}}})
    d['peer'].update({'role': 'active', 'res': {'kha': {'role': 'active', 'disk': 'UpToDate'}, 'khb': {'role': 'passive', 'disk': 'UpToDate'}}})
    d['temoin'] = {'ok': True, 'pair': 1}
    return _complet(a, d)


def _n3() -> dict:
    e = etat('normal')
    a, d = e['agent'], e['daemon']
    n = [{'name': f'kstore-01{x}', 'mgmt_ip': f'198.51.100.2{i}', 'rep_ip': f'203.0.113.2{i}'} for i, x in enumerate('abc')]
    ok = {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}
    a.update({'mode': 'n3', 'nodes': n, 'rep_net': '203.0.113.0/24', 'vips': {'kha': '192.0.2.221/24', 'khb': '192.0.2.222/24', 'khc': '192.0.2.223/24'},
              'ressources': {'kha': {'role': 'passive', 'drbd': ok}, 'khb': {'role': 'active', 'drbd': ok}}})
    pair = {'maint': False, 'mgmt_iface': 'ens192', 'iface': 'ens224', 'rep_iface': 'ens256', 'since': T - 3600, 'liens': LIENS, 'roles': {}, 'hash': 'abc'}
    d['peers'] = {'kstore-01a': {**pair, 'st_ip': '192.0.2.20/24', 'res': {'kha': {'role': 'active', **ok}, 'khc': {'role': 'passive', **ok}}},
                  'kstore-01c': {**pair, 'st_ip': '192.0.2.22/24', 'res': {'khc': {'role': 'active', **ok}, 'khb': {'role': 'passive', **ok}}}}
    d['peers_alive'] = {'kstore-01a': True, 'kstore-01c': True}
    d['seen'] = {x: {'repl': 1, 'mgmt': 1} for x in d['peers']}
    return _complet(a, d)


AUTRES = {'aa': _aa, 'n3': _n3, 'vlan': _vlan}
LARGEURS = [int(x) for x in (sys.argv[4] if len(sys.argv) > 4 else '1440').split(',')]
ETATS = os.environ.get('KSTORE_ETATS', 'maintenance,resynchro,normal').split(',')
# défilement du cadre du schéma et de la page ; textes hors du dessin, qui se recouvrent ou cachés par un nœud
MESURE = '''() => {
  const s = [...document.querySelectorAll('.ha-schema svg.schema')].find((x) => x.getBoundingClientRect().width), r = s.getBoundingClientRect(), p = s.parentElement;
  const vus = [...s.querySelectorAll('text')].filter((t) => t.textContent.trim() && t.getClientRects().length && getComputedStyle(t).visibility !== 'hidden')
    .map((t) => [t.textContent, t.getBoundingClientRect()]);
  const recouvre = [];
  vus.forEach(([a, x], i) => vus.slice(i + 1).forEach(([b, y]) => {
    const dx = Math.min(x.right, y.right) - Math.max(x.left, y.left), dy = Math.min(x.bottom, y.bottom) - Math.max(x.top, y.top);
    if (dx > 1 && dy > 4) recouvre.push(a + ' / ' + b);
  }));
  const na = s.querySelector('.nd-a'), nb = s.querySelector('.nd-b');
  const caches = na ? [...s.querySelectorAll('text[data-larg]')].filter((t) => { const b = t.getBoundingClientRect();
    return b.width && (b.left < na.getBoundingClientRect().right || b.right > nb.getBoundingClientRect().left); }).map((t) => t.textContent) : [];
  return { cachés: caches, dessin: Math.round(r.width), cadre: p.clientWidth, coupé: p.scrollWidth - p.clientWidth,
    page: document.documentElement.scrollWidth - innerWidth, dehors: vus.filter(([, b]) => b.left < r.left - 1 || b.right > r.right + 1).map(([t]) => t), recouvre };
}'''
MAJ = {'plan': None, 'node': 'kstore-01b', 'peer': 'kstore-01a', 'cycle': False, 'pair_lu': None}

cookie = json.load(open(os.path.join(DOSSIER, 'cookie')))
os.makedirs(OUT, exist_ok=True)
with sync_playwright() as p:
    nav = p.chromium.launch()
    for (larg, lang, theme, quoi) in [(w, l, t, q) for w in LARGEURS for q in ETATS for l in ('fr', 'en') for t in ('light', 'dark')]:
        ETAT = etat(quoi)
        ctx = nav.new_context(viewport={'width': larg, 'height': 1000}, color_scheme=theme, bypass_csp=True,
                              locale='en-US' if lang == 'en' else 'fr-FR')
        ctx.add_cookies([{'name': cookie['name'], 'value': cookie['value'], 'url': URL}])
        ctx.add_init_script(f"try {{ localStorage.setItem('kstore.lang', '{lang}'); localStorage.removeItem('kstore.theme'); }} catch (e) {{}}")
        ctx.route('**/api/ha', lambda r, *_, e=json.dumps(ETAT): r.fulfill(status=200, content_type='application/json', body=e))
        ctx.route('**/api/ha/maj-cluster', lambda r: r.fulfill(status=200, content_type='application/json', body=json.dumps(MAJ)))
        pg = ctx.new_page()
        errs = []
        pg.on('pageerror', lambda e: errs.append(str(e)))
        pg.goto(f'{URL}/#/ha')
        try:
            pg.wait_for_function(PRET, timeout=15000)
        except Exception:
            print("pas prêt", errs, pg.evaluate("document.querySelector('#main').innerText.slice(0, 400)"))
            raise
        pg.wait_for_timeout(800)
        f = os.path.join(OUT, f'ha-schema-unique-{quoi}-{larg}-{lang}-{theme}.png')
        pg.screenshot(path=f, full_page=True)
        if quoi == 'maintenance':
            # infobulle ouverte au clavier (focus) sur « Redémarrer » du nœud en maintenance
            pg.evaluate("document.querySelector('.ntb [data-id=reboot]').focus()")
            pg.wait_for_timeout(300)
            pg.screenshot(path=f.replace('.png', '-infobulle.png'), full_page=True)
            # « Mettre à jour » du nœud qui sert seul (image écrite sans redémarrer) : 2ᵉ barre
            pg.evaluate("document.querySelectorAll('.ntb')[1].querySelector('[data-id=maj]').focus()")
            pg.wait_for_timeout(300)
            pg.screenshot(path=f.replace('.png', '-image-seule.png'), full_page=True)
        visibles = pg.evaluate("[...document.querySelectorAll('.ha-schema .carte')].filter((c) => c.offsetParent).map((c) => c.querySelector('h2').textContent)")
        print(os.path.basename(f), pg.evaluate(MESURE), 'cartes visibles :', visibles, 'erreurs JS :', errs)
        ctx.close()
    nav.close()
