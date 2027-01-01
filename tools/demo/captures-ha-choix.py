#!/usr/bin/env python3
"""Écrans de choix de la page Haute disponibilité avec un état d'API simulé : copie à garder, configuration refusée, prise de service forcée,
suppression d'un volume servi par un autre nœud. Adresses de documentation (RFC 5737). Aucune machine.

Usage : ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier> [port]   (dans un autre terminal)
        ~/.local/kstore-tools/venv/bin/python tools/demo/captures-ha-choix.py <dossier> <port> <sortie>
Clair et sombre, français et anglais, 1280 et 375 px. Sort en erreur si un texte est coupé ou dépasse, si la page défile sur le côté, si un
bouton est hors de l'écran, si du français reste en anglais ou si le navigateur signale une erreur."""
import json
import os
import re
import sys
import time

from playwright.sync_api import sync_playwright

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from kstore import debits as dbt  # noqa: E402
from kstore import majcluster as mc  # noqa: E402

DOSSIER, URL, OUT = sys.argv[1], f'http://127.0.0.1:{sys.argv[2]}', sys.argv[3]
T = time.time()
A, B, C = 'kstore-01a', 'kstore-01b', 'kstore-01c'
REFUS = {'motif': 'ancien', 'n': 12, 'date': T - 9 * 3600, 'ici': {'n': 15, 't': T - 3600}, 'pertes': ['volume comptabilite', 'volume projets-2026'],
         'cles': ['volumes:comptabilite', 'volumes:projets-2026'], 'manque': []}


def etat(mode='ap', role='active', vivant=True, **plus):
    ok = {'cs': 'StandAlone', 'role': 'Primary', 'disk': 'UpToDate', 'peer_disk': 'DUnknown', 'oos_kib': 1_400_000}
    res = {'role': role, 'drbd': ok}
    agent = {'enabled': True, 'mode': mode, 'cluster': 'cl-demo', 'node': B, 'peer': A, 'role': role, 'maintenance': False, 'coupe_lien': False, 'coupe_repl': False,
             'arret': False, 'pairs_coupes': [], 'vip': '192.0.2.222/24', 'vip_b': '192.0.2.223/24', 'temoin': '198.51.100.33', 'st_ip': '192.0.2.21/24',
             'iface': 'ens192', 'mgmt_ip': '198.51.100.21', 'mgmt_iface': 'ens224', 'mgmt_net': '198.51.100.0/24', 'local_ip': '203.0.113.21',
             'peer_ip': '203.0.113.20', 'peer_mgmt': '198.51.100.20', 'rep_iface': 'ens256', 'rep_net': '203.0.113.0/24', 'port_drbd': 7789, 'port_ha': 7795, 'since': T - 9000,
             'liens': {'mgmt': True, 'st': True, 'rep': True}, 'roles': {}, 'state_hash': 'abc', 'drbd': ok, 'ressources': {} if mode == 'ap' else {'kha': res, 'khb': res},
             'nodes': [{'name': n, 'mgmt_ip': f'198.51.100.2{i}', 'rep_ip': f'203.0.113.2{i}'} for i, n in enumerate((A, B, C))],
             'vips': {'kha': '192.0.2.221/24', 'khb': '192.0.2.222/24', 'khc': '192.0.2.223/24'}, **plus.pop('agent', {})}
    pair = {'role': 'passive', 'maint': False, 'mgmt_iface': 'ens224', 'iface': 'ens192', 'rep_iface': 'ens256', 'st_ip': '192.0.2.20/24', 'since': T - 3600,
            'liens': agent['liens'], 'roles': {}, 'hash': 'abc', 'res': {}}
    d = {'peer_alive': vivant, 'seen': {'repl': None, 'mgmt': 1 if vivant else None}, 'alert': '', 'ecart': '', 'proc': {}, 'events': [], 'peer': pair, **plus}
    if mode == 'n3':
        d.update(peers={A: pair, C: pair}, peers_alive={A: vivant, C: vivant}, seen={x: d['seen'] for x in (A, C)})
    return {'agent': agent, 'daemon': d, 'vise': mc.noeud_vise(agent, d), 'noeuds': mc.etat_noeuds(agent, d), 'debits_liens': dbt.par_noeud(agent, d),
            'actions': mc.actions_noeuds(agent, d, True), 'immuable': True}


COPIES = {'copies': {A: {'de': T - 7200, 'a': T - 5400, 'clients': 'doute', 'kib': 340_000}, B: {'de': T - 5400, 'a': None, 'clients': 'oui', 'kib': 1_400_000}}}
FORCE = {'gen': {'n': 12, 'id': 'a' * 16, 't': T - 9 * 3600}, 'volumes': ['archives', 'backups', 'projets'], 'absents': [{'nom': 'volume comptabilite', 'noeud': C}],
         'repris': [], 'muets': [A], 'plus_recents': [{'noeud': A, 'n': 15, 't': T - 3600}]}
PLAN = {'hash': 'x', 'irreversible': ['Suppression sur un autre nœud : volume comptabilite'], 'confirm': ['comptabilite'], 'absents': [], 'units': [
    {'domain': 'distant', 'title': 'Suppression sur un autre nœud : volume comptabilite', 'reversible': False, 'impact': 'données détruites',
     'steps': [{'action': 'remote.remove', 'object': 'comptabilite', 'before': 'présent', 'after': '—'}]}]}
# nom → (état, ce qu'il faut ouvrir) ; un bouton est désigné par son rang dans la zone
CAS = {
    'copie': (etat(agent={'sb': {'kha': COPIES}}), None),
    'copie-confirmer': (etat(agent={'sb': {'kha': COPIES}}), ".copies .copie:nth-child(2) .btn"),
    'copie-deux-ressources': (etat('aa', agent={'sb': {'kha': COPIES, 'khb': COPIES}}), None),
    'config': (etat('n3', config={A: REFUS}), None),
    'config-garder': (etat('n3', config={A: REFUS}), ".form .btn-row .btn-primary"),
    'config-accepter': (etat('n3', config={A: REFUS}), ".form .btn-row .btn-danger"),
    'config-accepter-deux-noeuds': (etat(config={A: REFUS}), ".form .btn-row .btn-danger"),
    'config-incomplete': (etat(config={A: {**REFUS, 'motif': 'incomplet', 'pertes': [], 'cles': [], 'manque': ['base des comptes SMB', 'jonction au domaine']}}), None),
    'inconnus': (etat(agent={'etat_inconnus': ['volume comptabilite']}), None),
    'forcer': (etat(role='passive', vivant=False), 'FORCER'),
    'supprimer-distant': (etat('n3'), 'PLAN'),
}
# textes coupés ou hors de leur cadre, défilement, boutons hors de l'écran ; le schéma des nœuds défile seul, voulu
MESURE = r'''(fenetre) => {
  const racine = fenetre ? [...document.querySelectorAll('[role=dialog], .modal')].pop() : document.querySelector('#main');
  const pb = [], W = innerWidth;
  if (document.documentElement.scrollWidth > W) pb.push('page : défile de ' + (document.documentElement.scrollWidth - W) + ' px');
  for (const e of racine.querySelectorAll('*')) {
    if (e.closest('.ha-schema, svg') || !e.getClientRects().length) continue;
    const r = e.getBoundingClientRect(), s = getComputedStyle(e), t = (e.textContent || '').trim().slice(0, 50);
    if (!t && e.tagName !== 'INPUT') continue;
    if (r.width && (r.right > W + 1 || r.left < -1)) { if (!e.closest('.tbl-wrap')) pb.push('hors écran : ' + t); }
    if (e.scrollWidth > e.clientWidth + 1 && e.clientWidth && s.display !== 'inline' && s.overflowX !== 'visible') pb.push((s.overflowX === 'hidden' ? 'coupé : ' : 'défile : ') + e.className + ' ' + t);
    if (e.matches('.btn') && (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1)) pb.push('bouton trop étroit : ' + t);
    const u = [...e.childNodes].find((n) => n.nodeType === 3 && n.data.trim());
    if (u) {        // mot coupé : premier et dernier caractère d'un même mot sur deux lignes
      for (const m of u.data.matchAll(/[\p{L}\d]{4,}/gu)) {
        const g = document.createRange(); g.setStart(u, m.index); g.setEnd(u, m.index + m[0].length);
        if (new Set([...g.getClientRects()].map((x) => Math.round(x.top))).size > 1) pb.push('mot coupé : ' + m[0]);
      }
    }
    if (parseFloat(s.fontSize) < 12 && [...e.childNodes].some((n) => n.nodeType === 3 && n.data.trim())) pb.push('texte < 12 px : ' + t);
  }
  return [...new Set(pb)];
}'''
FR = re.compile(r'\b(copie|garder|perdue?|servis?|aucun|nœuds?|données|effacées?|configuration de|rien|seulement|fichiers|réponse)\b', re.I)
cookie, echecs = json.load(open(os.path.join(DOSSIER, 'cookie'))), 0
os.makedirs(OUT, exist_ok=True)
with sync_playwright() as p:
    nav = p.chromium.launch()
    for larg in (1280, 375):
        for lang in ('fr', 'en'):
            for theme in ('light', 'dark'):
                for nom, (e, ouvrir) in CAS.items():
                    ctx = nav.new_context(viewport={'width': larg, 'height': 900 if larg > 400 else 812}, color_scheme=theme, bypass_csp=True, locale='en-US' if lang == 'en' else 'fr-FR')
                    ctx.add_cookies([{'name': cookie['name'], 'value': cookie['value'], 'url': URL}])
                    ctx.add_init_script(f"localStorage.setItem('kstore.lang', '{lang}'); localStorage.removeItem('kstore.theme');")
                    rep = lambda o: lambda r: r.fulfill(status=200, content_type='application/json', body=json.dumps(o))  # noqa: E731
                    ctx.route('**/api/ha', rep(e))
                    ctx.route('**/api/ha/force', rep(FORCE))
                    ctx.route('**/api/ha/maj-cluster', rep({'plan': None, 'node': B, 'peer': A, 'cycle': False, 'pair_lu': None}))
                    pg, errs = ctx.new_page(), []
                    pg.on('pageerror', lambda x, errs=errs: errs.append(str(x)))
                    pg.goto(f'{URL}/#/ha')
                    pg.wait_for_selector('#main .ha-schema', timeout=15000)
                    if ouvrir == 'PLAN':
                        pg.evaluate("(p) => { K.showPlan({}, {}, p, { reason: 'volume comptabilite' }); }", PLAN)
                    elif ouvrir == 'FORCER':
                        pg.get_by_role('button', name='Force activation' if lang == 'en' else "Forcer l'activation").click()
                    elif ouvrir:
                        pg.locator('#main ' + ouvrir).first.click()
                    if ouvrir:
                        pg.wait_for_selector('.choix-msg, .plan-unit', timeout=5000)
                    pg.wait_for_timeout(350)
                    pb = errs + pg.evaluate(MESURE, bool(ouvrir))
                    zone = pg.evaluate("(f) => (f ? [...document.querySelectorAll('[role=dialog], .modal')].pop() : document.querySelector('#main')).innerText", bool(ouvrir))
                    if lang == 'en':
                        pb += ['français : ' + x.group(0) for x in FR.finditer(zone)]
                    pg.screenshot(path=os.path.join(OUT, f'{nom}-{larg}-{lang}-{theme}.png'), full_page=not ouvrir)
                    if pb:
                        echecs += 1
                        print(f'ÉCHEC {nom} {larg} {lang} {theme} :', *pb[:12], sep='\n   ')
                    ctx.close()
    nav.close()
print(f'{len(CAS) * 8} écrans, {echecs} en échec')
sys.exit(bool(echecs))
