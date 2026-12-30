"""Page Ports et documentation des flux réseau (section Ports commune v2, 1.7.7) : fichiers présents et branchés dans
l'interface, ports du code de kstore présents dans les données (tools/docs/ports_data.py), aucune commande de
pare-feu, aucune trace du lab ; lien de licence de l'À propos. Les contrôles des schémas (liens reliés aux boîtes,
textes dans leurs boîtes, polices, 3 colonnes) sont ceux du test commun tools/docs/test_ports_schemas.py."""
import ast
import importlib.util
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys

from kstore.agent import network
from kstore.api import main

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(RACINE, 'kstore', 'api', 'static')
DOCS_TOOLS = os.path.join(RACINE, 'tools', 'docs')
PORTS_DATA = pathlib.Path(DOCS_TOOLS) / 'ports_data.py'


def _donnees():
    spec = importlib.util.spec_from_file_location('ports_data', os.path.join(DOCS_TOOLS, 'ports_data.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.DONNEES


def _lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def _paires(flows):
    out = set()
    for f in flows:
        for p in (['TCP', 'UDP'] if f['proto'] == 'TCP+UDP' else [f['proto']]):
            out.add((f['port'], p))
    return out


def test_fichiers_presents_et_branches():
    for p in (('docs', 'ports.html'), ('docs', 'ports.md'), ('docs', 'ports.en.md'),
              ('kstore', 'api', 'static', 'pages', 'ports-data.js'), ('kstore', 'api', 'static', 'pages', 'ports.css')):
        assert os.path.getsize(os.path.join(RACINE, *p)) > 1000, p
    for s in ('seul', 'ha', 'repl', 'vcenter'):
        for lang in ('fr', 'en'):
            assert _lire('docs', 'images', f'ports-{s}-{lang}.svg').startswith('<svg')
    idx = _lire('kstore', 'api', 'static', 'index.html')
    for f in ('/static/pages/ports.css', '/static/pages/ports-data.js', '/ksocle/ports-view.js'):
        assert f'{f}?v={{{{v}}}}' in idx, f
    assert idx.index('ports-data.js') < idx.index('ports-view.js') < idx.index('/static/app.js')


def test_csp_stricte_aucun_style_dans_les_donnees():
    """CSP de l'interface style-src 'self' : feuille ports.css séparée, données et SVG sans CSS ni <style>."""
    assert "style-src 'self'" in main.CSP
    src = _lire('kstore', 'api', 'static', 'pages', 'ports-data.js')
    d = json.loads(src[src.index('= ') + 2:src.rindex(';')])
    assert 'css' not in d
    assert '<style' not in src
    assert '.psv' in _lire('kstore', 'api', 'static', 'pages', 'ports.css')


def test_generation_a_jour():
    avant = {p: _lire(*p) for p in (('docs', 'ports.md'), ('docs', 'ports.en.md'), ('docs', 'ports.html'),
                                     ('kstore', 'api', 'static', 'pages', 'ports-data.js'),
                                     ('kstore', 'api', 'static', 'pages', 'ports.css'))}
    r = subprocess.run([sys.executable, os.path.join(DOCS_TOOLS, 'schema-ports.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    for p, t in avant.items():
        assert _lire(*p) == t, f'{p} pas à jour : lancer tools/docs/schema-ports.py'


def test_ports_du_code_dans_le_tableau():
    flux = _paires(_donnees()['flows'])
    for service, (tcp, udp) in network.PORTS.items():
        for p in tcp:
            if service == 'nfs' and p == 32766:
                continue     # outgoing-port de statd : port source des avis SM_NOTIFY, aucune écoute (relevé ss)
            assert (str(p), 'TCP') in flux, (service, p)
        for p in udp:
            if service == 'nfs' and p == 2049:
                continue     # NFS sur UDP désactivé (relevé : rpcinfo sans nfs udp) — noté dans « absents »
            assert (str(p), 'UDP') in flux, (service, p)
    # ports NFS 3 fixés par kstore, tels qu'écrits dans /etc/nfs.conf.d
    conf = _lire('kstore', 'agent', 'shares.py')
    for k in ('port=20048', 'port=32765', 'outgoing-port=32766', 'port=32803', 'udp-port=32769'):
        assert k in conf
    from kstore import nfsinst
    assert set(nfsinst.PORTS_TCP) == set(network.PORTS['nfs'][0])
    from kstore.agent import ha
    assert ('7796', 'UDP') in flux and ha.PORT_TEMOIN == 7796
    for p in (7789, 7790, 7791, 7795):
        assert (str(p), 'TCP') in flux
    assert ('7795', 'UDP') in flux


def test_ports_dessines_dans_le_tableau():
    d = _donnees()
    flux = _paires(d['flows'])
    for dep in d['deployments']:
        for li in dep['links']:
            for p in (['TCP', 'UDP'] if li['proto'] == 'tcp+udp' else [li['proto'].upper()]):
                for port in li['port'].split(' · '):
                    assert (port, p) in flux, (dep['id'], li)


def test_aucune_commande_de_pare_feu():
    motif = re.compile(r'\b(nft|ufw|iptables|firewall-cmd|netsh|New-NetFirewallRule)\b')
    pub = ('docs', 'public') if os.path.isdir(os.path.join(RACINE, 'docs', 'public')) else ()    # à la racine dans la copie publique
    for p in (('docs', 'ports.html'), ('docs', 'ports.md'), ('docs', 'ports.en.md'), (*pub, 'README.md'), (*pub, 'README.fr.md'),
              ('kstore', 'api', 'static', 'pages', 'ports-data.js')):
        assert not motif.search(_lire(*p)), p


# plages privées RFC 1918 (10/8, 172.16/12, 192.168/16) données en entiers : la doc publique n'emploie que les
# plages de documentation RFC 5737 ; les noms du lab sont contrôlés par le garde-fou de publication
_RFC1918 = [ipaddress.ip_network((n, l)) for n, l in ((0x0A000000, 8), (0xAC100000, 12), (0xC0A80000, 16))]


def test_doc_publique_sans_trace_du_lab():
    for p in (('docs', 'ports.html'), ('docs', 'ports.md'), ('docs', 'ports.en.md'),
              ('kstore', 'api', 'static', 'pages', 'ports-data.js')):
        t = _lire(*p)
        for a in re.findall(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])', t):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            assert not any(ip in r for r in _RFC1918), (p, a)


def test_licence_de_l_a_propos():
    assert main.licence_url({'source': 'github', 'github_repo': 'komavil/kstore'}) == \
        'https://github.com/komavil/kstore/blob/main/LICENSE'
    assert main.licence_url({'source': 'gitlab', 'gitlab_url': 'https://gitlab.example.org/', 'project': 'grp/kstore'}) == \
        'https://gitlab.example.org/grp/kstore/-/blob/main/LICENSE'
    assert main.licence_url({'source': 'gitlab', 'gitlab_url': '', 'project': ''}) == main.LICENCE_GNU
    assert main.licence_url({'source': 'http', 'http_url': 'https://depot.example.org/'}) == main.LICENCE_GNU
    assert os.path.exists(os.path.join(RACINE, 'LICENSE'))


def test_a_propos_renvoie_le_lien_de_licence(monkeypatch):
    from fastapi.testclient import TestClient
    from kstore.api import auth, updates
    main.app.dependency_overrides[auth.optional] = lambda: auth.User('t', 't', 'reader', 'local')
    monkeypatch.setattr(updates, 'cfg', lambda: {'source': 'github', 'github_repo': 'exemple/kstore', 'gitlab_url': '',
                                                 'project': '', 'http_url': ''})
    monkeypatch.setattr(updates, 'last_check', lambda: {})
    try:
        r = TestClient(main.app).get('/api/about')
    finally:
        main.app.dependency_overrides.clear()
    assert r.status_code == 200
    a = r.json()
    assert a['license'] == 'AGPL-3.0-or-later'
    assert a['license_url'] == 'https://github.com/exemple/kstore/blob/main/LICENSE'
    assert a['repository'] == 'https://github.com/exemple/kstore'
    assert a['authors'] == 'Gregory Roche et Claude Code'


def _litteral(n, noms):
    """Valeur littérale au sens du lecteur statique du site kapsule (outils/ports_github.py) : constantes, listes,
    tuples, dictionnaires, noms définis plus haut, chaînes jointes par +, nombres négatifs."""
    if isinstance(n, ast.Constant):
        return True
    if isinstance(n, ast.Name):
        return n.id in noms
    if isinstance(n, (ast.List, ast.Tuple)):
        return all(_litteral(e, noms) for e in n.elts)
    if isinstance(n, ast.Dict):
        return None not in n.keys and all(_litteral(e, noms) for e in n.keys + n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _litteral(n.left, noms) and _litteral(n.right, noms)
    return isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub) and isinstance(n.operand, ast.Constant)


def test_donnees_purement_declaratives():
    """ports_data.py n'est fait que de données littérales (aucune fonction, aucun appel, aucun import) : le site
    kapsule le lit sans l'exécuter et affiche sinon son texte de repli au lieu du tableau et des schémas."""
    arbre = ast.parse(PORTS_DATA.read_text(encoding='utf-8'))
    noms = set()
    for i, n in enumerate(arbre.body):
        if i == 0 and isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
            continue                                   # docstring
        assert isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name), \
            f'instruction refusée : {type(n).__name__} (ligne {n.lineno})'
        assert _litteral(n.value, noms), f'valeur non littérale : {n.targets[0].id} (ligne {n.lineno})'
        noms.add(n.targets[0].id)
    assert 'DONNEES' in noms
