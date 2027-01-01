# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un nœud de cluster dans un dossier, avec le code désigné par PYTHONPATH (version publiée ou celle-ci) : test_reprise_1_9_12.py.
    python echange_ha.py <racine> <active|passive> < {"faire": […]} > {…}"""
import importlib
import importlib.util
import json
import os
import re
import sys
from types import SimpleNamespace

RACINE, ROLE = sys.argv[1:3]
sys.path[:0] = [p for p in os.environ['PYTHONPATH'].split(':') if p]
M = {n: importlib.import_module(f'kstore.agent.{n}') for n in
     ('ha', 'engine', 'block', 'alertes', 'repl', 'identity', 'system', 'shares', 'storage', 'sysrun')}
if importlib.util.find_spec('kstore.agent.hagen'):        # depuis la configuration numérotée
    M['hagen'] = importlib.import_module('kstore.agent.hagen')
for m in M.values():
    for k, v in list(vars(m).items()):
        if isinstance(v, str) and re.match(r'/(etc|var|run|srv)/', v):
            setattr(m, k, RACINE + v)
    if hasattr(m, 'run'):
        m.run = lambda *a, **k: SimpleNamespace(returncode=0, stdout='', stderr='')
    if hasattr(m, 'systemctl'):
        m.systemctl = lambda *a, **k: SimpleNamespace(returncode=0, stdout='', stderr='')
ha, alertes, engine = M['ha'], M['alertes'], M['engine']
ha.state = lambda: {'role': ROLE, 'maintenance': False, 'gen': 1, 'auto': False, 'since': 0}
ha.conf = lambda: {'cluster': 'essai', 'node': 'n', 'peer': 'p'}
ha.multi = lambda: False
M['system'].syslog_sync = lambda *a, **k: None
M['repl'].FICHIERS_HA = {n: (RACINE + p, m) for n, (p, m) in M['repl'].FICHIERS_HA.items()}
for f in list(vars(M['identity']).values()):          # dossier /run/kstore écrit en dur dans les deux versions
    if hasattr(f, '__code__'):
        f.__code__ = f.__code__.replace(co_consts=tuple(RACINE + x if isinstance(x, str) and x.startswith('/run/kstore/') else x
                                                        for x in f.__code__.co_consts))


def signe(cle, sens, texte=None):
    from kstore.had import Signe
    s = Signe(cle.encode(), 'kstore-01a' if sens == 'emballer' else 'kstore-01b')
    return s.emballer({'k': 'hb', 'role': ROLE}).decode() if sens == 'emballer' else s.deballer(texte.encode(), 'udp')


def lier():
    f = getattr(alertes, 'lier_secrets', None)
    if f:
        f(engine.applied().alerts)


ACTIONS = {'exporter': lambda: ha.export_state(), 'recevoir': lambda b: ha.store_state(b), 'empreinte': lambda: ha.state_hash(),
           'secret': lambda n, v: alertes.secret_set(n, v), 'lire': lambda n: alertes.secret_get(n), 'lier': lier, 'signe': signe,
           'pour': lambda c: alertes.secrets_pour(c), 'desire': lambda: engine.applied().model_dump(mode='json')}
json.dump([ACTIONS[a](*args) for a, *args in json.load(sys.stdin)], sys.stdout)
