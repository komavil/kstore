"""Page HA (1.9.7) : nœud visé par les actions de nœud (Mettre à jour, Redémarrer, Éteindre) et boutons de
maintenance « un par nœud ». Demande du 2026-12-27 : « quand un node est en maintenance, les autres boutons comme mise a
jour redémarré s'applique sur le node en maintenance, ils faut que lui soit claire la dessus »."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from kstore import majcluster as mc
from kstore.api import main
from kstore.api.auth import User


def ap(local_maint=False, local_role='active', peer_maint=False, peer_role='passive', coupes=()):
    a = {'enabled': True, 'mode': 'ap', 'node': 'noeud01a', 'peer': 'noeud01b', 'cluster': 'cl-test',
         'role': local_role, 'maintenance': local_maint, 'pairs_coupes': list(coupes)}
    d = {'peer': {'role': peer_role, 'maint': peer_maint}}
    return a, d


def test_sans_maintenance_rien_nest_autorise():
    v = mc.noeud_vise(*ap())
    assert v['node'] == 'noeud01a' and not v['autorise'] and v['sert']


def test_ce_noeud_en_maintenance_est_vise():
    a, d = ap(local_maint=True, local_role='passive', peer_role='active')
    v = mc.noeud_vise(a, d)
    assert v['node'] == 'noeud01a' and v['local'] and v['autorise'] and v['servi_par'] == ['noeud01b']


def test_vu_du_noeud_actif_laction_vise_le_pair_en_maintenance():
    a, d = ap(coupes=['noeud01b'], peer_maint=True)
    v = mc.noeud_vise(a, d)
    assert v['node'] == 'noeud01b' and not v['local'] and v['autorise'] and v['servi_par'] == ['noeud01a']
    assert 'en maintenance' in v['raison']


def test_le_noeud_actif_jamais_vise_pendant_la_maintenance_de_lautre():
    a, d = ap(coupes=['noeud01b'], peer_maint=True)
    v = mc.noeud_vise(a, d, 'noeud01a')
    assert not v['autorise'] and 'service serait coupé' in v['raison'] and 'noeud01b' in v['raison']


def test_noeud_inconnu_et_noeud_hors_maintenance():
    a, d = ap(coupes=['noeud01b'], peer_maint=True)
    assert not mc.noeud_vise(a, d, 'intrus')['autorise']
    a, d = ap(local_role='passive', peer_role='active')
    v = mc.noeud_vise(a, d, 'noeud01a')
    assert not v['autorise'] and 'pas en maintenance' in v['raison']


def test_actif_actif_ressources():
    a = {'mode': 'aa', 'node': 'n1', 'peer': 'n2', 'maintenance': True, 'pairs_coupes': [],
         'ressources': {'kha': {'role': 'passive'}, 'khb': {'role': 'passive'}}}
    d = {'peer': {'maint': False, 'res': {'kha': {'role': 'active'}, 'khb': {'role': 'active'}}}}
    v = mc.noeud_vise(a, d)
    assert v['node'] == 'n1' and v['autorise'] and v['servi_par'] == ['n2']
    a['ressources']['kha']['role'] = 'active'           # sert encore A : refus
    assert not mc.noeud_vise(a, d)['autorise']


def test_trois_noeuds():
    a = {'mode': 'n3', 'node': 'n1', 'nodes': [{'name': 'n1'}, {'name': 'n2'}, {'name': 'n3'}], 'maintenance': False,
         'pairs_coupes': ['n3'], 'ressources': {'kha': {'role': 'active'}, 'khc': {'role': 'active'}}}
    d = {'peers': {'n2': {'res': {'khb': {'role': 'active'}}}, 'n3': {'maint': True, 'res': {}}}}
    v = mc.noeud_vise(a, d)
    assert v['node'] == 'n3' and v['autorise'] and v['servi_par'] == ['n1', 'n2']


def test_boutons_un_par_noeud():
    a, d = ap(coupes=['noeud01b'], peer_maint=True)
    e = {x['node']: x for x in mc.etat_noeuds(a, d)}
    assert e['noeud01b']['maintenance'] and not e['noeud01a']['maintenance']
    assert not e['noeud01a']['entree_possible'] and 'un nœud à la fois' in e['noeud01a']['raison']
    e = {x['node']: x for x in mc.etat_noeuds(*ap())}
    assert e['noeud01a']['entree_possible'] and e['noeud01b']['entree_possible'] and e['noeud01a']['local']


# ------------------------------------------------------------------------------------------------ API
REQ = SimpleNamespace(client=SimpleNamespace(host='127.0.0.1'), cookies={})
ADMIN = User(sub='t', name='admin', role='admin', source='token')


@pytest.fixture
def api(monkeypatch):
    etat = {'a': None, 'd': None}
    appels = []
    monkeypatch.setattr(main.agent, 'http', lambda op, args=None, actor=None, timeout=60: (appels.append(('agent', op)),
                                                                                          etat['a'] if op == 'ha.status' else {'ok': True})[1])
    monkeypatch.setattr(main, '_ha_ctl', lambda op, args=None, timeout=300: (appels.append(('ctl', op, args)),
                                                                            etat['d'] if op == 'status' else {'ok': True})[1])
    monkeypatch.setattr(main.db, 'audit', lambda *x, **k: appels.append(('audit',) + x[:4]))
    monkeypatch.setattr(main, '_immuable_ici', lambda: True)
    return etat, appels


def test_api_redemarrer_vise_le_pair_en_maintenance(api):
    etat, appels = api
    etat['a'], etat['d'] = ap(coupes=['noeud01b'], peer_maint=True)
    with pytest.raises(HTTPException) as e:
        main.ha_noeud(REQ, {'action': 'reboot', 'confirm': 'noeud01a'}, ADMIN)    # nom du mauvais nœud
    assert 'noeud01b' in e.value.detail
    r = main.ha_noeud(REQ, {'action': 'reboot', 'confirm': 'noeud01b'}, ADMIN)
    assert r['node'] == 'noeud01b'
    assert ('ctl', 'noeud', {'node': 'noeud01b', 'action': 'reboot', 'actor': 'admin (admin)', 'image_seule': False}) in appels
    assert not any(x == ('agent', 'reboot') for x in appels)            # jamais le nœud actif
    audit = [x for x in appels if x[0] == 'audit'][-1]
    assert audit[3] == 'ha.noeud.reboot' and audit[4] == 'noeud01b'


def test_api_refuse_le_noeud_actif_pendant_la_maintenance_de_lautre(api):
    etat, appels = api
    etat['a'], etat['d'] = ap(coupes=['noeud01b'], peer_maint=True)
    with pytest.raises(HTTPException) as e:
        main.ha_noeud(REQ, {'action': 'reboot', 'node': 'noeud01a', 'confirm': 'noeud01a'}, ADMIN)
    assert e.value.status_code == 400 and 'service serait coupé' in e.value.detail
    assert not any(x[:2] in (('agent', 'reboot'), ('ctl', 'noeud')) for x in appels)


def test_api_image_sur_le_noeud_qui_sert_seul(api, monkeypatch):
    """Système immuable : update sur le nœud actif pendant la maintenance de l'autre = image écrite sans redémarrer ;
    reboot refusé ; Debian classique (apt) refusé."""
    etat, appels = api
    monkeypatch.setattr(main.auth, 'require_reauth', lambda *x, **k: None)
    etat['a'], etat['d'] = ap(coupes=['noeud01b'], peer_maint=True)
    r = main.ha_noeud(REQ, {'action': 'update', 'node': 'noeud01a', 'confirm': 'noeud01a'}, ADMIN)
    assert r['node'] == 'noeud01a' and ('agent', 'socle.maj_lancer') in appels
    audit = [x for x in appels if x[0] == 'audit'][-1]
    assert audit[3] == 'ha.noeud.update'
    with pytest.raises(HTTPException):
        main.ha_noeud(REQ, {'action': 'reboot', 'node': 'noeud01a', 'confirm': 'noeud01a'}, ADMIN)
    monkeypatch.setattr(main, '_immuable_ici', lambda: False)
    with pytest.raises(HTTPException) as e:
        main.ha_noeud(REQ, {'action': 'update', 'node': 'noeud01a', 'confirm': 'noeud01a'}, ADMIN)
    assert 'service serait coupé' in e.value.detail


def test_api_redemarrer_ce_noeud_en_maintenance(api):
    etat, appels = api
    etat['a'], etat['d'] = ap(local_maint=True, local_role='passive', peer_role='active')
    r = main.ha_noeud(REQ, {'action': 'reboot', 'confirm': 'noeud01a'}, ADMIN)
    assert r['node'] == 'noeud01a' and ('agent', 'reboot') in appels


def test_api_maintenance_par_noeud_avec_confirmation(api):
    etat, appels = api
    etat['a'], etat['d'] = ap()
    with pytest.raises(HTTPException):
        main.ha_maintenance(REQ, {'on': True, 'node': 'noeud01b', 'confirm': 'noeud01'}, ADMIN)
    main.ha_maintenance(REQ, {'on': True, 'node': 'noeud01b', 'confirm': 'noeud01b'}, ADMIN)
    assert ('ctl', 'noeud', {'node': 'noeud01b', 'action': 'maintenance', 'on': True, 'actor': 'admin (admin)'}) in appels
    main.ha_maintenance(REQ, {'on': True, 'node': 'noeud01a', 'confirm': 'noeud01a'}, ADMIN)
    assert ('ctl', 'maintenance', {'on': True}) in appels


def test_api_maj_cluster_exige_le_nom_et_refuse_les_jetons(monkeypatch):
    from kstore.api import majcluster as amc
    monkeypatch.setattr(amc.agent, 'http', lambda op, *a, **k: {'enabled': True, 'cluster': 'cl-test'})
    monkeypatch.setattr(amc, '_ctl', lambda *a, **k: {'plan': {}})
    with pytest.raises(HTTPException):
        amc.maj_lancer(REQ, {'confirm': 'autre'}, ADMIN)
    with pytest.raises(Exception) as e:
        amc.maj_lancer(REQ, {'confirm': 'cl-test'}, ADMIN)     # jeton d'API : refusé (ré-authentification)
    assert getattr(e.value, 'status_code', None) == 403 or 'jeton' in str(getattr(e.value, 'key', e.value))


def test_api_fenetre_iso():
    from kstore.api import majcluster as amc
    f = amc.fenetre_de({'fenetre': {'debut': '2026-12-28T02:00', 'fin': '2026-12-28T05:00'}})
    assert f['fin'] - f['debut'] == 3 * 3600
    with pytest.raises(HTTPException):
        amc.fenetre_de({'fenetre': {'debut': '2026-12-28T05:00', 'fin': '2026-12-28T02:00'}})
    with pytest.raises(HTTPException):
        amc.source_de({'source': '/etc'})


# ------------------------------------------------------------------------------------------------ barre d'icônes
def _etat(quoi):
    a = {'enabled': True, 'mode': 'ap', 'node': 'noeud01b', 'peer': 'noeud01a', 'role': 'active', 'maintenance': False,
         'coupe_lien': False, 'pairs_coupes': ['noeud01a'] if quoi == 'maint' else [], 'mgmt_ip': '10.0.0.2',
         'peer_mgmt': '10.0.0.1', 'drbd': {'cs': 'StandAlone', 'disk': 'UpToDate', 'peer_disk': 'DUnknown'}}
    if quoi == 'resync':
        a['drbd'] = {'cs': 'SyncSource', 'disk': 'UpToDate', 'peer_disk': 'Inconsistent'}
    if quoi == 'normal':
        a['drbd'] = {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}
    d = {'peer_alive': True, 'en_cours': quoi == 'resync', 'peer': {'role': 'passive', 'maint': quoi != 'normal'}}
    return {n['node']: {x['id']: x for x in n['actions']} for n in mc.actions_noeuds(a, d, True)}, a, d


def test_barre_ordre_et_url():
    a, d = _etat('normal')[1:]
    r = mc.actions_noeuds(a, d, True)
    assert [x['id'] for x in r[0]['actions']] == list(mc.BARRE)
    assert {n['node']: n['url'] for n in r} == {'noeud01b': 'https://10.0.0.2/', 'noeud01a': 'https://10.0.0.1/'}


def test_barre_maintenance():
    b = _etat('maint')[0]
    m, s = b['noeud01a'], b['noeud01b']
    assert m['maint']['pressed'] and m['maint']['etat'] == 'ok'
    assert all(m[i]['etat'] == 'ok' for i in ('maj', 'reboot', 'off')) and m['off']['danger']
    assert m['bascule']['etat'] == 'off' and m['remplacer']['etat'] == 'ok'
    assert s['maint']['etat'] == 'off' and s['maint']['raison'] == 'un_seul'
    assert s['reboot']['etat'] == s['off']['etat'] == 'bloque' and s['reboot']['raison'] == 'sert'
    assert s['maj']['etat'] == 'ok' and s['maj']['raison'] == 'image_seule'    # image écrite sans redémarrer
    assert s['bascule']['raison'] == 'deja_actif' and s['remplacer']['raison'] == 'depuis_autre'
    assert m['acces']['raison'] == m['immuable']['raison'] == 'ouvre_interface'      # nœud distant : son interface
    assert s['acces']['raison'] == 'acces_ici' and s['immuable']['etat'] == 'ok'


def test_barre_resynchronisation():
    b = _etat('resync')[0]
    m, s = b['noeud01a'], b['noeud01b']
    assert m['maint']['etat'] == 'off' and m['maint']['raison'] == 'procedure' and not m['maint']['pressed']
    assert all(m[i]['etat'] == 'off' for i in ('bascule', 'maj', 'reboot', 'off'))
    assert s['reboot']['etat'] == 'bloque' and s['reboot']['raison'] == 'seule_copie'


def test_barre_normale_aucune_icone_bloquee_sur_le_passif():
    b = _etat('normal')[0]
    p, s = b['noeud01a'], b['noeud01b']
    assert not [x for x in p.values() if x['etat'] == 'bloque'] and not [x for x in s.values() if x['etat'] == 'bloque']
    assert p['maint']['etat'] == s['maint']['etat'] == 'ok'
    assert p['bascule']['etat'] == 'ok' and s['bascule']['raison'] == 'deja_actif'
    assert all(p[i]['raison'] == 'maintenance_seulement' for i in ('maj', 'reboot', 'off'))


def test_barre_memes_regles_que_le_serveur():
    """Une action de nœud n'est « ok » dans la barre que si noeud_vise (vérification de l'API) l'autorise."""
    for quoi in ('maint', 'resync', 'normal'):
        b, a, d = _etat(quoi)
        for n, acts in b.items():
            for i in ('maj', 'reboot', 'off'):
                if acts[i]['etat'] == 'ok':
                    assert mc.noeud_vise(a, d, n, 'update' if i == 'maj' else None, True)['autorise'], (quoi, n, i)


def test_barre_lecture_seule_pour_le_moteur_sans_pair():
    a = {'mode': 'ap', 'node': 'n1', 'peer': 'n2', 'role': 'passive', 'drbd': {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}}
    b = {n['node']: {x['id']: x for x in n['actions']} for n in mc.actions_noeuds(a, {'peer_alive': False, 'peer': {'role': 'active'}}, False)}
    assert b['n1']['maint']['raison'] == 'injoignable' and b['n1']['immuable']['raison'] == 'pas_immuable'
    assert b['n2']['remplacer']['etat'] == 'ok'                    # pair mort : remplaçable


def test_image_seule_sur_le_noeud_qui_sert_seul():
    """Demande du 2026-12-27 : « Ok pour l'image qui sert seule il faut pouvoir update » : sur le système immuable, update
    est permis sur le nœud qui sert seul ; redémarrer / éteindre restent refusés, apt (sans système immuable) aussi."""
    for quoi in ('maint', 'resync'):
        b, a, d = _etat(quoi)
        v = mc.noeud_vise(a, d, 'noeud01b', 'update', True)
        assert v['autorise'] and v['image_seule'] and v['sert']
        assert not mc.noeud_vise(a, d, 'noeud01b', 'update', False)['autorise']      # apt : refusé
        assert not mc.noeud_vise(a, d, 'noeud01b', 'reboot', True)['autorise']
        assert not mc.noeud_vise(a, d, 'noeud01b')['autorise']
        assert b['noeud01b']['maj']['etat'] == 'ok' and b['noeud01b']['maj']['raison'] == 'image_seule'
        assert b['noeud01b']['reboot']['etat'] == b['noeud01b']['off']['etat'] == 'bloque'


def test_image_seule_pas_en_etat_normal_ni_sans_immuable():
    b, a, d = _etat('normal')
    assert not mc.noeud_vise(a, d, 'noeud01b', 'update', True)['autorise']    # l'autre nœud sert aussi de secours
    assert b['noeud01b']['maj']['raison'] == 'maintenance_seulement'
    a2, d2 = _etat('maint')[1:]
    b2 = {n['node']: {x['id']: x for x in n['actions']} for n in mc.actions_noeuds(a2, d2, False)}
    assert b2['noeud01b']['maj']['etat'] == 'off'


def test_demon_image_seule_revérifie(monkeypatch):
    """Le démon du nœud visé revérifie : image écrite seulement s'il sert seul et a le système immuable ; jamais apt."""
    from kstore import had
    appels = []
    etat_socle = {'actif': True}
    monkeypatch.setattr(had, 'agent', lambda op, args=None, timeout=60: (appels.append(op), etat_socle if op == 'socle.etat' else {'unit': 'x'})[1])
    monkeypatch.setattr(had, 'journal', lambda *x, **k: None)
    dm = had.Demon.__new__(had.Demon)
    dm.c = {'node': 'noeud01a', 'peer': 'noeud01b'}
    dm.local = {'role': 'active', 'maintenance': False, 'pairs_coupes': ['noeud01b'], 'drbd': {'cs': 'StandAlone'}}
    dm.pair = {'maint': True}
    m = {'action': 'update', 'image_seule': True, '_n': 'noeud01b', 'par': 'admin'}
    assert dm.noeud_recu(m) == {'unit': 'x'} and 'socle.maj_lancer' in appels
    with pytest.raises(ValueError):
        dm.noeud_recu(dict(m, action='reboot'))                     # redémarrer : refusé
    with pytest.raises(ValueError):
        dm.noeud_recu(dict(m, image_seule=False))                   # sans le drapeau : règle de maintenance
    etat_socle['actif'] = False
    with pytest.raises(ValueError):
        dm.noeud_recu(m)                                            # Debian classique : apt refusé
    etat_socle['actif'] = True
    dm.local, dm.pair = dict(dm.local, pairs_coupes=[]), {'maint': False}
    with pytest.raises(ValueError):
        dm.noeud_recu(m)                                            # ne sert pas seul
