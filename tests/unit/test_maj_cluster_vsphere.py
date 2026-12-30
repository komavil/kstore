"""« Mettre à jour le cluster » piloté par le plugin vCenter (kstore 1.9.7, kstore-vcenter 1.3.1) : étape
chemins_esxi (attente du verdict du plugin sur les chemins ESXi), validation du verdict, relais vers l'autre nœud,
routes /api/v1/vsphere/ha… lisibles et utilisables avec le jeton vsphere."""
import pytest
from outils_admin import Script, entete

from kstore import had
from kstore import majcluster as mc
from kstore.api import auth, main
from kstore.api import vsphere as api_vs

from test_maj_cluster import Moteur, demon, rapport

c = Script()
pytestmark = pytest.mark.usefixtures('base_vide')


def plan(attente=True):
    p = mc.nouveau_plan(rapport('01a', 'active'), rapport('01b', 'passive'), [], 'admin', None, None, alea='abcdef',
                        attente_vsphere=attente)
    p['coordinateur'] = '01a'
    return p


def en_attente(p, n='01b'):
    p['noeuds'][n]['etapes']['chemins_esxi']['etat'] = 'encours'
    return p


# ============================================================================================== règles pures
def test_etape_sans_objet_sans_le_plugin():
    p = plan(attente=False)
    assert not p['attente_vsphere']
    assert all(n['etapes']['chemins_esxi']['etat'] == 'sans_objet' for n in p['noeuds'].values())
    assert mc.ETAPES[-1] == 'chemins_esxi' and 'plugin vCenter' in mc.LIBELLES['chemins_esxi']


def test_etape_en_attente_avec_le_plugin():
    p = plan()
    assert p['attente_vsphere']
    assert all(n['etapes']['chemins_esxi']['etat'] == 'attente' for n in p['noeuds'].values())


def test_verdict_accepte():
    p = en_attente(plan())
    v = mc.verdict_chemins(p, {'plan': p['id'], 'noeud': '01b', 'ok': True, 'detail': '8/8 chemins', 'par': 'jeton'}, t=5)
    assert v == {'ok': True, 'detail': '8/8 chemins', 't': 5, 'par': 'jeton'}


@pytest.mark.parametrize('modif, motif', [
    (lambda p, r: p.update(etat='fini'), 'aucune mise à jour'),
    (lambda p, r: r.update(plan='majc-20261227-000000-000000'), 'autre plan'),
    (lambda p, r: p.update(attente_vsphere=False), 'n\'attend pas le plugin'),
    (lambda p, r: r.update(noeud='01z'), 'nœud inconnu'),
    (lambda p, r: r.update(noeud='01a'), 'n\'attend pas de verdict'),
    (lambda p, r: r.update(ok='oui'), 'vrai ou faux'),
])
def test_verdict_refuse(modif, motif):
    p = en_attente(plan())
    r = {'plan': p['id'], 'noeud': '01b', 'ok': True}
    modif(p, r)
    with pytest.raises(ValueError, match=motif):
        mc.verdict_chemins(p, r)


def test_verdict_sans_plan():
    with pytest.raises(ValueError, match='aucune mise à jour'):
        mc.verdict_chemins(None, {'plan': 'x', 'noeud': '01b', 'ok': True})


# ============================================================================================== cycle dans le démon
def reprise(monkeypatch, tmp_path, verdict=None, delai=None):
    """Nœud 01b redémarré sur la cible : le cycle reprend ; `verdict` est donné par le plugin pendant l'attente."""
    m = Moteur(version='1.9.7')
    d = demon(monkeypatch, tmp_path, m)
    p = plan()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='redemarrage', boot_id='ancien-demarrage', clients_avant=[])
    n['etapes']['redemarrage']['etat'] = 'encours'
    d.majc = p
    if delai is not None:
        monkeypatch.setitem(mc.DELAIS, 'chemins_esxi', delai)

    def dormir(s):
        e = n['etapes']['chemins_esxi']
        if verdict is not None and e['etat'] == 'encours' and 'vsphere' not in n:
            d.majc_chemins({'plan': p['id'], 'noeud': '01b', **verdict})
    monkeypatch.setattr(had.time, 'sleep', dormir)
    d.majc_reprendre()
    d.majc_fil.join(5)
    return d, p, n


def test_cycle_attend_le_verdict_puis_passe_la_main(monkeypatch, tmp_path):
    d, p, n = reprise(monkeypatch, tmp_path, verdict={'ok': True, 'detail': '2 hôtes, 8/8 chemins', 'par': 'plugin'})
    assert n['etat'] == 'fait' and n['etapes']['chemins_esxi']['etat'] == 'fait'
    assert '8/8 chemins' in n['etapes']['chemins_esxi']['detail']
    assert ('01a', 'majc-tour') in d.envois
    assert any('selon le plugin vCenter' in e['msg'] for e in p['journal'])


def test_verdict_negatif_arret_net(monkeypatch, tmp_path):
    d, p, n = reprise(monkeypatch, tmp_path, verdict={'ok': False, 'detail': 'esx-01 : 2 chemins morts'})
    assert p['etat'] == 'arrete' and 'esx-01 : 2 chemins morts' in p['erreur']
    assert n['etapes']['chemins_esxi']['etat'] == 'echec'
    assert not any(k == 'majc-tour' for _, k in d.envois)


def test_pas_de_verdict_arret_apres_le_delai(monkeypatch, tmp_path):
    d, p, n = reprise(monkeypatch, tmp_path, verdict=None, delai=-1)
    assert p['etat'] == 'arrete' and 'aucun verdict du plugin vCenter' in p['erreur']
    assert not any(k == 'majc-tour' for _, k in d.envois)


def test_verdict_relaye_a_lautre_noeud(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(), node='01a', peer='01b')
    d.autres_noms = lambda: ['01b']
    envoyes = []
    d.requete = lambda x, req, timeout=20: (envoyes.append((x, req)), {'ok': True})[1]
    r = d.majc_chemins({'plan': 'p', 'noeud': '01b', 'ok': True, 'detail': 'ok', 'par': 'plugin'})
    assert r == {'ok': True, 'noeud': '01b', 'relaye': True}
    assert envoyes[0][0] == '01b' and envoyes[0][1]['k'] == 'majc-chemins'
    assert envoyes[0][1]['verdict']['noeud'] == '01b'
    d.requete = lambda x, req, timeout=20: {'ok': False, 'error': '01b n\'attend pas de verdict'}
    with pytest.raises(ValueError, match='n\'attend pas'):
        d.majc_chemins({'plan': 'p', 'noeud': '01b', 'ok': True})
    with pytest.raises(ValueError, match='nœud inconnu'):
        d.majc_chemins({'plan': 'p', 'noeud': '01z', 'ok': True})


def test_message_tcp_pour_un_autre_noeud_refuse(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur())
    assert d.tcp_majc({'k': 'majc-chemins', 'verdict': {'noeud': '01a'}})['ok'] is False


# ============================================================================================== API
def jeton(role='vsphere'):
    return entete(role, 'plugin')


@pytest.fixture
def ctl(monkeypatch):
    appels = []

    def faux(op, args=None, timeout=300):
        appels.append((op, args))
        if op == 'majc_etat':
            return {'plan': None, 'node': '01a', 'peer': '01b'}
        if op == 'majc_chemins':
            return {'ok': True, 'noeud': args['noeud'], 'relaye': False}
        if op == 'status':
            return {'peer_alive': True}
        raise AssertionError(op)
    monkeypatch.setattr(main, '_ha_ctl', faux)
    monkeypatch.setattr(main.agent, 'http', lambda op, *a, **k: {'enabled': True, 'node': '01a', 'peer': '01b',
                                                                 'cluster': 'cl', 'mode': 'ap', 'role': 'active'})
    return appels


def test_lecture_ha_avec_le_jeton_vsphere(ctl):
    r = c.get('/api/v1/vsphere/ha', headers=jeton())
    assert r.status_code == 200 and r.json()['agent']['cluster'] == 'cl' and 'noeuds' in r.json()
    r = c.get('/api/v1/vsphere/ha/maj-cluster', headers=jeton())
    assert r.status_code == 200 and r.json()['node'] == '01a'
    # les routes d'action restent fermées au jeton vsphere
    assert c.post('/api/ha/maj-cluster', json={}, headers=jeton()).status_code == 403
    assert c.post('/api/ha/maintenance', json={'on': True}, headers=jeton()).status_code == 403


def test_verdict_par_le_jeton_vsphere(ctl):
    r = c.post('/api/v1/vsphere/ha/maj-cluster/chemins', headers={**jeton(), 'X-Kstore-Acteur': 'vsphere.local\\admin'},
               json={'plan': 'majc-x', 'noeud': '01b', 'ok': True, 'detail': '8/8 chemins'})
    assert r.status_code == 200 and r.json()['noeud'] == '01b'
    op, args = ctl[-1]
    assert op == 'majc_chemins' and args['ok'] is True and 'plugin' in args['par'] and 'admin' in args['par']
    r = c.post('/api/v1/vsphere/ha/maj-cluster/chemins', headers=jeton(), json={'plan': 'p', 'noeud': '01b', 'ok': 1})
    assert r.status_code == 400


def test_lecteur_ne_donne_pas_de_verdict(ctl):
    r = c.post('/api/v1/vsphere/ha/maj-cluster/chemins', headers=jeton('reader'),
               json={'plan': 'p', 'noeud': '01b', 'ok': True})
    assert r.status_code == 403


def test_lancement_transmet_attente_vsphere(monkeypatch):
    from kstore.api import majcluster as api_mc
    vu = {}
    monkeypatch.setattr(api_mc, '_cluster', lambda: 'cl')
    monkeypatch.setattr(api_mc.auth, 'require_reauth', lambda u, totp, jetons=True: None)
    monkeypatch.setattr(api_mc, '_ctl', lambda op, args=None, timeout=60: (vu.update(op=op, args=args), {'plan': {}})[1])
    u = auth.User(sub='local:admin', name='admin', role='admin', source='local')
    api_mc.maj_lancer(type('R', (), {'client': None})(), {'confirm': 'cl', 'totp': '1', 'attente_vsphere': True}, u)
    assert vu['args']['attente_vsphere'] is True
    api_mc.maj_lancer(type('R', (), {'client': None})(), {'confirm': 'cl', 'totp': '1', 'attente_vsphere': 'oui'}, u)
    assert vu['args']['attente_vsphere'] is False


def test_routes_dans_la_portee_vsphere():
    assert auth.portee_vsphere('/api/v1/vsphere/ha') and auth.portee_vsphere('/api/v1/vsphere/ha/maj-cluster/chemins')
    assert {r.path for r in api_vs.router.routes} >= {'/api/v1/vsphere/ha', '/api/v1/vsphere/ha/maj-cluster',
                                                      '/api/v1/vsphere/ha/maj-cluster/chemins'}
