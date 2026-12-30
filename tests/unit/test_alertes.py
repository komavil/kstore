"""Alertes par e-mail et métriques Prometheus (lot B, 1.7.0) : schéma, secrets chiffrés, anti-spam, relevé des
problèmes, contenu des e-mails, envoi par le socle commun (SMTP réel en boucle locale : STARTTLS, TLS implicite, XOAUTH2 ;
OAuth 2.0 Microsoft, requêtes simulées), heure du rapport, mot de passe d'envoi jamais donné à un autre serveur, format
d'exposition Prometheus, routes de l'API."""
import importlib.util
import json
import os
import secrets
import socket
import threading
import time

import pytest
from ksocle.admin.messages import Refus
from outils_admin import adm, client, compte, connecte, jeton
from pydantic import ValidationError

from kstore.agent import alertes, metrics
from kstore.agent.plan import PlanError
from kstore.schema import Alertes, DesiredState

ICI = os.path.dirname(__file__)
CID = '11111111-2222-3333-4444-555555555555'
MDP = secrets.token_urlsafe(12)       # mot de passe du serveur SMTP de test (tiré à chaque lancement)


def cfg(**kw) -> Alertes:
    smtp = {'host': 'smtp.exemple.lan', 'username': 'kstore@exemple.lan', 'sender': 'kstore@exemple.lan'}
    smtp.update(kw.pop('smtp', {}))
    d = {'smtp': smtp, 'recipients': [{'address': 'admin@exemple.lan', 'kind': 'both'},
                                      {'address': 'astreinte@exemple.lan', 'kind': 'alerts'},
                                      {'address': 'chef@exemple.lan', 'kind': 'report'}]}
    d.update(kw)
    return Alertes.model_validate(d)


@pytest.fixture
def tmp_alertes(tmp_path, monkeypatch):
    for nom, val in {'DIR': tmp_path / 'etc', 'CLE': tmp_path / 'etc' / 'cle', 'SECRETS': tmp_path / 'etc' / 'secrets.json',
                     'VAR': tmp_path / 'var', 'ETAT': tmp_path / 'var' / 'etat.json',
                     'SOURCES_DIR': tmp_path / 'var' / 'sources',
                     'UNIT_DIR': tmp_path / 'units'}.items():
        monkeypatch.setattr(alertes, nom, str(val))
    os.makedirs(tmp_path / 'units')
    return tmp_path


# ------------------------------------------------------------------------------------------------- schéma
def test_schema_profils():
    assert cfg(smtp={'provider': 'gmail', 'host': 'smtp.gmail.com'}).smtp.port == 587
    m = cfg(smtp={'provider': 'microsoft', 'host': 'smtp.office365.com', 'auth': 'xoauth2', 'oauth_tenant': 'organizations',
                  'oauth_client_id': CID})
    assert m.smtp.auth == 'xoauth2'
    relais = cfg(smtp={'host': '10.0.0.25', 'port': 25, 'security': 'none', 'auth': 'none', 'username': None})
    assert relais.smtp.security == 'none'
    assert DesiredState.model_validate({'alerts': m.model_dump(), 'metrics': {'public': True}}).metrics.public


@pytest.mark.parametrize('smtp', [
    {'security': 'none'},                                   # mot de passe en clair refusé
    {'auth': 'xoauth2', 'oauth_tenant': 'organizations', 'oauth_client_id': CID},   # XOAUTH2 hors Microsoft
    {'provider': 'microsoft', 'auth': 'xoauth2'},           # sans locataire ni client
    {'provider': 'microsoft', 'auth': 'xoauth2', 'oauth_tenant': 'organizations', 'oauth_client_id': 'pas-un-guid'},
    {'provider': 'gmail', 'auth': 'none', 'username': None},
    {'username': None},
    {'host': 'smtp exemple'}, {'host': 'a\nb'}, {'port': 0},
    {'sender': 'pas une adresse'}, {'sender': 'x@y.fr\nBcc: z@w.fr'}, {'sender_name': 'a\r\nBcc: x@y.fr'},
    {'username': 'a\nb'}, {'oauth_tenant': 'x/../y'},
])
def test_schema_refus_smtp(smtp):
    with pytest.raises(ValidationError):
        cfg(smtp=smtp)


@pytest.mark.parametrize('kw', [{'recipients': [{'address': 'a@b.fr'}, {'address': 'A@b.fr'}]},
                                {'recipients': [{'address': 'a@b.fr\r\nBcc: c@d.fr'}]},
                                {'recipients': [{'address': 'a@b.fr', 'kind': 'tout'}]},
                                {'volume_pct': 100}, {'volume_pct': 10}, {'report_at': '25:00'}, {'report': 'monthly'},
                                {'reminder_hours': -1}, {'lang': 'de'}])
def test_schema_refus_alertes(kw):
    with pytest.raises(ValidationError):
        cfg(**kw)


def test_destinataires_par_type():
    c = cfg()
    assert alertes.destinataires(c, 'alerts') == ['admin@exemple.lan', 'astreinte@exemple.lan']
    assert alertes.destinataires(c, 'report') == ['admin@exemple.lan', 'chef@exemple.lan']
    assert alertes.destinataires(None, 'alerts') == []


# ------------------------------------------------------------------------------------------------- secrets
def test_secrets_chiffres(tmp_alertes):
    alertes.secret_set('smtp-password', 'motdepasse-très-secret')
    brut = open(alertes.SECRETS).read()
    assert 'motdepasse' not in brut and oct(os.stat(alertes.SECRETS).st_mode & 0o777) == '0o600'
    assert oct(os.stat(alertes.CLE).st_mode & 0o777) == '0o600'
    assert alertes.secret_get('smtp-password') == 'motdepasse-très-secret'
    assert alertes.secrets_info()['smtp-password'] and alertes.secrets_info()['oauth-client-secret'] is None
    # un chiffré déplacé sous un autre nom ne se déchiffre pas (nom lié au chiffrement)
    s = json.load(open(alertes.SECRETS))
    s['oauth-client-secret'] = s['smtp-password']
    open(alertes.SECRETS, 'w').write(json.dumps(s))
    assert alertes.secret_get('oauth-client-secret') is None
    alertes.secret_clear('smtp-password')
    assert alertes.secret_get('smtp-password') is None
    with pytest.raises(PlanError):
        alertes.secret_set('autre', 'x')
    with pytest.raises(PlanError):
        alertes.secret_set('smtp-password', '')


def test_secrets_recopie_ha(tmp_alertes):
    assert alertes.bundle() is None
    alertes.secret_set('smtp-password', 'pw secret!')     # espace et « ! » : absents du base64 (pas de faux positif)
    b = alertes.bundle()
    assert 'pw secret!' not in json.dumps(b)
    cle = open(alertes.CLE, 'rb').read()
    os.unlink(alertes.CLE)
    os.unlink(alertes.SECRETS)
    alertes.recevoir(b)
    assert open(alertes.CLE, 'rb').read() == cle and alertes.secret_get('smtp-password') == 'pw secret!'
    alertes.recevoir(None)
    assert not os.path.exists(alertes.SECRETS) and not os.path.exists(alertes.CLE)


# ------------------------------------------------------------------------------------------------- anti-spam
def P(key, level='danger', code='raid_degrade', **params):
    return {'key': key, 'level': level, 'code': code, 'params': params or {'name': 'md0', 'degraded': 1}}


def test_anti_spam_cycle_complet():
    c = cfg(reminder_hours=2)
    etat, t = {}, 1000.0
    assert alertes.decider(etat, [P('raid:md0:degrade')], t, c) == []          # 1er relevé : attente de confirmation
    a = alertes.decider(etat, [P('raid:md0:degrade')], t + 60, c)
    assert [x['kind'] for x in a] == ['alert']
    alertes.apres_envoi(etat, a[0], t + 60)
    assert alertes.decider(etat, [P('raid:md0:degrade')], t + 120, c) == []    # déjà signalé : rien
    a = alertes.decider(etat, [P('raid:md0:degrade')], t + 60 + 7200, c)       # 2 h plus tard : rappel
    assert [x['kind'] for x in a] == ['reminder']
    alertes.apres_envoi(etat, a[0], t + 7300)
    assert etat['problems']['raid:md0:degrade']['reminders'] == 1
    assert alertes.decider(etat, [], t + 7400, c) == []                       # disparu une fois : pas encore résolu
    a = alertes.decider(etat, [], t + 7460, c)
    assert [x['kind'] for x in a] == ['resolved']
    alertes.apres_envoi(etat, a[0], t + 7460)
    assert etat['problems'] == {}


def test_anti_spam_echec_envoi_reessaye_et_aggravation():
    c = cfg(reminder_hours=0)
    etat = {}
    alertes.decider(etat, [P('vol', 'warn', 'volume_plein')], 0, c)
    a = alertes.decider(etat, [P('vol', 'warn', 'volume_plein')], 60, c)
    assert a[0]['kind'] == 'alert'                                             # envoi raté : pas d'apres_envoi
    assert alertes.decider(etat, [P('vol', 'warn', 'volume_plein')], 120, c)[0]['kind'] == 'alert'
    alertes.apres_envoi(etat, {'kind': 'alert', 'key': 'vol', 'problem': P('vol', 'warn')}, 120)
    assert alertes.decider(etat, [P('vol', 'warn', 'volume_plein')], 99999, c) == []   # pas de rappel (0)
    a = alertes.decider(etat, [P('vol', 'danger', 'volume_plein')], 100000, c)          # aggravation : renvoyé
    assert a[0]['kind'] == 'alert'


def test_anti_spam_flap_sans_alerte_et_resolu_desactive():
    c = cfg(resolved=False)
    etat = {}
    alertes.decider(etat, [P('x')], 0, c)
    alertes.decider(etat, [], 60, c)
    assert alertes.decider(etat, [], 120, c) == [] and etat['problems'] == {}     # jamais confirmé : oublié sans mail
    alertes.decider(etat, [P('y')], 0, c)
    a = alertes.decider(etat, [P('y')], 60, c)
    alertes.apres_envoi(etat, a[0], 60)
    alertes.decider(etat, [], 120, c)
    assert alertes.decider(etat, [], 180, c) == [] and etat['problems'] == {}     # « résolu » désactivé


def test_evenement_une_seule_fois(tmp_path):
    etat = {}
    ev = dict(P('ha:kha:bascule:1', 'warn', 'ha_bascule'), event=True)
    a = alertes.decider(etat, [ev], 0, cfg())
    assert [x['kind'] for x in a] == ['event']
    alertes.apres_envoi(etat, a[0], 0)
    assert alertes.decider(etat, [ev], 60, cfg()) == []


# ------------------------------------------------------------------------------------------------- relevé
OBS = {
    'raids': {'md0': {'name': 'md0', 'level': '1', 'degraded': '1', 'sync_action': 'recover', 'disks': []},
              'md1': {'name': 'md1', 'level': '5', 'degraded': '0', 'sync_action': 'idle'}},
    'zpools': {'tank': {'name': 'tank', 'health': 'DEGRADED', 'size': 100, 'alloc': 96, 'free': 4}},
    'volumes': {'docs': {'name': 'docs', 'fs': 'xfs', 'fs_size': 1000, 'used': 870, 'avail': 130, 'mounted': True},
                'ok': {'name': 'ok', 'fs': 'ext4', 'fs_size': 1000, 'used': 100, 'avail': 900},
                'bloc': {'name': 'bloc', 'fs': 'none', 'size': 10}},
    'vgs': {'vg0': {'name': 'vg0', 'thin_pool': {'name': 'tp0', 'data_percent': 97.2, 'metadata_percent': 10}}},
}
ZST = {'tank': '  pool: tank\n state: DEGRADED\n  scan: resilver in progress since …\nerrors: 2 data errors, use -v\n'}


def test_problemes_stockage():
    p = {x['key']: x for x in alertes.problemes_stockage(OBS, 85, ZST, {'md0': 42.5})}
    assert set(p) == {'raid:md0:degrade', 'raid:md0:reconstruction', 'zpool:tank:etat', 'zpool:tank:resilver',
                      'zpool:tank:erreurs', 'zpool:tank:plein', 'volume:docs:plein', 'thin:vg0:plein'}
    assert p['volume:docs:plein']['level'] == 'warn' and p['volume:docs:plein']['params']['pct'] == 87
    assert p['zpool:tank:plein']['level'] == 'danger'
    assert alertes.titre(p['raid:md0:reconstruction']) == 'RAID md0 en reconstruction (recover 42.5 %)'
    assert alertes.titre(p['volume:docs:plein'], 'en') == 'Volume docs 87% full (threshold 85%)'


def test_resolu_valeur_au_retour_a_la_normale(monkeypatch):
    """Bug 4 (1.7.1) : le « résolu » donnait les valeurs du problème (« occupé à 90 % », « recover 56.3 % »)."""
    monkeypatch.setattr(alertes, '_ip_principale', lambda: None)
    plein = {'volumes': {'docs': {'name': 'docs', 'fs': 'ext4', 'used': 90, 'fs_size': 100}},
             'raids': {'md0': {'name': 'md0', 'degraded': '0', 'sync_action': 'recover'}}}
    vide = {'volumes': {'docs': {'name': 'docs', 'fs': 'ext4', 'used': 40, 'fs_size': 100}},
            'raids': {'md0': {'name': 'md0', 'degraded': '0', 'sync_action': 'idle'}}}
    c, etat, envoyes = cfg(), {}, []

    def releve(obs, t):
        m = {}
        acts = alertes.decider(etat, alertes.problemes_stockage(obs, 85, {}, {'md0': 56.3}, m), t, c, m)
        for a in acts:
            envoyes.append(alertes.courriel_alerte(c, a, etat['problems'].get(a['key'])))
            alertes.apres_envoi(etat, a, t)
        return m
    releve(plein, 0)
    releve(plein, 60)
    h = f'{socket.gethostname()} : '
    assert [x[0].removeprefix(h) for x in envoyes] == ['PROBLÈME : RAID md0 en reconstruction (recover 56.3 %)',
                                                     'PROBLÈME : Volume docs occupé à 90 % (seuil 85 %)']
    m = releve(vide, 120)
    assert m['volume:docs:plein'] == {'name': 'docs', 'pct': 40, 'seuil': 85}
    releve(vide, 180)
    sujets = [x[0].removeprefix(h) for x in envoyes[2:]]
    assert sujets == ['RÉSOLU : RAID md0 : reconstruction terminée',
                      'RÉSOLU : Volume docs occupé à 40 % (sous le seuil de 85 %)']
    texte = envoyes[3][1]
    assert 'État : Volume docs occupé à 40 % (sous le seuil de 85 %)' in texte
    assert 'Problème signalé : Volume docs occupé à 90 % (seuil 85 %)' in texte
    assert etat['problems'] == {}
    # volume supprimé entre-temps : pas de valeur actuelle, phrase sans valeur (jamais les 90 %)
    p = {'key': 'volume:x:plein', 'code': 'volume_plein', 'params': {'name': 'x', 'pct': 90, 'seuil': 85}}
    assert alertes.titre_resolu(p) == 'Volume x sous le seuil de 85 %'
    assert alertes.titre_resolu(dict(p, current={'name': 'x', 'pct': 12, 'seuil': 85}), 'en') == \
        'Volume x 12% full (below the 85% threshold)'
    # réplication : état relevé au retour à la normale
    m = {}
    alertes.problemes_ha({'enabled': True, 'role': 'active', 'drbd': {'up': True, 'cs': 'Connected', 'disk': 'UpToDate'}},
                         None, 'n1', mesures=m)
    p = {'key': 'drbd:kha:deconnecte', 'code': 'drbd_deconnecte', 'params': {'res': 'kha', 'cs': 'WFConnection'},
         'current': m['drbd:kha:deconnecte']}
    assert alertes.titre_resolu(p) == 'Réplication kha reconnectée (état Connected)'
    # tous les gabarits du « résolu » existent en français et en anglais et ne citent que des paramètres connus
    for gabs in (alertes.RESOLU, alertes.RESOLU_MESURE):
        for code, (fr, en) in gabs.items():
            assert code in alertes.TEXTES and fr and en


def test_problemes_smart():
    disks = [{'name': 'sda', 'path': '/dev/sda', 'byid': '/dev/disk/by-id/ata-A', 'model': 'WD'},
             {'name': 'sdb', 'path': '/dev/sdb', 'byid': '/dev/disk/by-id/ata-B'},
             {'name': 'nvme0n1', 'path': '/dev/nvme0n1', 'byid': '/dev/disk/by-id/nvme-C'},
             {'name': 'sdc', 'path': '/dev/sdc', 'virtual': True}]
    smart = {'/dev/sda': {'smart_status': {'passed': False}},
             '/dev/sdb': {'smart_status': {'passed': True}, 'ata_smart_attributes': {'table': [
                 {'id': 5, 'name': 'Reallocated_Sector_Ct', 'raw': {'value': 8}}, {'id': 9, 'raw': {'value': 100}}]}},
             '/dev/nvme0n1': {'smart_status': {'passed': True}, 'nvme_smart_health_information_log': {'percentage_used': 93}},
             '/dev/sdc': {'smart_status': {'passed': False}}}
    p = {x['key']: x for x in alertes.problemes_smart(disks, smart)}
    assert set(p) == {'smart:/dev/disk/by-id/ata-A:echec', 'smart:/dev/disk/by-id/ata-B:degrade',
                      'smart:/dev/disk/by-id/nvme-C:degrade'}
    assert 'Reallocated_Sector_Ct=8' in p['smart:/dev/disk/by-id/ata-B:degrade']['params']['detail']


def test_disques_absents():
    st = DesiredState.model_validate({'raids': [{'name': 'md0', 'level': '1', 'disks': [
        '/dev/disk/by-id/ata-A', '/dev/disk/by-id/ata-B']}]})
    p = alertes.disques_absents(st, [{'byid': '/dev/disk/by-id/ata-A'}])
    assert [x['key'] for x in p] == ['disque:/dev/disk/by-id/ata-B:absent']
    assert alertes.titre(p[0]) == 'Disque ata-B absent (utilisé par RAID md0)'


def test_problemes_ha_et_bascule():
    st = {'enabled': True, 'role': 'active', 'drbd': {'up': True, 'cs': 'WFConnection', 'disk': 'UpToDate'}}
    p, roles = alertes.problemes_ha(st, None, 'n1')
    assert [x['code'] for x in p] == ['drbd_deconnecte'] and roles == {'kha': 'active'}
    st2 = {'enabled': True, 'mode': 'aa', 'ressources': {
        'kha': {'role': 'passive', 'drbd': {'up': True, 'cs': 'SyncTarget', 'disk': 'Inconsistent', 'sync': 40.0}},
        'khb': {'role': 'active', 'drbd': {'up': False}}}}
    p, roles = alertes.problemes_ha(st2, {'kha': 'active', 'khb': 'active'}, 'n1')
    codes = sorted(x['code'] for x in p)
    assert codes == ['drbd_arrete', 'drbd_synchro', 'ha_bascule']
    ev = next(x for x in p if x['code'] == 'ha_bascule')
    assert ev['event'] and alertes.titre(ev) == 'Bascule HA : ressource kha active → passive sur n1'
    assert alertes.problemes_ha({'enabled': False}, None, 'n1') == ([], {})


def test_certificat_et_mise_a_jour():
    now = time.time()
    fin = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now + 10 * 86400))
    assert alertes.probleme_cert({'present': True, 'not_after': fin}, 21, now)[0]['level'] == 'warn'
    assert alertes.probleme_cert({'present': True, 'not_after': fin}, 5, now) == []
    passe = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now - 86400))
    assert alertes.probleme_cert({'present': True, 'not_after': passe}, 5, now)[0]['code'] == 'cert_expire_passe'
    p = alertes.probleme_maj({'state': 'rolled_back', 'ended': 5, 'from': '1.6.1', 'to': '1.7.0', 'result': 'échec'})
    assert p[0]['event'] and alertes.titre(p[0]).startswith('Échec de la mise à jour de kstore 1.6.1 → 1.7.0')
    assert alertes.probleme_maj({'state': 'done'}) == []


def test_services_en_echec():
    st = DesiredState.model_validate({'volumes': [{'name': 'v', 'vg': 'vg0', 'size_gib': 1}],
                                      'volume_groups': [{'name': 'vg0', 'pvs': ['/dev/disk/by-id/ata-A']}],
                                      'nfs_exports': [{'volume': 'v', 'clients': [{'host': '*'}]}]})
    p = alertes.problemes_services([{'service': 'nfs', 'unit': 'nfs-server.service', 'active': 'failed'},
                                    {'service': 'smb', 'active': 'failed'}], st)
    assert [x['key'] for x in p] == ['service:nfs']


def test_source_generique(tmp_alertes):
    alertes.signaler('job:scrub-tank', {'fr': 'Scrub de tank en erreur', 'en': 'tank scrub failed'}, 'détail', 'danger')
    alertes.signaler('job:x:1', 'Échec ponctuel', evenement=True)
    with pytest.raises(PlanError):
        alertes.signaler('../x', 't')
    p = {x['key']: x for x in alertes.problemes_sources()}
    assert alertes.titre(p['src:job:scrub-tank'], 'en') == 'tank scrub failed'
    ev = next(x for k, x in p.items() if k.startswith('src:job:x:1'))
    assert ev['event']
    etat = {}
    a = alertes.decider(etat, list(p.values()), 0, cfg())
    assert [x['kind'] for x in a] == ['event']
    alertes.apres_envoi(etat, a[0], 0)
    assert not os.path.exists(os.path.join(alertes.SOURCES_DIR, 'job:x:1.json'))   # événement envoyé : fichier retiré
    assert alertes.lever('job:scrub-tank') and alertes.problemes_sources() == []

    @alertes.source('test')
    def _f():
        return [{'key': 'a', 'level': 'warn', 'params': {'title': 'T'}}]
    try:
        assert alertes.problemes_sources()[0]['key'] == 'src:test:a'
    finally:
        alertes._sources.pop('test')


# ------------------------------------------------------------------------------------------------- e-mails
def test_courriel_alerte_et_rapport(monkeypatch):
    monkeypatch.setattr(alertes, '_ip_principale', lambda: '10.0.0.5')
    a = {'kind': 'alert', 'key': 'raid:md0:degrade', 'problem': P('raid:md0:degrade')}
    sujet, texte = alertes.courriel_alerte(cfg(reminder_hours=12), a, {'first': 0})
    assert 'PROBLÈME : RAID md0 dégradé' in sujet and 'Rappel toutes les 12 h' in texte
    assert 'https://10.0.0.5/#/alerts' in texte
    sujet, texte = alertes.courriel_alerte(cfg(lang='en'), dict(a, kind='resolved'), None)
    assert 'RESOLVED: RAID md0: no missing disk any more' in sujet and 'Reported problem: RAID md0 degraded' in texte
    st = DesiredState.model_validate({'volumes': [{'name': 'docs', 'vg': 'vg0', 'size_gib': 1}],
                                      'volume_groups': [{'name': 'vg0', 'pvs': ['/dev/disk/by-id/ata-A']}],
                                      'smb_shares': [{'name': 'Docs', 'volume': 'docs'}]})
    d = {'obs': OBS, 'disks': [{'name': 'sda', 'path': '/dev/sda', 'model': 'WD<script>', 'size': 2 ** 40}],
         'smart': {}, 'ha': {'enabled': False}, 'applied': st}
    sujet, texte = alertes.rapport_contenu('fr', d, [], 'daily')
    assert sujet.endswith('Rapport quotidien, tout est OK') and 'Aucun problème.' in texte
    assert 'Docs (docs)' in texte
    sujet, _ = alertes.rapport_contenu('en', d, [P('a'), P('b', 'warn')], 'weekly')
    assert 'Weekly report' in sujet and sujet.endswith('2 problem(s)')


# ------------------------------------------------------------------------------------------------- SMTP réel (boucle locale)
@pytest.fixture(scope='module')
def smtp_local(tmp_path_factory):
    spec = importlib.util.spec_from_file_location('smtp_test', os.path.join(ICI, '..', '..', 'tools', 'smtp-test.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    d = str(tmp_path_factory.mktemp('smtp'))

    class Args:
        dir = d
        user = 'u@exemple.lan'
        password = MDP
        token = 'jeton-ok'
        require_auth = True
    mod.A = Args
    mod.CTX = mod.certificat(d)
    srv = [mod.Serveur(('127.0.0.1', 0), mod.Session), mod.Serveur(('127.0.0.1', 0), mod.Implicite)]
    for s in srv:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield {'port': srv[0].server_address[1], 'tls_port': srv[1].server_address[1], 'dir': d}
    for s in srv:
        s.shutdown()


@pytest.fixture
def moteur(tmp_alertes, base_vide, monkeypatch):
    """Vrai moteur (opérations alerts.*) derrière l'API, sans root : `moteur.desire` est l'état appliqué."""
    from kstore.agent import engine, server
    from kstore.api import agent

    class M:
        desire = DesiredState().model_dump()
        appels: list = []
        problemes: list = []

        def __call__(self, op, args=None, actor='api', on_log=None, timeout=120):
            self.appels.append(op)
            args = dict(args or {})
            if op == 'applied':
                return json.loads(json.dumps(self.desire))
            if op == 'plan':
                return {'hash': 'h', 'units': []}
            if op == 'apply':
                self.desire = DesiredState.model_validate(args['desired']).model_dump()
                return {'result': 'applied'}
            if op.startswith('alerts.'):
                try:
                    return server.OPS[op][1](args)
                except PlanError as e:
                    raise agent.AgentError(str(e), 'plan') from None
            return {}
    m = M()
    M.appels = []
    monkeypatch.setattr(agent, 'call', m)
    monkeypatch.setattr(agent, 'http', lambda op, args=None, actor='api', timeout=120: m(op, args, actor))
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState.model_validate(m.desire))
    monkeypatch.setattr(alertes, 'collecte', lambda applied, etat=None, mesures=None: (list(m.problemes), {}))
    monkeypatch.setattr(alertes, 'donnees_rapport', lambda applied: {
        'obs': OBS, 'disks': [], 'smart': {}, 'ha': {'enabled': False}, 'applied': applied})
    return m


def serveur(port=587, **k):
    return {'fournisseur': 'relais', 'serveur': '127.0.0.1', 'port': port, 'securite': 'starttls', 'verifier_tls': False,
            'auth': 'login', 'utilisateur': 'u@exemple.lan', 'expediteur': 'kstore@exemple.lan', 'actif': True,
            'destinataires': ['admin@exemple.lan'], **k}


def recus(smtp) -> list:
    out = []
    for f in sorted(f for f in os.listdir(smtp['dir']) if f.endswith('.eml')):
        p = os.path.join(smtp['dir'], f)
        with open(p, encoding='utf-8', errors='replace') as h:
            out.append(h.read())
        os.unlink(p)
    return out


@pytest.mark.parametrize('securite', ['starttls', 'tls'])
def test_envoi_smtp_mot_de_passe(moteur, smtp_local, securite):
    a, port = adm().alertes, smtp_local['port'] if securite == 'starttls' else smtp_local['tls_port']
    recus(smtp_local)
    a.poser(serveur(port, securite=securite))
    with pytest.raises(Refus, match='absent'):
        a.envoyer('s', 't')
    a.poser_secret(MDP)
    a.envoyer('Essai é', 'corps')
    m = recus(smtp_local)
    assert len(m) == 1 and 'admin@exemple.lan' in m[0] and 'kstore <kstore@exemple.lan>' in m[0]
    a.poser_secret('faux')
    with pytest.raises(Refus, match='535'):
        a.envoyer('s', 't')
    assert recus(smtp_local) == []


def test_envoi_smtp_certificat_verifie(moteur, smtp_local):
    a = adm().alertes
    a.poser(serveur(smtp_local['port'], verifier_tls=True))
    a.poser_secret(MDP)
    with pytest.raises(Refus, match='(?i)certificate'):
        a.envoyer('s', 't')


@pytest.mark.parametrize('change', [{'serveur': 'localhost'}, {'port': 1}, {'utilisateur': 'autre@exemple.lan'},
                                    {'verifier_tls': False}])
@pytest.mark.parametrize('voie', ['page', 'jeton'])
def test_mot_de_passe_jamais_envoye_a_un_autre_serveur(moteur, change, voie):
    """Serveur, port, compte ou vérification du certificat changés, par la page ou par l'état désiré (/api/apply d'un jeton) :
    le mot de passe enregistré ne part plus, il est à saisir de nouveau."""
    a = adm().alertes
    a.poser(serveur(verifier_tls=True))
    a.poser_secret(MDP)
    alertes.cycle()
    assert a.acces.lire_secret('smtp-password') == MDP
    if voie == 'page':
        a.poser(change)
    else:
        noms = {'serveur': 'host', 'utilisateur': 'username', 'verifier_tls': 'verify_tls'}
        d = json.loads(json.dumps(moteur.desire))
        for k, v in change.items():
            d['alerts']['smtp'][noms.get(k, k)] = v
        r = client().post('/api/apply', json={'desired': d, 'hash': 'h'}, headers={'Authorization': f'Bearer {jeton()}'})
        assert r.status_code == 200, r.text
        for _ in range(200):                             # tâche de fond de l'API
            if moteur.desire == d and a.cfg()['serveur'] == d['alerts']['smtp']['host'] and a._vue['a'] == d['alerts']:
                break
            time.sleep(0.02)
        assert a.schema() == d['alerts']
    assert a.acces.lire_secret('smtp-password') == ''
    alertes.cycle()                                      # le relevé ne rattache jamais le secret à la nouvelle adresse
    assert a.acces.lire_secret('smtp-password') == ''
    with pytest.raises(Refus, match='absent'):
        a.envoyer('s', 't')


def test_mot_de_passe_d_avant_garde(moteur):
    """1.9.12 : secret enregistré sans cible → rattaché au serveur en place ; format relu par un nœud pas encore mis à jour."""
    moteur.desire = DesiredState.model_validate({'alerts': cfg().model_dump()}).model_dump()
    alertes.secret_set('smtp-password', MDP)
    s = json.load(open(alertes.SECRETS))
    del s['smtp-password']['c']
    open(alertes.SECRETS, 'w').write(json.dumps(s))
    a = adm().alertes
    assert a.acces.lire_secret('smtp-password') == MDP
    c = a.cfg()
    assert (c['actif'], c['serveur'], c['port'], c['auth']) == (True, 'smtp.exemple.lan', 587, 'login')
    assert set(json.load(open(alertes.SECRETS))['smtp-password']) >= {'v', 'ts'}
    moteur.desire['alerts']['smtp']['host'] = 'ailleurs.exemple.lan'
    assert a.acces.lire_secret('smtp-password') == ''


def test_page_du_socle_garde_les_reglages_de_kstore(moteur):
    """Enregistrer la page Alertes ne perd ni les seuils, ni l'usage des destinataires, ni le jour du rapport."""
    moteur.desire = DesiredState.model_validate({'alerts': cfg(volume_pct=70, report='weekly', report_weekday='Fri', cert_days=9,
                                                               reminder_hours=3, resolved=False).model_dump()}).model_dump()
    avant = json.loads(json.dumps(moteur.desire['alerts']))
    a = adm().alertes
    a.poser({'destinataires': a.cfg()['destinataires'] + ['neuf@exemple.lan'], 'langue': 'en'})
    apres = moteur.desire['alerts']
    assert apres['recipients'] == avant['recipients'] + [{'address': 'neuf@exemple.lan', 'kind': 'both'}]
    assert {k: v for k, v in apres.items() if k not in ('recipients', 'lang')} == \
        {k: v for k, v in avant.items() if k not in ('recipients', 'lang')}
    compte()
    c = connecte()
    r = c.put('/api/alerts/seuils', json={'volume_pct': 60, 'kinds': {'neuf@exemple.lan': 'report'}})
    assert r.status_code == 200 and r.json()['seuils']['volume_pct'] == 60
    assert moteur.desire['alerts']['recipients'][-1]['kind'] == 'report'
    assert c.put('/api/alerts/seuils', json={'volume_pct': 500}).status_code == 422


def test_reglages_incomplets_gardes_sans_envoi(moteur):
    """Fournisseur choisi avant d'avoir le compte : gardé pour la page, rien ne part, l'état désiré reste valable."""
    a = adm().alertes
    a.poser({'fournisseur': 'microsoft365'})
    assert a.cfg()['fournisseur'] == 'microsoft365' and a.cfg()['actif'] is False
    assert (moteur.desire['alerts'] or {}).get('enabled') in (None, False)
    a.poser(serveur())
    assert a.cfg()['fournisseur'] == 'relais' and moteur.desire['alerts']['enabled'] is True


def test_du_releve_a_l_e_mail(moteur, smtp_local):
    """Moteur : relevé, décision, texte ; API : envoi, puis confirmation. Un envoi raté repart au relevé suivant."""
    recus(smtp_local)
    a = adm().alertes
    a.poser(serveur(smtp_local['port']))
    a.poser_secret('faux')
    moteur.problemes = [P('raid:md0:degrade')]
    alertes.cycle(1000)
    assert a.messages() == 0                              # premier relevé : rien à envoyer
    alertes.cycle(1060)
    a.tour()
    assert recus(smtp_local) == [] and [x['kind'] for x in alertes.a_envoyer(
        DesiredState.model_validate(moteur.desire))['actions']] == ['alert']
    a.poser_secret(MDP)
    a.tour()
    a.tour()
    assert len(recus(smtp_local)) == 1                    # une seule fois
    p = a.problemes()
    assert [(x['cle'], x['titre_fr']) for x in p] == [('kstore:raid:md0:degrade', 'RAID md0 dégradé (1 disque(s) manquant(s))')]
    assert p[0]['envoye']
    moteur.problemes = []
    alertes.cycle(1120)
    alertes.cycle(1180)
    a.tour()
    a.tour()
    assert len(recus(smtp_local)) == 1 and a.problemes() == []      # « résolu »


def test_envoi_xoauth2(moteur, smtp_local, monkeypatch):
    a = adm().alertes
    a.poser(serveur(smtp_local['port'], fournisseur='microsoft365'))
    a.poser(serveur(smtp_local['port'], fournisseur='microsoft365', auth='xoauth2', utilisateur='boite@contoso.com',
                    oauth_tenant='organizations', oauth_client_id=CID))
    recus(smtp_local)
    monkeypatch.setattr(a, '_jeton_acces', lambda c: 'jeton-ok')
    a.envoyer('s', 't')
    assert len(recus(smtp_local)) == 1
    monkeypatch.setattr(a, '_jeton_acces', lambda c: 'jeton-faux')
    with pytest.raises(Refus, match='535'):
        a.envoyer('s', 't')


def test_connexion_impossible(moteur):
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    a = adm().alertes
    a.poser(serveur(port, securite='aucune', auth='aucune', utilisateur=''))
    with pytest.raises(Refus) as e:
        a.envoyer('s', 't')
    assert e.value.code == 502


# ------------------------------------------------------------------------------------------------- OAuth 2.0 Microsoft
@pytest.fixture
def microsoft(moteur):
    """Fournisseur simulé : `microsoft.reponses` rendues dans l'ordre, `microsoft.appels` = (URL, formulaire)."""
    import urllib.parse

    import httpx
    moteur.desire = DesiredState.model_validate({'alerts': cfg(smtp={
        'provider': 'microsoft', 'host': 'smtp.office365.com', 'auth': 'xoauth2', 'username': 'boite@contoso.com',
        'oauth_tenant': 'contoso.onmicrosoft.com', 'oauth_client_id': CID}).model_dump()}).model_dump()

    class F:
        appels: list = []
        reponses: list = []
    F.appels = []

    def repondre(q):
        F.appels.append((str(q.url), dict(urllib.parse.parse_qsl(q.content.decode()))))
        code, corps = F.reponses.pop(0)
        return httpx.Response(code, json=corps)
    adm().alertes.transport_oauth = httpx.MockTransport(repondre)
    return F


def test_oauth_code_appareil(microsoft):
    a, f = adm().alertes, microsoft
    f.reponses = [(200, {'device_code': 'DC', 'user_code': 'ABCD-EFGH', 'verification_uri': 'https://microsoft.com/devicelogin',
                         'expires_in': 900}),
                  (400, {'error': 'authorization_pending'}),
                  (200, {'access_token': 'AT1', 'refresh_token': 'RT1', 'expires_in': 3600})]
    assert a.oauth_debut()['user_code'] == 'ABCD-EFGH'
    url, data = f.appels[0]
    assert url == 'https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/devicecode'
    assert data == {'client_id': CID, 'scope': 'https://outlook.office.com/SMTP.Send offline_access'}
    with pytest.raises(Refus) as e:
        a.oauth_fin()
    assert e.value.cle == 'alertes.oauth_attente'
    a.oauth_fin()
    j = json.loads(alertes.secret_get('oauth-refresh-token'))      # format relu par une 1.9.12 (autre nœud du cluster)
    assert (j['rt'], j['tenant'], j['client_id']) == ('RT1', 'contoso.onmicrosoft.com', CID) and 'RT1' not in open(alertes.SECRETS).read()
    assert a._jeton_acces(a.cfg()) == 'AT1' and len(f.appels) == 3      # jeton encore valable : pas de requête


def test_oauth_autorisation_d_avant_reprise(microsoft):
    """1.9.12 gardait {rt, flow, tenant, client_id} et, au besoin, un secret client : l'envoi continue sans rien refaire."""
    a, f = adm().alertes, microsoft
    with pytest.raises(Refus):
        a._jeton_acces(a.cfg())
    alertes.secret_set('oauth-refresh-token', json.dumps({'rt': 'RT0', 'flow': 'code', 'tenant': 'contoso.onmicrosoft.com',
                                                          'client_id': CID}))
    alertes.secret_set('oauth-client-secret', 'CS')
    s = json.load(open(alertes.SECRETS))
    for x in s.values():
        x.pop('c')
    open(alertes.SECRETS, 'w').write(json.dumps(s))
    f.reponses = [(200, {'access_token': 'AT2', 'refresh_token': 'RT2', 'expires_in': 3600}),
                  (400, {'error': 'invalid_grant', 'error_description': 'AADSTS70000: révoqué'})]
    assert a._jeton_acces(a.cfg()) == 'AT2'
    assert f.appels[0][1] == {'grant_type': 'refresh_token', 'client_id': CID, 'refresh_token': 'RT0',
                              'scope': 'https://outlook.office.com/SMTP.Send offline_access', 'client_secret': 'CS'}
    j = json.loads(alertes.secret_get('oauth-refresh-token'))
    assert (j['rt'], j['flow'], j['client_id']) == ('RT2', 'code', CID)
    a._jeton = None
    with pytest.raises(Refus, match='AADSTS70000'):
        a._jeton_acces(a.cfg())
    a.oauth_oublier()
    assert alertes.secrets_info() == {'smtp-password': None, 'oauth-refresh-token': None, 'oauth-client-secret': None}


# ------------------------------------------------------------------------------------------------- rapport
def test_rapport_a_l_heure_et_au_jour_choisis(moteur, smtp_local, monkeypatch):
    import datetime as dt

    from kstore.api import pont
    recus(smtp_local)
    d = cfg(report='weekly', report_at='07:30', report_weekday='Fri').model_dump()
    d['smtp'].update(host='127.0.0.1', port=smtp_local['port'], verify_tls=False, username='u@exemple.lan')
    moteur.desire = DesiredState.model_validate({'alerts': d}).model_dump()
    a = adm().alertes
    a.poser_secret(MDP)

    def a_l_heure(*t):
        class D(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(*t)
        monkeypatch.setattr(pont, 'datetime', D)
        a._rapport(a.cfg())
        return recus(smtp_local)
    assert a_l_heure(2026, 1, 1, 8, 0) == []              # jeudi
    assert a_l_heure(2026, 1, 2, 7, 29) == []             # vendredi, trop tôt
    m = a_l_heure(2026, 1, 2, 7, 30)
    assert len(m) == 1 and 'chef@exemple.lan' in m[0] and 'astreinte@exemple.lan' not in m[0]
    assert a_l_heure(2026, 1, 2, 12, 0) == []             # une fois par jour


def test_minuterie_d_avant_retiree(tmp_alertes, monkeypatch):
    appels = []
    monkeypatch.setattr(alertes, 'systemctl', lambda *a, **k: appels.append(a))
    alertes.retirer_minuterie()
    assert appels == []
    for x in ('timer', 'service'):
        open(os.path.join(alertes.UNIT_DIR, f'kstore-rapport.{x}'), 'w').write('[Unit]\n')
    alertes.retirer_minuterie()
    assert os.listdir(alertes.UNIT_DIR) == [] and ('disable', '--now', 'kstore-rapport.timer') in appels


# ------------------------------------------------------------------------------------------------- Prometheus
DISKSTATS = """   8       0 sda 1000 10 20000 500 2000 20 40000 1500 0 1800 2000 0 0 0 0
   8       1 sda1 10 0 100 5 0 0 0 0 0 5 5 0 0 0 0
 253       0 dm-0 50 0 400 20 60 0 480 30 1 40 50 0 0 0 0
   9       0 md0 5 0 40 0 6 0 48 0 0 0 0 0 0 0 0
 259       0 nvme0n1 1 0 8 0 0 0 0 0 0 0 0
 259       1 nvme0n1p1 1 0 8 0 0 0 0 0 0 0 0
   7       0 loop0 1 0 2 0 0 0 0 0 0 0 0 0 0 0 0
"""


def test_diskstats_et_exposition():
    st = metrics.diskstats(DISKSTATS, {'dm-0': 'vg0-docs', 'md0': 'donnees'})
    assert [x['dev'] for x in st] == ['sda', 'dm-0', 'md0', 'nvme0n1']
    e = metrics.Expo()
    metrics.disques(e, st)
    metrics.stockage(e, OBS)
    t = e.texte()
    assert 'kstore_disk_read_bytes_total{device="sda",name="sda"} 10240000' in t
    assert 'kstore_disk_write_time_seconds_total{device="dm-0",name="vg0-docs"} 0.03' in t
    assert 'kstore_volume_used_bytes{volume="docs",fs="xfs"} 870' in t
    assert 'kstore_raid_degraded_disks{raid="md0"} 1' in t and 'kstore_zpool_healthy{pool="tank",health="DEGRADED"} 0' in t
    assert 'kstore_thinpool_data_ratio{vg="vg0",pool="tp0"} 0.972' in t
    assert t.count('# TYPE kstore_disk_reads_completed_total counter') == 1
    # format : chaque ligne d'échantillon = nom{labels} valeur
    import re
    for l in t.splitlines():
        if not l.startswith('#'):
            assert re.fullmatch(r'[a-z_]+(\{[a-z_]+="[^"\n]*"(,[a-z_]+="[^"\n]*")*\})? -?[0-9.e+-]+', l), l


def test_echappement_et_ratios():
    e = metrics.Expo()
    e.m('x', 'gauge', 'aide', [({'n': 'a"b\\c\nd'}, 1)])
    assert 'x{n="a\\"b\\\\c\\nd"} 1' in e.texte()
    comp, dedup = metrics.zfs_ratios('tank/docs\tcompressratio\t1.87x\ntank/docs\tlogicalused\t200\ntank/docs\tused\t107\n',
                                     'tank\t1.00x\n')
    assert comp == [('tank/docs', 1.87, 200, 107)] and dedup == [('tank', 1.0)]
    e = metrics.Expo()
    metrics.ha_metriques(e, {'enabled': True, 'cluster': 'c1', 'role': 'active',
                             'drbd': {'up': True, 'cs': 'SyncSource', 'disk': 'UpToDate', 'oos_kib': 4, 'sync': 50.0}})
    t = e.texte()
    assert 'kstore_ha_resource_active{resource="kha",cluster="c1"} 1' in t
    assert 'kstore_drbd_connected{resource="kha",cs="SyncSource"} 1' in t and 'kstore_drbd_out_of_sync_bytes{resource="kha"} 4096' in t


# ------------------------------------------------------------------------------------------------- API
def test_routes_protegees(moteur):
    lecteur = {'Authorization': f'Bearer {jeton("reader")}'}
    c = client()
    for meth, p in (('get', '/api/alerts'), ('post', '/api/alerts/check'), ('post', '/api/alerts/report'),
                    ('put', '/api/alerts/seuils'), ('put', '/api/v1/alerts'), ('put', '/api/v1/alerts/secret'),
                    ('post', '/api/v1/alerts/test'), ('post', '/api/v1/alerts/oauth/start')):
        k = {'json': {}} if meth != 'get' else {}
        assert getattr(c, meth)(p, **k).status_code == 401, p
        if meth != 'get':
            assert getattr(c, meth)(p, headers=lecteur, **k).status_code in (403, 404, 405), p


def test_metrics(moteur, monkeypatch):
    from kstore.api import agent
    public = [False]
    monkeypatch.setattr(agent, 'call', lambda op, args=None, actor='api', on_log=None, timeout=120:
                        {'metrics': {'public': public[0]}} if op == 'applied' else 'kstore_up 1\n')
    monkeypatch.setattr(agent, 'http', lambda op, *a, **k: 'kstore_up 1\n')
    c = client()
    assert c.get('/metrics').status_code == 401
    assert c.get('/metrics', headers={'Authorization': f'Bearer {jeton("reader")}'}).status_code == 200
    assert c.get('/metrics', headers={'Authorization': f'Bearer {jeton("vsphere")}'}).status_code == 403
    public[0] = True
    r = c.get('/metrics')
    assert r.status_code == 200 and r.text.startswith('kstore_up 1\n') and 'kstore_security_problems{level="danger"} 0' in r.text
    assert r.headers['content-type'].startswith('text/plain; version=0.0.4')
