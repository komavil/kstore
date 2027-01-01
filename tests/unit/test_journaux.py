"""Journaux (2026-12-20) : envoi syslog distant (schéma, fichier rsyslog, plan) et masquage du paquet de support."""
import io
import tarfile

import pytest
from pydantic import ValidationError

from kstore.agent import support, system
from kstore.schema import DesiredState, Syslog

CA = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0FfVGVzdA==\n-----END CERTIFICATE-----'


@pytest.mark.parametrize('host', ['10.0.0.10', 'fe80::1', 'syslog', 'syslog.exemple.lan', 'a-b.c-d.eu'])
def test_hote_accepte(host):
    assert Syslog(host=host).host == host


@pytest.mark.parametrize('host', ['', 'a b', 'x;rm -rf /', 'h"x', '-debut', 'a..b', 'x' * 254, '10.0.0.1/24',
                                  'h\ninjection'])
def test_hote_refuse(host):
    with pytest.raises(ValidationError):
        Syslog(host=host)


@pytest.mark.parametrize('kw', [{'port': 0}, {'port': 65536}, {'protocol': 'http'}, {'severity': 'fatal'},
                                {'protocol': 'tcp', 'ca': CA}, {'protocol': 'tls', 'ca': 'pas un certificat'},
                                {'protocol': 'tls', 'ca': CA + '\n} action(type="omprog")'}])
def test_reglages_refuses(kw):
    with pytest.raises(ValidationError):
        Syslog(host='h', **kw)


def test_etat_desire_sans_syslog_reste_valide():
    assert DesiredState().syslog is None
    assert DesiredState.model_validate({'syslog': {'host': 'h'}}).syslog.port == 514


def test_conf_udp():
    c = system.syslog_conf(Syslog(host='10.0.0.5', port=5514, protocol='udp', severity='warning'))
    assert 'if $syslogseverity <= 4 then' in c
    assert 'target="10.0.0.5"' in c and 'port="5514"' in c and 'protocol="udp"' in c
    assert 'queue.type="LinkedList"' in c and 'queue.filename="kstore-distant"' in c
    assert 'queue.saveOnShutdown="on"' in c and 'action.resumeRetryCount="-1"' in c
    assert 'StreamDriver' not in c and c.rstrip().endswith('stop')


def test_conf_tls_anonyme_et_verifie():
    c = system.syslog_conf(Syslog(host='log.lan', port=6514, protocol='tls'))
    assert 'protocol="tcp"' in c and 'StreamDriver="gtls"' in c and 'StreamDriverAuthMode="anon"' in c
    assert 'TCP_Framing="octet-counted"' in c
    c = system.syslog_conf(Syslog(host='log.lan', port=6514, protocol='tls', ca=CA))
    assert 'StreamDriverAuthMode="x509/name"' in c and 'StreamDriverPermittedPeers="log.lan"' in c
    assert f'StreamDriver.CAFile="{system.SYSLOG_CA}"' in c


def _obs(monkeypatch, conf=None, active=False, enabled=False):
    monkeypatch.setattr(system, 'syslog_observe', lambda: {'conf': conf, 'ca': None, 'active': active,
                                                           'service': active, 'enabled': enabled, 'loaded': True})


def test_plan_syslog(monkeypatch):
    sl = Syslog(host='10.0.0.5')
    _obs(monkeypatch)
    assert system.plan_syslog(DesiredState()) == []                     # jamais réglé : rien
    u = system.plan_syslog(DesiredState(syslog=sl))
    assert len(u) == 1 and u[0].reversible and u[0].domain == 'syslog'
    _obs(monkeypatch, system.syslog_conf(sl), True, True)
    assert system.plan_syslog(DesiredState(syslog=sl)) == []            # déjà en place
    u = system.plan_syslog(DesiredState())                               # retrait
    assert len(u) == 1 and 'plus d\'envoi' in u[0].impact


def test_masquage():
    t = ('net { shared-secret "abcDEF123456"; }\n{"key": "zzzzzzzzzz", "vip": "1.2.3.4"}\n'
         'client_secret=hunter22 x\npassword: s3cret\n-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n'
         'passdb backend = tdbsam\nvaleur MonSecretLitteral ici')
    m = support.masquer(t, ['MonSecretLitteral'])
    for s in ('abcDEF123456', 'zzzzzzzzzz', 'hunter22', 's3cret', 'AAA', 'MonSecretLitteral'):
        assert s not in m
    assert '1.2.3.4' in m and 'passdb backend = tdbsam' in m


def test_paquet_sans_secret(monkeypatch, tmp_path):
    sensible = 'ValeurSensibleDeTest'
    monkeypatch.setattr(support, '_valeurs_secretes', lambda: [sensible])
    monkeypatch.setattr(support, 'UNITES', [])
    monkeypatch.setattr(support, 'COMMANDES', {'a.txt': ['echo', 'avant ' + sensible + ' après']})
    monkeypatch.setattr(support, 'FICHIERS', {})
    monkeypatch.setattr(support, '_audit', lambda: '[]')

    class R:
        def __init__(self, out):
            self.stdout, self.stderr, self.returncode = out, '', 0
    monkeypatch.setattr(support, 'run', lambda argv, **k: R(' '.join(argv[1:]) + '\n' if argv[0] == 'echo' else ''))
    nom, donnees = support._construire(False)
    assert nom.startswith('kstore-support-') and nom.endswith('.tar.gz')
    with tarfile.open(fileobj=io.BytesIO(donnees)) as tar:
        tout = b''.join(tar.extractfile(m).read() for m in tar.getmembers() if m.isfile())
    assert sensible.encode() not in tout and support.MASQUE.encode() in tout


class _Systemd:
    """rsyslog et sa prise : états changés par les commandes systemctl du moteur, comme systemd les changerait."""
    def __init__(self, monkeypatch, tmp_path):
        self.appels, self.etat = [], {'rsyslog.service': 'inactive', 'syslog.socket': 'failed'}
        for nom in ('SYSLOG_CONF', 'SYSLOG_CA', 'SYSLOG_SPOOL'):
            monkeypatch.setattr(system, nom, str(tmp_path / nom))
        monkeypatch.setattr(system, 'run', lambda argv, **k: self.appels.append(tuple(argv)))
        monkeypatch.setattr(system, 'systemctl', self.systemctl)
        monkeypatch.setattr(system, 'unit_props', lambda u, *a: {'ActiveState': self.etat[u], 'UnitFileState': 'enabled',
                                                                 'LoadState': 'loaded'})

    def systemctl(self, *args, check=True):
        self.appels.append(args)
        verbe, unites = args[0], [a for a in args[1:] if not a.startswith('-')]
        for u in unites:
            if verbe == 'restart':
                assert self.etat['syslog.socket'] != 'failed', 'échec de la prise non effacé avant le démarrage'
                self.etat = dict.fromkeys(self.etat, 'active')
            elif verbe in ('stop', 'reset-failed') and self.etat[u] in ('active', 'failed'):
                self.etat[u] = 'inactive'


def test_syslog_active_puis_retire_avec_sa_prise(monkeypatch, tmp_path):
    """Prise restée ouverte sans serveur distant : elle relançait rsyslog, puis tombait en échec (appliance neuve, 2026-12-29)."""
    s = _Systemd(monkeypatch, tmp_path)
    u = system.plan_syslog(DesiredState(syslog=Syslog(host='10.0.0.5')))[0]
    u.do()
    u.verify()
    assert set(s.etat.values()) == {'active'}
    u = system.plan_syslog(DesiredState())[0]
    u.do()
    assert set(s.etat.values()) == {'inactive'} and not (tmp_path / 'SYSLOG_CONF').exists()
    assert ('stop', 'syslog.socket', 'rsyslog.service') in s.appels        # ensemble, la prise d'abord


def test_syslog_retour_arriere_arrete_la_prise(monkeypatch, tmp_path):
    s = _Systemd(monkeypatch, tmp_path)
    u = system.plan_syslog(DesiredState(syslog=Syslog(host='10.0.0.5')))[0]
    u.do()
    u.undo()
    assert set(s.etat.values()) == {'inactive'}
    # réglage précédent présent mais service arrêté : remis arrêté, prise comprise
    (tmp_path / 'SYSLOG_CONF').write_text('ancien')
    u = system.plan_syslog(DesiredState(syslog=Syslog(host='10.0.0.6')))[0]
    u.do()
    u.undo()
    assert (tmp_path / 'SYSLOG_CONF').read_text() == 'ancien' and set(s.etat.values()) == {'inactive'}


def test_prise_ecartee_au_demarrage_rouverte_par_le_moteur(monkeypatch, tmp_path):
    s = _Systemd(monkeypatch, tmp_path)
    voulu = DesiredState(syslog=Syslog(host='10.0.0.5'))
    system.plan_syslog(voulu)[0].do()
    assert system.plan_syslog(voulu) == []
    s.etat['syslog.socket'] = 'inactive'                # condition lue avant que le réglage soit remis dans /etc
    system.plan_syslog(voulu)[0].do()
    assert set(s.etat.values()) == {'active'}


def test_prise_syslog_absente_signalee(monkeypatch, tmp_path):
    s = _Systemd(monkeypatch, tmp_path)
    u = system.plan_syslog(DesiredState(syslog=Syslog(host='10.0.0.5')))[0]
    u.do()
    s.etat['syslog.socket'] = 'failed'
    with pytest.raises(RuntimeError):
        u.verify()


def test_service_en_marche_garde_au_retour_arriere(monkeypatch, tmp_path):
    """Prise fermée mais service en marche : le retour arrière ne coupe pas le service."""
    s = _Systemd(monkeypatch, tmp_path)
    (tmp_path / 'SYSLOG_CONF').write_text('ancien')
    s.etat = {'rsyslog.service': 'active', 'syslog.socket': 'inactive'}
    u = system.plan_syslog(DesiredState(syslog=Syslog(host='10.0.0.5')))[0]
    u.do()
    u.undo()
    assert s.etat['rsyslog.service'] == 'active' and (tmp_path / 'SYSLOG_CONF').read_text() == 'ancien'


@pytest.mark.parametrize('role', ['passive', 'active'])
def test_syslog_remis_au_demarrage_de_chaque_noeud(monkeypatch, tmp_path, role):
    """Système immuable : /etc repart de l'image ; un nœud passif redémarré n'envoyait plus ses journaux."""
    from kstore import socle_kstore
    from kstore.agent import agregat, alertes, engine, ha, maintenance, network, storage
    s = _Systemd(monkeypatch, tmp_path)
    monkeypatch.setattr(engine, 'applied', lambda: DesiredState(syslog=Syslog(host='10.0.0.5')))
    monkeypatch.setattr(engine, 'build_plan', lambda d, o, **k: system.plan_syslog(d))
    monkeypatch.setattr(engine, '_heal_block', lambda: None)
    monkeypatch.setattr(engine, '_presents', lambda quand: engine.applied())
    monkeypatch.setattr(ha, 'role', lambda: role)
    monkeypatch.setattr(socle_kstore, 'actif', lambda: True)
    monkeypatch.setattr(storage, 'delais_ha', lambda: False)
    for mod, nom in ((socle_kstore, 'minuteries_demarrage'), (storage, 'snapshots_remount'), (network, 'resume'), (agregat, 'startup'),
                     (agregat, 'surveiller'), (ha, 'startup'), (maintenance, 'startup'), (alertes, 'demarrer')):
        monkeypatch.setattr(mod, nom, lambda *a, **k: None)
    engine.startup()
    assert set(s.etat.values()) == {'active'} and '10.0.0.5' in (tmp_path / 'SYSLOG_CONF').read_text()
