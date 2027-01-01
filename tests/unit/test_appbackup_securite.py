"""Revue de sécurité 1.9.0 : un .kbak forgé (phrase connue, intégrité correcte) ne peut écrire que dans le périmètre
de kstore, sans setuid / setgid, sans lien qui sort du périmètre, sans écriture au travers d'un lien ; la
restauration des comptes ne touche ni root, ni un compte ou groupe système, ni les groupes de kstore-ops."""
import hashlib
import io
import json
import tarfile

import pytest

from kstore import appbackup as kb
from kstore.agent import appbackup as agent_ab
from test_appbackup import PHRASE, _etat


@pytest.fixture
def fichier(tmp_path):
    _etat(str(tmp_path / 'src')).close()
    return kb.creer(PHRASE, str(tmp_path / 'src'), {'version': '1.9.0', 'host': 'h'})[0]


def _forger(fichier, items=(), membres=(), retoucher=None):
    """Ajoute des éléments au manifeste (et au tar) puis rechiffre : intégrité et en-tête valides."""
    h, clair = kb.dechiffrer(fichier, PHRASE)
    tar = kb.zstd(clair, decompresser=True)
    ms = []
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        for ti in t:
            ms.append((ti.name, t.extractfile(ti).read()))
    m = json.loads(ms[0][1])
    for nom, data in membres:
        m['files'].append({'path': nom, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        ms.append((nom, data))
    m['kstore']['items'] += list(items)
    if retoucher:
        retoucher(m)
    ms[0] = ('manifest.json', json.dumps(m).encode())
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as t:
        for n, d in ms:
            ti = tarfile.TarInfo(n)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return kb.chiffrer(kb.zstd(buf.getvalue()), PHRASE, h)


def _fichier(chemin, data=b'x', mode='0o644'):
    return {'path': chemin, 'kind': 'file', 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
            'mode': mode, 'owner': 'root', 'group': 'root', 'mtime': 1}


def test_sauvegarde_normale_acceptee(fichier):
    o = kb.ouvrir(fichier, PHRASE)
    assert any(it['kind'] == 'symlink' and it['path'] == '/etc/localtime' for it in o['manifest']['kstore']['items'])


def test_hors_perimetre_refuse(fichier):
    data = b'kstore ALL=(ALL) NOPASSWD: ALL\n'
    f = _forger(fichier, [_fichier('/etc/sudoers.d/zz', data, '0o440')], [('data/etc/sudoers.d/zz', data)])
    with pytest.raises(kb.Erreur, match='hors du périmètre de kstore : /etc/sudoers.d/zz'):
        kb.ouvrir(f, PHRASE)


def test_setuid_refuse(fichier):
    f = _forger(fichier, [_fichier('/etc/kstore/outil', b'x', '0o4755')], [('data/etc/kstore/outil', b'x')])
    with pytest.raises(kb.Erreur, match='setuid'):
        kb.ouvrir(f, PHRASE)


def test_lien_hors_perimetre_refuse(fichier):
    lien = {'path': '/etc/kstore/racine', 'kind': 'symlink', 'target': '/root', 'owner': 'root', 'group': 'root'}
    with pytest.raises(kb.Erreur, match='lien refusé : /etc/kstore/racine'):
        kb.ouvrir(_forger(fichier, [lien]), PHRASE)
    relatif = dict(lien, target='../../root')
    with pytest.raises(kb.Erreur, match='lien refusé'):
        kb.ouvrir(_forger(fichier, [relatif]), PHRASE)


def test_ecriture_sous_un_lien_refusee(fichier):
    lien = {'path': '/etc/kstore/l', 'kind': 'symlink', 'target': '/var/lib/kstore', 'owner': 'root',
            'group': 'root'}
    f = _forger(fichier, [lien, _fichier('/etc/kstore/l/x')], [('data/etc/kstore/l/x', b'x')])
    with pytest.raises(kb.Erreur, match='sous un lien'):
        kb.ouvrir(f, PHRASE)


def test_type_inconnu_refuse(fichier):
    dev = {'path': '/etc/kstore/dev', 'kind': 'chardev', 'mode': '0o666', 'owner': 'root', 'group': 'root'}
    with pytest.raises(kb.Erreur, match="type d'élément refusé"):
        kb.ouvrir(_forger(fichier, [dev]), PHRASE)


def test_restauration_bornee_aux_droits_ordinaires(tmp_path, fichier):
    o = kb.ouvrir(fichier, PHRASE)
    for it in o['manifest']['kstore']['items']:
        if it['path'] == '/etc/hostname':
            it['mode'] = '0o4755'                     # forcé après les contrôles : la restauration borne encore
    kb.restaurer_fichiers(o, str(tmp_path / 'dst'), chown=False)
    assert (tmp_path / 'dst/etc/hostname').stat().st_mode & 0o7777 == 0o755


def test_comptes_systeme_jamais_restaures(monkeypatch):
    appels = []

    class R:
        returncode = 0
    monkeypatch.setattr(agent_ab, 'run', lambda argv, **kw: appels.append(argv) or R())
    erreurs = []
    agent_ab._comptes_restaurer([
        {'kind': 'group', 'name': 'sudo', 'gid': 27},
        {'kind': 'user', 'name': 'root', 'uid': 0, 'groups': ['sudo'], 'hash': '$6$x'},
        {'kind': 'user', 'name': 'kstore-ops', 'uid': 1000, 'groups': ['sudo'], 'hash': '$6$ops'},
        {'kind': 'user', 'name': 'pirate', 'uid': 0, 'groups': [], 'hash': '$6$y'},
    ], erreurs)
    lignes = [' '.join(a) for a in appels]
    assert not any(' root' in l or 'sudo' in l or 'pirate' in l for l in lignes), lignes
    assert lignes == ['usermod -p $6$ops kstore-ops'] or lignes == []    # kstore-ops : empreinte seule, s'il existe
    assert any('sudo' in e for e in erreurs) and any('root' in e for e in erreurs)


def test_kdf_hors_norme_refuse_avant_derivation(fichier):
    """En-tête forgé (log_n 20) : refusé tout de suite, sans dériver de clé (pas de Gio de mémoire au moteur)."""
    import time
    debut, nl = fichier.index(b'\n') + 1, fichier.index(b'\n', 6)
    h = json.loads(fichier[6:nl])
    h['kdf']['log_n'] = 20
    forge = fichier[:6] + json.dumps(h, separators=(',', ':')).encode() + fichier[nl:]
    assert debut == 6
    t0 = time.time()
    with pytest.raises(kb.Erreur, match='hors norme|illisible'):   # ksocle 0.4.1 : refus dès la lecture de l'en-tête
        kb.ouvrir(forge, 'phrase-fausse-assez-longue')
    assert time.time() - t0 < 1


def test_totp_ascii_et_rejeu_commun(base_vide):
    from ksocle.admin.messages import Refus
    from outils_admin import adm, client, code, compte, utilisateur

    from kstore.api import auth
    sec, c = compte(True), client()

    def entre(x):
        return c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'motdepasse-exemple-12', 'totp': x})
    assert entre('١٢٣٤٥٦').status_code == 401                      # chiffres non ASCII : faux, pas d'erreur
    un = code(sec)
    assert entre(un).status_code == 200
    u = utilisateur(c)
    with pytest.raises(Refus):                                     # même code rejoué pour confirmer un geste : refusé
        auth.require_reauth(u, un)
    adm().acces._frein._essais.clear()
    auth.require_reauth(u, code(sec, 1))
