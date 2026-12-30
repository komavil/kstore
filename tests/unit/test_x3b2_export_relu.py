# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité 1.9.1, X3-B2 (reste) : chemin exporté relu par nfsd / smbd après le contrôle du moteur.

Parades des documentations : exports(5) « Subdirectory Exports » → subtree_check sur l'export d'un sous-dossier ;
smb.conf(5) → wide links = no (liens qui sortent du partage), et « root preexec close » pour refuser la connexion
quand le chemin du partage lui-même a été remplacé par un lien (kstore/partage.py)."""
import os

import pytest

from kstore import partage
from kstore.agent import shares
from kstore.schema import DesiredState

DISK = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'


def etat(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [DISK], 'thin_pool': {'size_gib': 50}}],
         'volumes': [{'name': 'lv', 'vg': 'vg-data', 'thin': True, 'size_gib': 5, 'fs': 'xfs'}]}
    d.update(kw)
    return DesiredState.model_validate(d)


# ------------------------------------------------------------------------------------------- NFS
def test_export_d_un_sous_dossier_en_subtree_check():
    s = etat(nfs_exports=[{'volume': 'lv', 'subpath': 'projets/a', 'clients': [{'host': '192.0.2.0/24'}]},
                          {'volume': 'lv', 'clients': [{'host': '192.0.2.7'}, {'host': '192.0.2.8'}]}])
    lignes = {l.split()[0]: l for l in shares.render_exports(s).splitlines() if l.startswith('/')}
    sous, racine = lignes['/srv/kstore/lv/projets/a'], lignes['/srv/kstore/lv']
    assert ',subtree_check,' in sous and 'no_subtree_check' not in sous
    assert racine.count('no_subtree_check') == 2                      # volume entier : inchangé (datastores ESXi)


def test_jamais_crossmnt_ni_nohide():
    s = etat(nfs_exports=[{'volume': 'lv', 'subpath': 'a', 'clients': [{'host': '192.0.2.0/24', 'access': 'rw',
                                                                       'squash': 'no_root_squash'}]},
                          {'volume': 'lv', 'clients': [{'host': '192.0.2.7'}]}])
    txt = shares.render_exports(s)
    assert 'crossmnt' not in txt and 'nohide' not in txt


def test_export_vsphere_reste_volume_entier_sans_subtree_check():
    from kstore import vsphere
    import inspect
    assert "'subpath': ''" in inspect.getsource(vsphere)
    assert shares._subtree('') == 'no_subtree_check' and shares._subtree('x') == 'subtree_check'


# ------------------------------------------------------------------------------------------- SMB : configuration
def test_wide_links_non_sur_chaque_partage_et_globales():
    s = etat(smb_shares=[{'name': 'tout', 'volume': 'lv'}, {'name': 'sous', 'volume': 'lv', 'subpath': 'a/b'}])
    for sh in s.smb_shares:
        assert dict(shares.share_params(s, sh))['wide links'] == 'no'
    conf = shares.render_smb_conf(s, {'mode': 'local'})
    assert '   allow insecure wide links = no' in conf and '   unix extensions = no' in conf
    assert 'follow symlinks' not in conf and 'wide links = yes' not in conf


def test_partage_d_un_sous_dossier_controle_a_chaque_connexion():
    s = etat(smb_shares=[{'name': 'tout', 'volume': 'lv'}, {'name': 'sous', 'volume': 'lv', 'subpath': 'a/mes docs'}])
    tout, sous = (dict(shares.share_params(s, x)) for x in s.smb_shares)
    assert 'root preexec' not in tout and 'root preexec close' not in tout       # volume entier : rien à contrôler
    assert sous['root preexec'] == "/usr/libexec/kstore/partage-controle '/srv/kstore/lv' 'a/mes docs'"
    assert sous['root preexec close'] == 'yes'


def test_sous_dossier_avec_corbeille_une_seule_commande():
    s = etat(smb_shares=[{'name': 'sous', 'volume': 'lv', 'subpath': 'a', 'recycle': True},
                         {'name': 'tout', 'volume': 'lv', 'recycle': True}])
    sous, tout = (dict(shares.share_params(s, x)) for x in s.smb_shares)
    assert sous['root preexec'] == "/usr/libexec/kstore/partage-controle '/srv/kstore/lv' 'a' '%D' '%U' '%u'"
    assert sous['root preexec close'] == 'yes'
    assert [k for k, _ in shares.share_params(s, s.smb_shares[0])].count('root preexec') == 1
    # volume entier avec corbeille : comme avant (échec de la corbeille sans refus de connexion)
    assert tout['root preexec'] == "/usr/libexec/kstore/corbeille-prep '/srv/kstore/lv' '%D' '%U' '%u'"
    assert 'root preexec close' not in tout


def test_sous_chemin_sans_caractere_de_shell():
    """Le sous-chemin est entre apostrophes dans la commande : le schéma n'admet ni apostrophe ni caractère de shell."""
    for mauvais in ("a'b", 'a;b', 'a$(id)', 'a`id`', 'a"b', 'a|b', 'a&b', 'a\nb'):
        with pytest.raises(ValueError):
            etat(smb_shares=[{'name': 'x', 'volume': 'lv', 'subpath': mauvais}])


def test_commande_installee_par_le_paquet():
    ici = os.path.dirname(os.path.abspath(__file__))
    sh = open(os.path.join(ici, '..', '..', 'packaging', 'build-deb.sh'), encoding='utf-8').read()
    assert 'python3 -I -m kstore.partage "$@"' in sh and '$P/usr/libexec/kstore/partage-controle' in sh


# ------------------------------------------------------------------------------------------- SMB : contrôle
@pytest.fixture
def vol(tmp_path):
    v = tmp_path / 'vol'
    (v / 'a' / 'b').mkdir(parents=True)
    (tmp_path / 'ailleurs' / 'b').mkdir(parents=True)
    return v


def test_chemin_sain_accepte(vol):
    partage.controler(str(vol), 'a/b')
    partage.controler(str(vol), 'a')
    partage.controler(str(vol), '')
    assert partage.main([str(vol), 'a/b']) == 0


def test_dossier_partage_remplace_par_un_lien_refuse(vol, tmp_path):
    os.rename(vol / 'a' / 'b', vol / 'a' / 'b.ancien')
    os.symlink(tmp_path / 'ailleurs' / 'b', vol / 'a' / 'b')
    with pytest.raises(partage.Refus, match='lien symbolique'):
        partage.controler(str(vol), 'a/b')
    assert partage.main([str(vol), 'a/b']) == 1


def test_dossier_intermediaire_remplace_par_un_lien_refuse(vol, tmp_path):
    os.rename(vol / 'a', vol / 'a.ancien')
    os.symlink(tmp_path / 'ailleurs', vol / 'a')                     # a/b existe aussi dans la cible
    assert os.path.isdir(vol / 'a' / 'b')
    with pytest.raises(partage.Refus, match='lien symbolique'):
        partage.controler(str(vol), 'a/b')


def test_lien_vers_l_interieur_du_volume_refuse_aussi(vol):
    (vol / 'c').mkdir()
    os.rmdir(vol / 'a' / 'b')
    os.symlink('../c', vol / 'a' / 'b')
    with pytest.raises(partage.Refus):
        partage.controler(str(vol), 'a/b')


def test_fichier_ou_absent_refuse(vol):
    (vol / 'a' / 'f').write_text('x')
    for sous in ('a/f', 'a/absent', 'a/b/../../..', './a', 'a//b', '..'):
        with pytest.raises(partage.Refus):
            partage.controler(str(vol), sous)
    with pytest.raises(partage.Refus):
        partage.controler('relatif', 'a')
    with pytest.raises(partage.Refus):
        partage.controler(str(vol) + '/a/..', 'a')


def test_autre_systeme_de_fichiers_refuse(vol, monkeypatch):
    vrai = os.fstat
    appels = []

    def faux(fd):
        appels.append(fd)
        st = vrai(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + (len(appels) > 1), *st[3:])) if len(appels) > 1 else st
    monkeypatch.setattr(partage.os, 'fstat', faux)
    with pytest.raises(partage.Refus, match='hors du système de fichiers'):
        partage.controler(str(vol), 'a')


def test_usage_et_corbeille(vol, monkeypatch):
    assert partage.main([]) == 2 and partage.main([str(vol)]) == 2 and partage.main([str(vol), 'a', 'x']) == 2
    from kstore import corbeille
    vus = []
    monkeypatch.setattr(corbeille, 'main', lambda a: (vus.append(a), 1)[1])
    assert partage.main([str(vol), 'a/b', 'DOM', 'alice', 'alice']) == 0      # échec de la corbeille : pas de refus
    assert vus == [[f'{vol}/a/b', 'DOM', 'alice', 'alice']]
    vus.clear()
    os.rename(vol / 'a' / 'b', vol / 'a' / 'z')
    os.symlink('/etc', vol / 'a' / 'b')
    assert partage.main([str(vol), 'a/b', 'DOM', 'alice', 'alice']) == 1 and vus == []   # refus avant la corbeille
