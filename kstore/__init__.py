__version__ = "0.0.1-alpha"

import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '_vendor')
if _VENDOR not in _sys.path:
    # ksocle figé (bibliothèque commune, _vendor/KSOCLE) en fin de chemin : un fichier déposé dans _vendor ne peut pas
    # remplacer un module de la bibliothèque standard (revue de sécurité 1.9.0) ; aucun autre ksocle n'est installé
    _sys.path.append(_VENDOR)
