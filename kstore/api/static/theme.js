// SPDX-License-Identifier: AGPL-3.0-or-later
/* Thème choisi dans une version précédente (« light », « dark ») : valeurs de ksocle (« clair », « sombre »), traduites avant
   la lecture par socle/prefs.js. */
try {
  var th = { light: 'clair', dark: 'sombre' }[localStorage.getItem('kstore.theme')];
  if (th) localStorage.setItem('kstore.theme', th);
} catch (e) { /* stockage du navigateur indisponible : thème du système */ }
