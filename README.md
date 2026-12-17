# UsbSentinel

[English](README.en.md)

Application Windows d'**audit de sécurité et de santé pour clés USB et disques externes**. Elle analyse un périphérique en lecture seule dès qu'il est branché, le note (vert, orange, rouge) et garde un historique pour repérer ce qui change d'une analyse à l'autre.

Écrit en Rust avec [egui](https://github.com/emilk/egui). Interface en français, anglais, espagnol, allemand et italien (textes dans `lang/*.json`, une langue = un fichier, à déclarer dans `src/i18n.rs`).

## Aperçu

![Analyse d'une clé USB](docs/screenshots/main.png)

| Thème clair | Réglages |
| --- | --- |
| ![Thème clair](docs/screenshots/light.png) | ![Réglages](docs/screenshots/settings.png) |

## Fonctionnalités

- **Analyse du contenu** (lecture seule) : `autorun.inf`, doubles extensions, exécutables masqués ou déguisés, raccourcis suspects (« virus de raccourcis »), fuites NTLM (`.scf`, `.url`, `.library-ms`), documents Office à macros, `.hta`, flux NTFS alternatifs, espace inexpliqué, volume plus grand que le disque physique.
- **Modes d'analyse** : rapide (30 000 entrées, 20 s), standard (300 000, 90 s) ou complet.
- **Signatures Authenticode**, **analyse Microsoft Defender** (option, durée réglable) et **recherche VirusTotal** : le hash SHA-256 des exécutables (4 au plus par analyse) est comparé à la base de VirusTotal, sans jamais envoyer le fichier. Activée par défaut, elle ne fait rien tant qu'une clé API gratuite n'est pas saisie dans les paramètres.
- **Débit** : test de lecture et d'écriture sans cache, avec courbe.
- **Test de capacité réelle** : écrit puis relit des données dans l'espace libre pour démasquer une fausse capacité.
- **Matériel** : détection BadUSB (interfaces clavier/HID), santé SMART, vitesse négociée du port USB avec alerte si la clé est branchée sur un port plus lent qu'elle.
- **Appareils composites** : les lecteurs CD virtuels d'une clé USB (invisibles pour beaucoup d'outils) et ses autres volumes sont analysés en lecture seule, et signalés avec une pénalité de score. L'alerte est propre à chaque côté (la clé signale son CD, le CD signale sa clé).
- **Que faire ?** Un bouton propose des solutions adaptées au problème. Sur un CD virtuel, qu'on ne peut pas supprimer car il est inscrit dans le firmware de la clé : désactiver le lecteur, retirer sa lettre (deux actions réversibles depuis les paramètres), éjecter le disque, bloquer l'exécution automatique, ou chercher l'outil du fabricant. Pour un clavier caché (BadUSB) : désactiver l'interface HID. Pour les fichiers dangereux : nettoyage guidé. Aussi : lecture seule, analyse Defender, reformatage.
- **Dossier et image disque** : n'importe quel dossier, ou une image ISO / VHD / VHDX montée en lecture seule le temps de l'analyse, peut être analysé sans clé branchée (bouton ou glisser-déposer). Le montage d'une image VHD demande parfois les droits administrateur.
- **Protection en écriture** : passage d'un disque en lecture seule (élévation UAC) avant de l'ouvrir, réversible.
- **Score et niveau** avec le détail de chaque point retiré. La vitesse est jugée à part (conforme, inférieure, très inférieure) et n'affecte pas le score de sécurité : une clé lente mais saine reste verte.
- **Alerte de santé** : baisse de débit d'au moins 40 % depuis l'analyse précédente de la même clé, erreur d'entrée/sortie pendant le test, état SMART.
- Comparaison avec l'analyse précédente, journal des périphériques déjà vus (notification pour tout nouveau numéro de série).
- **Rapports** : PDF, JSON, HTML et résumé copiable. Chaque export est accompagné d'un fichier `.sha256` (empreinte du rapport) ; « Vérifier un rapport… » ou `--verify` détecte toute modification. L'empreinte ne prouve l'intégrité que si elle est conservée ou notée ailleurs que le rapport lui-même.
- **Nettoyage guidé** (mise en quarantaine puis retrait des fichiers dangereux, ou réaffichage des dossiers masqués, case par case ; les copies sont conservées dans `%APPDATA%\UsbSentinel\quarantine`) et **reformatage** protégé (exFAT / NTFS / FAT32, élévation UAC, confirmation par la lettre du lecteur, refusé pour le lecteur système).
- **Éjection sécurisée** vérifiée.
- **Politique USB du poste** (paramètres) : autoriser les clés, les passer en lecture seule ou bloquer le stockage USB sur ce PC (droits administrateur), et bloquer l'exécution automatique. Utile pour un poste d'accueil ou un ordinateur partagé ; ce n'est pas un outil de gestion de parc.
- **Thème** sombre, clair ou celui du système (paramètres).
- **Arrière-plan** : icône dans la zone de notification, démarrage avec Windows (`--background`), instance unique, détection des branchements en temps réel, glisser-déposer d'un lecteur dans la fenêtre.

## Installation

Télécharger `UsbSentinel-Setup.exe` (installeur) ou `UsbSentinel.exe` (portable) depuis la page des [releases](https://github.com/TitouanRoger/UsbSentinel/releases). Chaque version est compilée automatiquement par GitHub Actions, avec son empreinte SHA256.

L'application cherche une nouvelle version au lancement et propose de la télécharger, de vérifier son empreinte puis de se remplacer elle-même. Cette recherche se désactive dans les paramètres.

Avec un gestionnaire de paquets :

    winget install TitouanRoger.UsbSentinel
    scoop install https://raw.githubusercontent.com/TitouanRoger/UsbSentinel/main/packaging/scoop/usbsentinel.json

Les manifestes sont dans `packaging/` ; `packaging\update.ps1 -Version X.Y.Z` les remplit avec les empreintes de la release (pour winget, envoyer ensuite le dossier généré avec `wingetcreate submit`). Le manifeste Scoop contient une empreinte nulle tant que ce script n'a pas été lancé après la première release.

Pour compiler soi-même, lancer `build.bat` (voir ci-dessous) : l'exécutable portable est `dist\UsbSentinel.exe`, et l'installeur `dist\UsbSentinel-Setup.exe` si [Inno Setup](https://jrsoftware.org/isinfo.php) est installé.

## Compilation

Installer [Rust](https://rustup.rs), puis double-cliquer sur `build.bat` ou exécuter :

```
cargo build --release
cargo test
```

## Données

Réglages et historique : `%APPDATA%\UsbSentinel` (`settings.json`, `history.db`).

## Ligne de commande

- `UsbSentinel.exe D:` : analyse le lecteur `D:` (réveille l'instance en cours si elle existe).
- `UsbSentinel.exe --background` : démarre dans la zone de notification.
- `UsbSentinel.exe --audit <lecteur ou dossier>` : analyse sans interface. Options : `--format text|json|html`, `--out <fichier>`, `--mode quick|standard|full`, `--no-bench`, `--help`. Code de sortie : 0 vert, 1 orange, 2 rouge, 3 erreur.
- `UsbSentinel.exe --verify <rapport>` : vérifie un rapport exporté avec son fichier `.sha256`. Code de sortie : 0 intact, 1 modifié, 3 introuvable. Avec `--out`, l'empreinte est créée aussi.

L'application étant une application graphique, `cmd` n'attend pas sa fin : pour récupérer le code de sortie, utiliser `start /wait "" UsbSentinel.exe --audit E: --format json --out rapport.json`.

## Publier une version

1. Mettre à jour `version` dans `Cargo.toml`, valider, puis pousser un tag `vX.Y.Z` : GitHub Actions teste, compile, construit l'installeur et publie la release avec les empreintes SHA-256.
2. Facultatif : signature SignPath dès que le secret `SIGNPATH_API_TOKEN` et la variable `SIGNPATH_ORGANIZATION_ID` sont définis dans le dépôt (configurations dans `.signpath/`, slugs `exe` et `installer`, projet `UsbSentinel`, politique `release-signing`). Sans eux, les releases restent non signées.
3. Une fois la release publiée : `packaging\update.ps1 -Version X.Y.Z`, puis `wingetcreate submit packaging\winget\X.Y.Z`.

## Signature de code

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Auteur, relecteur et approbateur : [TitouanRoger](https://github.com/TitouanRoger).
- Politique de confidentialité : ce programme ne transmet aucune donnée à d'autres systèmes en réseau, sauf à la demande de l'utilisateur ou de l'installeur : vérification de mise à jour auprès de l'API GitHub (désactivable dans les paramètres) et, uniquement si une clé API VirusTotal est saisie, envoi de l'empreinte SHA-256 de quelques exécutables (jamais leur contenu).

## Licence

[MIT](LICENSE)
