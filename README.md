# Password Mini — Gestionnaire de mots de passe Tkinter (multi‑utilisateur)

**Auteur : Tegra TABUKULU YOBILA — L3 Infotech, ISP Gombe — Prof. Rucien KINDUKULU**

---

## 🎯 Présentation
Petit logiciel **ultra‑minimal** de **gestion et génération de mots de passe** en Python avec interface **Tkinter**.  
Chaque utilisateur peut **créer un compte**, **se connecter** et gérer **son propre coffre**.  
Les données sont **chiffrées en AES‑GCM** avec une clé dérivée du mot de passe via **scrypt**, et stockées dans **SQLite** en local.

> Objectif pédagogique : montrer une GUI simple, une base de données locale et des bonnes pratiques de base en sécurité.

---

## ✅ Fonctionnalités
- Comptes **multi‑utilisateurs** (inscription + connexion).
- Coffre personnel : **ajouter** / **supprimer** des entrées.
- **Générateur** de mot de passe (longueur + types de caractères) via pop‑up.
- **Copier** le mot de passe depuis la liste (colonne **Actions**).
- Dépendances minimales : **Tkinter**, **sqlite3** (stdlib) + **cryptography** (unique dépendance externe).

---

## 🔐 Sécurité en bref
- Hachage et dérivation de clé par **scrypt** (stdlib `hashlib.scrypt`).  
- Chiffrement **AES‑GCM** (authentifié) grâce à `cryptography`.  
- Un **nonce** aléatoire par entrée ; la clé **n’est jamais stockée** (gardée en RAM).

> NB : Paramètres scrypt réglés pour la démo ; à renforcer pour un usage réel.

---

## 🏗️ Architecture minimale
Projet en **un fichier** (selon ta version finale) :

```
app.py            # UI Tkinter + DB SQLite + Crypto + Générateur
```

La base de données est créée automatiquement : `~/.password_mini.db`

---

## 🧰 Prérequis
- **Python 3.10+**
- Tkinter (inclus dans la plupart des installations Python desktop)
- Une seule librairie externe : `cryptography`

---

## 🚀 Installation & exécution
```bash
# (Optionnel) créer et activer un venv
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

# Installer la dépendance unique
pip install cryptography

# Lancer l’application
python app.py
```

---

## 🖱️ Utilisation rapide
1. **Créer un compte** (onglet *Créer un compte*).  
2. **Se connecter** avec le username + mot de passe.  
3. **Ajouter une entrée** (Titre, Identifiant, Mot de passe, URL, Notes).  
   - Bouton **Générer** → pop‑up pour choisir longueur et types de caractères.  
4. Dans l’écran **Liste**, la colonne **Actions** affiche : `[ Copier ]   [ Supprimer ]`  
   - Clic sur **Copier** → mot de passe placé dans le **presse‑papiers**.  
   - Clic sur **Supprimer** → suppression de l’entrée sélectionnée.

---

## 🗃️ Où sont stockées les données ?
- Fichier SQLite : `~/.password_mini.db`
- Table `users` : `username`, `salt`, `pw_hash`, paramètres scrypt.  
- Table `entries` : `nonce`, `ciphertext` (JSON chiffré: `title`, `username`, `password`, `url`, `notes`).

---

## 📦 Packaging (optionnel)
Générer un exécutable simple avec **PyInstaller** :
```bash
pip install pyinstaller
pyinstaller --onefile --noconsole app.py
```
L binaire est créé dans `dist/`.

---

## ⚠️ Limitations (v1 mini)
- Pas de recherche ni d’édition (simple **ajout/suppression**).  
- Pas d’export/import.  
- Pas d’auto‑verrouillage.  
> Ces choix sont **volontaires** pour rester dans un périmètre d’examen clair et minimal.

---

## 👤 Crédits
- **Auteur :** Tegra TABUKULU YOBILA  
- **Promotion :** L3 Infotech, **ISP Gombe**  
- **Encadrement :** Prof. **Rucien KINDUKULU**

---

## 📄 Licence
Usage **pédagogique** libre.
