"""
Examen / Cours Python
L3 INFO/TECH ISP
2024-2025

Gestionnaire de mots de passe — mini app Tkinter (multi-utilisateur)

Ce projet est un petit logiciel de gestion et génération de mots de passe avec interface Tkinter.
Chaque utilisateur peut créer un compte, se connecter et accéder à son propre coffre. Les données (titre, identifiant, mot de passe, URL, notes) sont chiffrées en AES-GCM, avec une clé dérivée du mot de passe via scrypt, et stockées dans une base locale SQLite.
Fonctions essentielles : ajouter/supprimer une entrée, copier le mot de passe, générer un mot de passe (longueur et types de caractères). Le projet est ultra-minimal (une seule dépendance externe : cryptography) et illustre GUI, base de données et sécurité en Python.

Auteur : Tegra TABUKULU YOBILA — L3 Infotech, ISP Gombe — Prof. Rucien KINDUKULU.
"""

import json, os, sqlite3, secrets, string
from datetime import datetime
from hashlib import scrypt as scrypt_hash

import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import simpledialog

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as e:
    raise SystemExit("Missing dependency: cryptography. Install with 'pip install cryptography'")

# Chemin du fichier SQLite (base locale).
DB_PATH = os.path.join(os.path.expanduser("~"), ".password_mini.db")

# ----------------------- Base des données  -----------------------

# Connexion SQLite (fichier local) + activation des clés étrangères.
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

# Schéma table utilisateurs : username unique, sel, hash et paramètres scrypt.
SCHEMA_USERS = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  salt BLOB NOT NULL,
  pw_hash BLOB NOT NULL,
  kdf_n INTEGER NOT NULL,
  kdf_r INTEGER NOT NULL,
  kdf_p INTEGER NOT NULL
);
"""

# Schéma table entrées : données chiffrées par utilisateur (AES‑GCM).
SCHEMA_ENTRIES = """
CREATE TABLE IF NOT EXISTS entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
"""

# Création du schéma minimal (utilisateurs + entrées).
def init_db():
    with get_conn() as c:
        c.execute(SCHEMA_USERS)
        c.execute(SCHEMA_ENTRIES)

# KDF defaults (mild for demo; increase for real usage)
# Paramètres scrypt (démonstration ; à augmenter pour plus de sécurité).
KDF_N = 2 ** 14  # CPU/memory cost
KDF_R = 8
KDF_P = 1


# Dérive une clé (bytes) depuis le mot de passe + sel (scrypt).
def derive_key(password: str, salt: bytes, dklen: int = 32) -> bytes:
    return scrypt_hash(password.encode("utf-8"), salt=salt, n=KDF_N, r=KDF_R, p=KDF_P, dklen=dklen)


# Inscription : enregistre username + sel + hash de mot de passe.
def create_user(username: str, password: str):
    salt = secrets.token_bytes(16)
    pw_hash = derive_key(password, salt)
    with get_conn() as c:
        try:
            c.execute(
                "INSERT INTO users(username, salt, pw_hash, kdf_n, kdf_r, kdf_p) VALUES(?,?,?,?,?,?)",
                (username, salt, pw_hash, KDF_N, KDF_R, KDF_P),
            )
        except sqlite3.IntegrityError:
            raise ValueError("Nom d'utilisateur déjà utilisé")


# Connexion : vérifie le mot de passe et calcule la clé maître.
def verify_user(username: str, password: str):
    with get_conn() as c:
        row = c.execute(
            "SELECT id, salt, pw_hash, kdf_n, kdf_r, kdf_p FROM users WHERE username=?", (username,)
        ).fetchone()
    if not row:
        raise ValueError("Utilisateur introuvable")
    user_id, salt, pw_hash_db, n, r, p = row
    # Use the stored KDF params
    global KDF_N, KDF_R, KDF_P
    KDF_N, KDF_R, KDF_P = int(n), int(r), int(p)
    test = scrypt_hash(password.encode("utf-8"), salt=salt, n=KDF_N, r=KDF_R, p=KDF_P, dklen=len(pw_hash_db))
    if secrets.compare_digest(test, pw_hash_db):
        master_key = derive_key(password, salt, dklen=32)
        return user_id, master_key
    raise ValueError("Mot de passe incorrect")


# Chiffre un dictionnaire en JSON avec AES‑GCM (nonce aléatoire).
def encrypt_json(key: bytes, payload: dict):
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, json.dumps(payload).encode("utf-8"), b"pv1")
    return nonce, ct


# Déchiffre le JSON avec la clé et le nonce.
def decrypt_json(key: bytes, nonce: bytes, ct: bytes) -> dict:
    pt = AESGCM(key).decrypt(nonce, ct, b"pv1")
    return json.loads(pt.decode("utf-8"))


# Récupère et déchiffre les entrées d'un utilisateur.
def list_entries(user_id: int, key: bytes):
    with get_conn() as c:
        rows = c.execute(
            "SELECT id, nonce, ciphertext, updated_at FROM entries WHERE user_id=? ORDER BY updated_at DESC",
            (user_id,),
        ).fetchall()
    items = []
    for eid, nonce, ct, updated_at in rows:
        data = decrypt_json(key, nonce, ct)
        # expected fields: title, username, password, url, notes
        items.append({"id": eid, "updated_at": updated_at, **data})
    return items


# Insère une nouvelle entrée chiffrée (titre, username, password...).
def create_entry(user_id: int, key: bytes, fields: dict) -> int:
    now = datetime.utcnow().isoformat()
    nonce, ct = encrypt_json(key, fields)
    with get_conn() as c:
        cur = c.execute(
            "INSERT INTO entries(user_id, nonce, ciphertext, created_at, updated_at) VALUES(?,?,?,?,?)",
            (user_id, nonce, ct, now, now),
        )
        return cur.lastrowid


# Supprime une entrée (par id et user).
def delete_entry(entry_id: int, user_id: int):
    with get_conn() as c:
        c.execute("DELETE FROM entries WHERE id=? AND user_id=?", (entry_id, user_id))

# ----------------------- Password generator -----------------------

# Génère un mot de passe simple selon les options choisies.
def generate_password(length=16, lower=True, upper=True, digits=True, symbols=False):
    pool = ""
    if lower:
        pool += string.ascii_lowercase
    if upper:
        pool += string.ascii_uppercase
    if digits:
        pool += string.digits
    if symbols:
        pool += "!@#$%^&*()-_=+[]{};:,.?/"  # minimal set
    if not pool:
        pool = string.ascii_letters
    return "".join(secrets.choice(pool) for _ in range(max(4, int(length))))


# ----------------------- GUI -----------------------
# Fenêtre principale : navigation entre Auth, Liste et Ajout.
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Mini")
        self.geometry("820x480")
        self.resizable(False, False)
        self._current_user_id = None
        self._current_key = None
        self._username = None

        container = ttk.Frame(self)
        container.pack(fill="both", expand=True)
        self.container = container

        self.frames = {}
        for F in (AuthScreen, VaultScreen, AddScreen):
            frame = F(parent=container, controller=self)
            self.frames[F.__name__] = frame
            frame.grid(row=0, column=0, sticky="nsew")

        self.show_frame("AuthScreen")

    def show_frame(self, name):
        frame = self.frames[name]
        frame.tkraise()
        if hasattr(frame, "on_show"):
            frame.on_show()

    # session helpers
    def set_session(self, user_id: int, key: bytes, username: str):
        self._current_user_id = user_id
        self._current_key = key
        self._username = username

    def clear_session(self):
        self._current_user_id = None
        self._current_key = None
        self._username = None


# Écran d'authentification : onglets Se connecter / Créer un compte.
class AuthScreen(ttk.Frame):
    def __init__(self, parent, controller: App):
        super().__init__(parent)
        self.controller = controller

        # Tabs: Login / Register
        nb = ttk.Notebook(self)
        self.login_tab = ttk.Frame(nb)
        self.register_tab = ttk.Frame(nb)
        nb.add(self.login_tab, text="Se connecter")
        nb.add(self.register_tab, text="Créer un compte")
        nb.pack(fill="both", expand=True, padx=24, pady=24)

        # --- Login UI ---
        self.l_username = ttk.Entry(self.login_tab, width=32)
        self.l_password = ttk.Entry(self.login_tab, show="*", width=32)
        ttk.Label(self.login_tab, text="Nom d'utilisateur").pack(pady=(24, 4))
        self.l_username.pack()
        ttk.Label(self.login_tab, text="Mot de passe").pack(pady=(12, 4))
        self.l_password.pack()
        ttk.Button(self.login_tab, text="Entrer", command=self.do_login).pack(pady=18)

        # --- Register UI ---
        self.r_username = ttk.Entry(self.register_tab, width=32)
        self.r_password = ttk.Entry(self.register_tab, show="*", width=32)
        self.r_password2 = ttk.Entry(self.register_tab, show="*", width=32)
        ttk.Label(self.register_tab, text="Nom d'utilisateur").pack(pady=(24, 4))
        self.r_username.pack()
        ttk.Label(self.register_tab, text="Mot de passe").pack(pady=(12, 4))
        self.r_password.pack()
        ttk.Label(self.register_tab, text="Confirmer").pack(pady=(12, 4))
        self.r_password2.pack()
        ttk.Button(self.register_tab, text="Créer mon compte", command=self.do_register).pack(pady=18)

# Appelé lors de l'affichage de l'écran ; met à jour le contenu.
    def on_show(self):
        pass

    def do_register(self):
        username = self.r_username.get().strip()
        pw = self.r_password.get()
        pw2 = self.r_password2.get()
        if not username or not pw:
            messagebox.showwarning("Champs manquants", "Veuillez remplir tous les champs")
            return
        if pw != pw2:
            messagebox.showerror("Erreur", "Les mots de passe ne correspondent pas")
            return
        try:
            create_user(username, pw)
            messagebox.showinfo("OK", "Compte créé. Vous pouvez vous connecter.")
        except ValueError as e:
            messagebox.showerror("Erreur", str(e))

    def do_login(self):
        username = self.l_username.get().strip()
        pw = self.l_password.get()
        if not username or not pw:
            messagebox.showwarning("Champs manquants", "Veuillez remplir tous les champs")
            return
        try:
            user_id, key = verify_user(username, pw)
            self.controller.set_session(user_id, key, username)
            self.controller.show_frame("VaultScreen")
        except ValueError as e:
            messagebox.showerror("Connexion", str(e))


# Écran de liste : affiche les entrées et actions (copier/supprimer).
class VaultScreen(ttk.Frame):
    def __init__(self, parent, controller: App):
        super().__init__(parent)
        self.controller = controller

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(10, 6), padx=12)
        self.user_label = ttk.Label(header, text="")
        self.user_label.pack(side="left")
        ttk.Button(header, text="Ajouter", command=lambda: controller.show_frame("AddScreen")).pack(side="right")
        ttk.Button(header, text="Déconnexion", command=self.logout).pack(side="right", padx=(0, 6))

        # Table avec colonne Actions
        columns = ("title", "username", "url", "updated", "actions")
        tv = ttk.Treeview(self, columns=columns, show="headings", height=16)
        heads = ("Titre", "Identifiant", "URL", "Modifié", "Actions")
        widths = (160, 160, 160, 120, 180)
        for col, text, w in zip(columns, heads, widths):
            tv.heading(col, text=text)
            tv.column(col, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=12, pady=6)
        self.tv = tv

        # Clic gauche pour gérer les actions
        self.tv.bind("<Button-1>", self.on_tree_click)

    def on_show(self):
        uid, key, username = self.controller._current_user_id, self.controller._current_key, self.controller._username
        if not uid or not key:
            self.controller.show_frame("AuthScreen")
            return
        self.user_label.config(text=f"Connecté: {username}")
        self.refresh()

# Recharge la liste visuelle après une action (ajout/suppression).
    def refresh(self):
        for i in self.tv.get_children():
            self.tv.delete(i)
        uid, key = self.controller._current_user_id, self.controller._current_key
        try:
            items = list_entries(uid, key)
        except Exception as e:
            messagebox.showerror("Erreur", f"Impossible de lire les entrées: {e}")
            return

        for it in items:
            # Colonne Actions : on affiche deux “boutons” texte
            actions_text = "[ Copier ]   [ Supprimer ]"
            self.tv.insert(
                "", "end", iid=str(it["id"]),
                values=(it.get("title",""), it.get("username",""),
                        it.get("url",""), it.get("updated_at",""),
                        actions_text)
            )

    def on_tree_click(self, event):
        # Déterminer si on a cliqué dans la colonne "actions"
        region = self.tv.identify("region", event.x, event.y)
        if region != "cell":
            return

        row_id = self.tv.identify_row(event.y)
        col_id = self.tv.identify_column(event.x)  # ex: '#5'
        if not row_id or col_id != "#5":  # '#5' = 5e colonne = actions
            return

        # Où dans la cellule a-t-on cliqué ? (pour choisir l’action)
        bbox = self.tv.bbox(row_id, col_id)  # (x, y, width, height) relatif au widget
        if not bbox:
            return
        x_cell, y_cell, w_cell, h_cell = bbox
        rel_x = event.x - x_cell  # coordonnée x relative dans la cellule

        # On découpe la cellule en deux zones : gauche = Copier, droite = Supprimer
        # (simple et robuste, sans mesurer la longueur exacte du texte)
        if rel_x < w_cell / 2:
            self.copy_password_by_id(int(row_id))
        else:
            self.delete_entry_by_id(int(row_id))

    def copy_password_by_id(self, entry_id: int):
        uid, key = self.controller._current_user_id, self.controller._current_key
        with get_conn() as c:
            row = c.execute(
                "SELECT nonce, ciphertext FROM entries WHERE id=? AND user_id=?",
                (entry_id, uid)
            ).fetchone()
        if not row:
            messagebox.showerror("Erreur", "Entrée introuvable")
            return
        nonce, ct = row
        try:
            data = decrypt_json(key, nonce, ct)
        except Exception as e:
            messagebox.showerror("Erreur", f"Déchiffrement impossible: {e}")
            return

        pwd = data.get("password", "")
        self.clipboard_clear()
        self.clipboard_append(pwd)
        self.update()
        messagebox.showinfo("Copié", "Mot de passe copié dans le presse‑papiers")

    def delete_entry_by_id(self, entry_id: int):
        if not messagebox.askyesno("Confirmer", "Supprimer cette entrée ?"):
            return
        delete_entry(entry_id, self.controller._current_user_id)
        self.refresh()

# Déconnecte l'utilisateur et retourne à l'écran d'authentification.
    def logout(self):
        self.controller.clear_session()
        self.controller.show_frame("AuthScreen")

# Écran d'ajout : saisie des champs et accès au générateur.
class AddScreen(ttk.Frame):
    def __init__(self, parent, controller: App):
        super().__init__(parent)
        self.controller = controller

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(10, 6), padx=12)
        ttk.Label(header, text="Nouvelle entrée").pack(side="left")
        ttk.Button(header, text="Retour", command=lambda: controller.show_frame("VaultScreen")).pack(side="right")

        form = ttk.Frame(self)
        form.pack(fill="x", padx=24, pady=12)

        self.e_title = ttk.Entry(form, width=50)
        self.e_username = ttk.Entry(form, width=50)
        self.e_password = ttk.Entry(form, width=50, show="*")
        self.e_url = ttk.Entry(form, width=50)
        self.t_notes = tk.Text(form, width=50, height=6)

        self._row(form, 0, "Titre / Référence:", self.e_title)
        self._row(form, 1, "Identifiant (username):", self.e_username)

        # password row with generate button
        pw_row = ttk.Frame(form)
        pw_row.grid(row=2, column=1, sticky="w")
        self.e_password.grid_forget()  # we'll add inside row
        ttk.Label(form, text="Mot de passe:").grid(row=2, column=0, sticky="e", pady=6)
        self.e_password = ttk.Entry(pw_row, width=42, show="*")
        self.e_password.pack(side="left")
        ttk.Button(pw_row, text="Générer", command=self.open_generator).pack(side="left", padx=6)

        self._row(form, 3, "URL (optionnel):", self.e_url)

        ttk.Label(form, text="Notes:").grid(row=4, column=0, sticky="ne", pady=6)
        self.t_notes.grid(row=4, column=1, sticky="w")

        actions = ttk.Frame(self)
        actions.pack(fill="x", padx=24, pady=12)
        ttk.Button(actions, text="Enregistrer", command=self.save).pack(side="right")

    def _row(self, parent, r, label, widget):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="e", pady=6)
        widget.grid(row=r, column=1, sticky="w")

    def on_show(self):
        # clear fields
        for w in (self.e_title, self.e_username, self.e_password, self.e_url):
            w.delete(0, tk.END)
        self.t_notes.delete("1.0", tk.END)

    def open_generator(self):
        GeneratorPopup(self, on_pick=self._set_password)

    def _set_password(self, value: str):
        self.e_password.delete(0, tk.END)
        self.e_password.insert(0, value)

    def save(self):
        uid, key = self.controller._current_user_id, self.controller._current_key
        if not uid or not key:
            messagebox.showerror("Session", "Veuillez vous reconnecter")
            self.controller.show_frame("AuthScreen")
            return
        data = {
            "title": self.e_title.get().strip(),
            "username": self.e_username.get().strip(),
            "password": self.e_password.get(),
            "url": self.e_url.get().strip(),
            "notes": self.t_notes.get("1.0", tk.END).strip(),
        }
        if not data["title"] or not data["username"] or not data["password"]:
            messagebox.showwarning("Champs requis", "Titre, Identifiant et Mot de passe sont obligatoires")
            return
        try:
            create_entry(uid, key, data)
            messagebox.showinfo("OK", "Entrée enregistrée")
            self.controller.show_frame("VaultScreen")
        except Exception as e:
            messagebox.showerror("Erreur", str(e))


# Pop-up de génération : choisit longueur/types et propose un mot de passe.
class GeneratorPopup(tk.Toplevel):
    def __init__(self, parent, on_pick):
        super().__init__(parent)
        self.title("Générateur")
        self.resizable(False, False)
        self.on_pick = on_pick

        body = ttk.Frame(self)
        body.pack(padx=12, pady=12)

        self.var_len = tk.IntVar(value=16)
        self.v_lower = tk.BooleanVar(value=True)
        self.v_upper = tk.BooleanVar(value=True)
        self.v_digits = tk.BooleanVar(value=True)
        self.v_symbols = tk.BooleanVar(value=False)

        self._row(body, 0, "Longueur:", ttk.Spinbox(body, from_=6, to=64, textvariable=self.var_len, width=6))
        self._row(body, 1, "Minuscules a-z:", ttk.Checkbutton(body, variable=self.v_lower))
        self._row(body, 2, "Majuscules A-Z:", ttk.Checkbutton(body, variable=self.v_upper))
        self._row(body, 3, "Chiffres 0-9:", ttk.Checkbutton(body, variable=self.v_digits))
        self._row(body, 4, "Symboles:", ttk.Checkbutton(body, variable=self.v_symbols))

        self.e_preview = ttk.Entry(body, width=32)
        self.e_preview.grid(row=5, column=1, sticky="w", pady=(8, 0))

        btns = ttk.Frame(self)
        btns.pack(pady=8)
        ttk.Button(btns, text="Générer", command=self.do_generate).pack(side="left", padx=6)
        ttk.Button(btns, text="Utiliser", command=self.use_value).pack(side="left", padx=6)

        self.do_generate()

    def _row(self, parent, r, label, widget):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="e", pady=4)
        widget.grid(row=r, column=1, sticky="w")

    def do_generate(self):
        val = generate_password(
            length=self.var_len.get(),
            lower=self.v_lower.get(),
            upper=self.v_upper.get(),
            digits=self.v_digits.get(),
            symbols=self.v_symbols.get(),
        )
        self.e_preview.delete(0, tk.END)
        self.e_preview.insert(0, val)

    def use_value(self):
        self.on_pick(self.e_preview.get())
        self.destroy()



# --- Lancement de l'application ---
# Tegra Taboukoulou — L3 Infotech ISP Gombe — Prof. Roussien Kimbi Koulou
if __name__ == "__main__":
    init_db()
    app = App()
    app.mainloop()