# personal_diary_fixed.py
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
from datetime import datetime, timedelta
import json
import os
import hashlib
import base64
import threading
import time

# Try to import cryptography (Fernet). Use fallback if not available.
USE_FERNET = False
try:
    from cryptography.fernet import Fernet
    USE_FERNET = True
except Exception:
    USE_FERNET = False

APP_FILE = "diary.dat"  # encrypted diary storage
META_FILE = "diary_meta.json"  # stores password hash and salt (not the diary content)
AUTOLOCK_SECONDS = 300  # auto-lock after 5 minutes idle (300 seconds)


# -------------------------
# Encryption helpers
# -------------------------
def derive_key_from_password(password: str, salt: bytes = None):
    """
    Derive a 32-byte key from password using PBKDF2-HMAC-SHA256.
    Returns (key_bytes, salt) where key_bytes is 32 bytes.
    """
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=32)
    return key, salt


def fernet_key_from_password(password: str, salt: bytes):
    """
    Convert derived key to a Fernet-compatible base64 key
    (Fernet requires 32 url-safe base64-encoded bytes).
    """
    key_bytes, _ = derive_key_from_password(password, salt)
    return base64.urlsafe_b64encode(key_bytes)


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """Simple XOR cipher (fallback). Not cryptographically strong."""
    out = bytearray()
    if len(key) == 0:
        key = b"\x00"
    for i, b in enumerate(data):
        out.append(b ^ key[i % len(key)])
    return bytes(out)


def encrypt_data(payload: bytes, password: str):
    """
    Encrypt payload bytes with password.
    If cryptography available -> use Fernet with salt-storage.
    Else -> use XOR with key derived from password (insecure fallback).
    Returns bytes to be written to file.
    """
    if USE_FERNET:
        # create salt and fernet key
        _, salt = derive_key_from_password(password)
        fkey = fernet_key_from_password(password, salt)
        f = Fernet(fkey)
        token = f.encrypt(payload)
        # store salt + token (salt 16 bytes prefix)
        return b"FERNETV1" + salt + token
    else:
        # fallback
        key, salt = derive_key_from_password(password)
        encrypted = xor_encrypt(payload, key)
        return b"XORV1" + salt + encrypted


def decrypt_data(blob: bytes, password: str):
    """
    Reverse of encrypt_data. Raises Exception on bad password or format.
    """
    if blob.startswith(b"FERNETV1"):
        if not USE_FERNET:
            raise RuntimeError("Encrypted with Fernet but cryptography is not installed.")
        salt = blob[8:8+16]
        token = blob[8+16:]
        fkey = fernet_key_from_password(password, salt)
        f = Fernet(fkey)
        data = f.decrypt(token)
        return data
    elif blob.startswith(b"XORV1"):
        salt = blob[5:5+16]
        encrypted = blob[5+16:]
        key, _ = derive_key_from_password(password, salt)
        data = xor_encrypt(encrypted, key)
        return data
    else:
        raise ValueError("Unknown diary file format")


# -------------------------
# Storage helpers
# -------------------------
def load_meta():
    """Load metadata (password hash and salt). If missing, return None."""
    if not os.path.exists(META_FILE):
        return None
    try:
        with open(META_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def save_meta(meta: dict):
    with open(META_FILE, "w", encoding="utf-8") as f:
        json.dump(meta, f)


def diary_exists():
    return os.path.exists(APP_FILE)


def save_diary_object(obj: dict, password: str):
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    blob = encrypt_data(payload, password)
    with open(APP_FILE, "wb") as f:
        f.write(blob)


def load_diary_object(password: str):
    if not os.path.exists(APP_FILE):
        return {"entries": []}
    with open(APP_FILE, "rb") as f:
        blob = f.read()
    data = decrypt_data(blob, password)
    obj = json.loads(data.decode("utf-8"))
    return obj


# -------------------------
# Diary data model helpers
# -------------------------
def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def make_entry(title: str, body: str, created_at: str = None):
    return {
        "id": hashlib.sha1(f"{title}{now_iso()}{os.urandom(6)}".encode()).hexdigest()[:12],
        "title": title,
        "body": body,
        "created_at": created_at or now_iso(),
        "modified_at": now_iso()
    }


# -------------------------
# GUI
# -------------------------
class LockScreen(tk.Toplevel):
    def __init__(self, master, on_unlock):
        super().__init__(master)
        self.on_unlock = on_unlock
        self.transient(master)
        self.title("Unlock Diary")
        self.geometry("360x160")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", lambda: None)
        self.attributes("-topmost", True)
        self.create_widgets()
        self.center()
        # Make modal so returning to main window is blocked until unlocked
        try:
            self.grab_set()
        except Exception:
            pass
        self.password_entry.focus_set()

    def create_widgets(self):
        frm = ttk.Frame(self, padding=12)
        frm.pack(expand=True, fill="both")
        ttk.Label(frm, text="Diary Locked", font=("Helvetica", 14, "bold")).pack(pady=(0,8))
        ttk.Label(frm, text="Enter your password to unlock:").pack()
        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(frm, textvariable=self.password_var, show="*")
        self.password_entry.pack(pady=6)
        btns = ttk.Frame(frm)
        btns.pack(pady=6)
        ttk.Button(btns, text="Unlock", command=self.try_unlock).pack(side="left", padx=6)
        ttk.Button(btns, text="Exit", command=self.exit_app).pack(side="left", padx=6)

    def center(self):
        # center this window over its master
        self.update_idletasks()
        master = self.master
        try:
            mw = master.winfo_width()
            mh = master.winfo_height()
            mx = master.winfo_rootx()
            my = master.winfo_rooty()
        except Exception:
            # fallback: center on screen
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            w = self.winfo_width()
            h = self.winfo_height()
            x = (sw // 2) - (w // 2)
            y = (sh // 2) - (h // 2)
            self.geometry(f"+{x}+{y}")
            return
        w = self.winfo_width()
        h = self.winfo_height()
        x = mx + (mw // 2) - (w // 2)
        y = my + (mh // 2) - (h // 2)
        self.geometry(f"+{x}+{y}")

    def try_unlock(self):
        pw = self.password_var.get()
        if not pw:
            messagebox.showwarning("Password", "Enter password to unlock.")
            return
        try:
            self.on_unlock(pw)
            try:
                self.grab_release()
            except Exception:
                pass
            self.destroy()
        except Exception as e:
            messagebox.showerror("Unlock failed", str(e))

    def exit_app(self):
        self.master.destroy()


class DiaryApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Personal Diary")
        self.geometry("980x640")
        self.minsize(840, 520)
        self.protocol("WM_DELETE_WINDOW", self.safe_exit)
        self.style = ttk.Style(self)
        self.set_theme()
        self.password = None
        self.diary = {"entries": []}
        self.last_activity = datetime.now()
        self.locked = True
        self.auto_lock_seconds = AUTOLOCK_SECONDS
        self.create_menu()
        self.create_widgets()
        # On first run: check meta. If none, ask to create password.
        meta = load_meta()
        if meta is None:
            self.first_time_setup()
        else:
            # open lock screen to ask password
            self.lock()
            self.wait_for_unlock()
        # Start inactivity watcher
        self.after(2000, self.idle_check)

    def set_theme(self):
        # Unique modern style: dark blue header, soft card panels
        self.configure(bg="#f3f6fb")
        self.style.theme_use("default")
        self.style.configure("TFrame", background="#f3f6fb")
        self.style.configure("Card.TFrame", background="#ffffff", relief="flat")
        self.style.configure("TLabel", background="#f3f6fb")
        self.style.configure("Header.TLabel", font=("Helvetica", 16, "bold"), background="#2b4b84", foreground="white")
        self.style.configure("Title.TLabel", font=("Helvetica", 11, "bold"))
        self.style.configure("TButton", padding=6)
        self.style.configure("TEntry", padding=4)

    def create_menu(self):
        menubar = tk.Menu(self)
        filem = tk.Menu(menubar, tearoff=0)
        filem.add_command(label="Export Backup (encrypted)", command=self.export_backup)
        filem.add_command(label="Import Backup (encrypted)", command=self.import_backup)
        filem.add_separator()
        filem.add_command(label="Change Password", command=self.change_password)
        filem.add_separator()
        filem.add_command(label="Exit", command=self.safe_exit)
        menubar.add_cascade(label="File", menu=filem)

        helpm = tk.Menu(menubar, tearoff=0)
        helpm.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=helpm)
        self.config(menu=menubar)

    def create_widgets(self):
        # Header
        header = ttk.Frame(self, padding=8, style="Card.TFrame")
        header.place(x=8, y=8, width=964, height=72)
        ttk.Label(header, text="Personal Diary", style="Header.TLabel", anchor="w").place(x=8, y=6, width=640, height=48)
        # small info
        self.lock_status = ttk.Label(header, text="Locked", anchor="e", font=("Helvetica", 10, "italic"))
        self.lock_status.place(x=660, y=18, width=280, height=28)

        # Left column: list, search, filters
        left = ttk.Frame(self, padding=8, style="Card.TFrame")
        left.place(x=8, y=88, width=360, height=544)
        ttk.Label(left, text="Entries", style="Title.TLabel").pack(anchor="w")
        # search
        sfrm = ttk.Frame(left)
        sfrm.pack(fill="x", pady=(6,4))
        self.search_var = tk.StringVar()
        ttk.Entry(sfrm, textvariable=self.search_var).pack(side="left", fill="x", expand=True)
        ttk.Button(sfrm, text="Search", command=self.on_search).pack(side="left", padx=6)
        ttk.Button(sfrm, text="Clear", command=self.on_clear_search).pack(side="left")

        # date filter
        df = ttk.Frame(left)
        df.pack(fill="x", pady=(6,4))
        ttk.Label(df, text="Date (YYYY-MM-DD):").pack(side="left")
        self.date_filter_var = tk.StringVar()
        ttk.Entry(df, textvariable=self.date_filter_var, width=12).pack(side="left", padx=6)
        ttk.Button(df, text="Apply", command=self.on_search).pack(side="left")

        # listbox
        self.entry_list = tk.Listbox(left, height=20)
        self.entry_list.pack(fill="both", expand=True, pady=(6,4))
        self.entry_list.bind("<<ListboxSelect>>", lambda e: self.show_selected_entry())

        # left buttons
        lbtns = ttk.Frame(left)
        lbtns.pack(fill="x")
        ttk.Button(lbtns, text="New Entry", command=self.new_entry_dialog).pack(side="left", padx=6, pady=6)
        ttk.Button(lbtns, text="Delete", command=self.delete_selected_entry).pack(side="left", padx=6)
        ttk.Button(lbtns, text="Lock", command=self.lock).pack(side="right", padx=6)

        # Right column: entry view / editor
        right = ttk.Frame(self, padding=8, style="Card.TFrame")
        right.place(x=380, y=88, width=592, height=544)
        ttk.Label(right, text="Entry", style="Title.TLabel").pack(anchor="w")
        # title
        ttk.Label(right, text="Title:").pack(anchor="w", pady=(6,0))
        self.title_var = tk.StringVar()
        ttk.Entry(right, textvariable=self.title_var, width=60).pack(fill="x", pady=(0,6))
        # date label
        self.created_label = ttk.Label(right, text="Created: -")
        self.created_label.pack(anchor="w")
        # body
        ttk.Label(right, text="Write your thoughts:").pack(anchor="w", pady=(6,0))
        self.body_text = tk.Text(right, height=20, wrap="word")
        self.body_text.pack(fill="both", expand=True, pady=(0,6))
        # bottom buttons
        btm = ttk.Frame(right)
        btm.pack(fill="x")
        ttk.Button(btm, text="Save", command=self.save_current_entry).pack(side="left", padx=6)
        ttk.Button(btm, text="Save As New", command=self.save_as_new_entry).pack(side="left", padx=6)
        ttk.Button(btm, text="Export Plain Text", command=self.export_plain_text).pack(side="left", padx=6)
        ttk.Button(btm, text="Clear", command=self.clear_editor).pack(side="right", padx=6)

        # status bar
        self.status_var = tk.StringVar(value="Welcome")
        status = ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w")
        status.place(x=8, y=636, width=964, height=24)

        # Track activities to auto-lock
        self.bind_all("<Any-KeyPress>", self.touch)
        self.bind_all("<Any-Button>", self.touch)
        self.bind("<Unmap>", lambda e: self.lock())  # minimize -> lock

    # -------------------------
    # App lifecycle & auth
    # -------------------------
    def first_time_setup(self):
        messagebox.showinfo("Welcome", "Welcome! Let's create a password for your diary.")
        while True:
            pw = simpledialog.askstring("Create Password", "Enter a strong password:", show="*")
            if pw is None:
                self.destroy()
                return
            pw2 = simpledialog.askstring("Confirm Password", "Confirm password:", show="*")
            if pw2 is None:
                self.destroy()
                return
            if pw != pw2:
                messagebox.showwarning("Mismatch", "Passwords do not match. Try again.")
                continue
            # save meta: password hash (salted)
            key, salt = derive_key_from_password(pw)
            # store salt+hash (we'll store salted hash as base64)
            pwd_hash = base64.b64encode(hashlib.sha256(key).digest()).decode("utf-8")
            meta = {"pwd_hash": pwd_hash, "salt": base64.b64encode(salt).decode("utf-8"), "encrypted_with": "FERNET" if USE_FERNET else "XOR"}
            save_meta(meta)
            # initialize empty diary and save encrypted
            self.password = pw
            save_diary_object({"entries": []}, pw)
            messagebox.showinfo("Done", "Password created and diary initialized.")
            self.unlock_in_app(pw)
            return

    def wait_for_unlock(self):
        # show LockScreen
        LockScreen(self, self.unlock_in_app)

    def unlock_in_app(self, pw):
        # verify meta
        meta = load_meta()
        if meta is None:
            raise RuntimeError("No meta found.")
        # derive key and compare
        try:
            salt = base64.b64decode(meta["salt"])
            key, _ = derive_key_from_password(pw, salt)
            check_hash = base64.b64encode(hashlib.sha256(key).digest()).decode("utf-8")
            if check_hash != meta["pwd_hash"]:
                raise ValueError("Incorrect password")
        except Exception:
            raise ValueError("Incorrect password")
        # good -> try to load diary object
        try:
            obj = load_diary_object(pw)
        except Exception as e:
            raise RuntimeError("Failed to decrypt diary. " + str(e))
        self.password = pw
        self.diary = obj
        self.locked = False
        self.set_status("Unlocked")
        self.lock_status.configure(text="Unlocked")
        self.refresh_list()
        self.last_activity = datetime.now()

    def lock(self):
        if not getattr(self, "locked", True):
            self.set_status("Locked")
            self.locked = True
            self.lock_status.configure(text="Locked")
            # clear sensitive on-screen content
            self.clear_editor()
        # show lockscreen
        self.wait_for_unlock()

    def change_password(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock before changing password.")
            return
        pw_old = simpledialog.askstring("Current password", "Enter current password:", show="*")
        if pw_old is None:
            return
        # verify
        meta = load_meta()
        if meta is None:
            messagebox.showerror("Error", "Meta missing.")
            return
        salt = base64.b64decode(meta["salt"])
        key, _ = derive_key_from_password(pw_old, salt)
        if base64.b64encode(hashlib.sha256(key).digest()).decode("utf-8") != meta["pwd_hash"]:
            messagebox.showerror("Invalid", "Current password is incorrect.")
            return
        # get new password
        pw_new = simpledialog.askstring("New password", "Enter new password:", show="*")
        if not pw_new:
            return
        pw_new2 = simpledialog.askstring("Confirm new", "Confirm new password:", show="*")
        if pw_new != pw_new2:
            messagebox.showwarning("Mismatch", "New passwords do not match.")
            return
        # re-encrypt diary with new password and save meta
        try:
            # save diary with new password
            save_diary_object(self.diary, pw_new)
            # update meta
            key_new, salt_new = derive_key_from_password(pw_new)
            pwd_hash = base64.b64encode(hashlib.sha256(key_new).digest()).decode("utf-8")
            meta_new = {"pwd_hash": pwd_hash, "salt": base64.b64encode(salt_new).decode("utf-8"), "encrypted_with": "FERNET" if USE_FERNET else "XOR"}
            save_meta(meta_new)
            self.password = pw_new
            self.set_status("Password changed")
            messagebox.showinfo("Done", "Password changed successfully.")
        except Exception as e:
            messagebox.showerror("Error", "Failed to change password: " + str(e))

    def safe_exit(self):
        # save if unlocked
        if not self.locked and self.password:
            try:
                save_diary_object(self.diary, self.password)
            except Exception:
                pass
        self.destroy()

    # -------------------------
    # UI actions
    # -------------------------
    def new_entry_dialog(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        dlg = simpledialog.askstring("New Entry", "Title (leave blank for 'Untitled'):")
        if dlg is None:
            return
        title = dlg.strip() or "Untitled"
        self.title_var.set(title)
        self.body_text.delete("1.0", tk.END)
        # create new entry in memory but not yet saved
        self.current_entry_id = None
        self.created_label.configure(text="Created: (not saved)")
        self.set_status("Editing new entry")

    def save_current_entry(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        title = self.title_var.get().strip() or "Untitled"
        body = self.body_text.get("1.0", tk.END).rstrip()
        if not body.strip():
            if not messagebox.askyesno("Empty", "Body is empty. Save anyway?"):
                return
        # update existing or create new
        if getattr(self, "current_entry_id", None):
            eid = self.current_entry_id
            for e in self.diary["entries"]:
                if e["id"] == eid:
                    e["title"] = title
                    e["body"] = body
                    e["modified_at"] = now_iso()
                    break
            self.set_status("Entry updated")
        else:
            e = make_entry(title, body)
            self.diary["entries"].insert(0, e)
            self.current_entry_id = e["id"]
            self.set_status("New entry saved")
        # persist
        try:
            save_diary_object(self.diary, self.password)
        except Exception:
            self.set_status("Failed to save diary to disk")
        self.refresh_list()
        self.last_activity = datetime.now()

    def save_as_new_entry(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        title = self.title_var.get().strip() or "Untitled"
        body = self.body_text.get("1.0", tk.END).rstrip()
        e = make_entry(title, body)
        self.diary["entries"].insert(0, e)
        self.current_entry_id = e["id"]
        try:
            save_diary_object(self.diary, self.password)
        except Exception:
            self.set_status("Failed to save diary to disk")
        self.refresh_list()
        self.set_status("Saved as new entry")

    def delete_selected_entry(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        sel = self.entry_list.curselection()
        if not sel:
            messagebox.showinfo("Select", "Select an entry to delete.")
            return
        idx = sel[0]
        item = self.entry_list.get(idx)
        parts = item.split(" | ")
        if len(parts) < 2:
            messagebox.showerror("Error", "Selected item malformed.")
            return
        eid = parts[1]  # correct id extraction
        # find and remove
        for i, e in enumerate(self.diary["entries"]):
            if e["id"] == eid:
                if not messagebox.askyesno("Delete", f"Delete entry '{e['title']}'?"):
                    return
                self.diary["entries"].pop(i)
                break
        try:
            save_diary_object(self.diary, self.password)
        except Exception:
            pass
        self.refresh_list()
        self.clear_editor()
        self.set_status("Entry deleted")

    def clear_editor(self):
        self.title_var.set("")
        self.body_text.delete("1.0", tk.END)
        self.current_entry_id = None
        self.created_label.configure(text="Created: -")

    def refresh_list(self):
        # rebuild listbox using current diary entries; show date + id in hidden way
        self.entry_list.delete(0, tk.END)
        for e in self.diary["entries"]:
            created = e.get("created_at", "")[:10]
            title = e.get("title", "Untitled")
            display = f"{created} | {e['id']} | {title}"
            self.entry_list.insert(tk.END, display)

    def show_selected_entry(self):
        if self.locked:
            return
        sel = self.entry_list.curselection()
        if not sel:
            return
        item = self.entry_list.get(sel[0])
        # parse id
        try:
            parts = item.split(" | ")
            eid = parts[1]
        except Exception:
            return
        entry = next((x for x in self.diary["entries"] if x["id"] == eid), None)
        if not entry:
            return
        self.title_var.set(entry.get("title", ""))
        self.body_text.delete("1.0", tk.END)
        self.body_text.insert("1.0", entry.get("body", ""))
        self.current_entry_id = eid
        created = entry.get("created_at", "")
        modified = entry.get("modified_at", "")
        self.created_label.configure(text=f"Created: {created}   Modified: {modified}")
        self.set_status("Entry loaded")
        self.last_activity = datetime.now()

    def on_search(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        q = self.search_var.get().strip().lower()
        datef = self.date_filter_var.get().strip()
        results = []
        for e in self.diary["entries"]:
            if datef and not e.get("created_at", "").startswith(datef):
                continue
            if q:
                if q in (e.get("title","").lower() + " " + e.get("body","").lower()):
                    results.append(e)
            else:
                results.append(e)
        # show results
        self.entry_list.delete(0, tk.END)
        for e in results:
            display = f"{e.get('created_at','')[:10]} | {e['id']} | {e.get('title','')}"
            self.entry_list.insert(tk.END, display)
        self.set_status(f"{len(results)} result(s)")
        self.last_activity = datetime.now()

    def on_clear_search(self):
        self.search_var.set("")
        self.date_filter_var.set("")
        self.refresh_list()
        self.set_status("Cleared search")

    def export_plain_text(self):
        if self.locked:
            messagebox.showinfo("Locked", "Unlock diary first.")
            return
        sel = self.entry_list.curselection()
        if not sel:
            messagebox.showinfo("Select", "Select an entry to export.")
            return
        item = self.entry_list.get(sel[0])
        eid = item.split(" | ")[1]
        entry = next((x for x in self.diary["entries"] if x["id"] == eid), None)
        if not entry:
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text file", "*.txt")], initialfile=f"{entry['title']}.txt")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"Title: {entry['title']}\nCreated: {entry['created_at']}\n\n")
                f.write(entry['body'])
            messagebox.showinfo("Exported", f"Exported to {path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def export_backup(self):
        if not os.path.exists(APP_FILE):
            messagebox.showinfo("No data", "No diary file exists to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".dat", filetypes=[("Diary backup", "*.dat")], initialfile="diary_backup.dat")
        if not path:
            return
        try:
            with open(APP_FILE, "rb") as src, open(path, "wb") as dst:
                dst.write(src.read())
            messagebox.showinfo("Exported", f"Backup exported to {path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def import_backup(self):
        path = filedialog.askopenfilename(filetypes=[("Diary backup", "*.dat"), ("All files","*.*")])
        if not path:
            return
        if not messagebox.askyesno("Import", "Importing will overwrite current diary file. Continue?"):
            return
        try:
            with open(path, "rb") as src, open(APP_FILE, "wb") as dst:
                dst.write(src.read())
            messagebox.showinfo("Imported", "Backup imported. You will be asked to unlock.")
            # force re-unlock
            self.lock()
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def show_about(self):
        text = "Personal Diary - password protected.\n"
        text += "Encryption: " + ("Fernet (cryptography)" if USE_FERNET else "XOR fallback (install cryptography for better security)") + "\n"
        text += "Made with Python & Tkinter"
        messagebox.showinfo("About", text)

    def set_status(self, text):
        self.status_var.set(text)

    # -------------------------
    # Idle / autolock
    # -------------------------
    def touch(self, event=None):
        self.last_activity = datetime.now()

    def idle_check(self):
        if not self.locked:
            delta = datetime.now() - self.last_activity
            if delta.total_seconds() > self.auto_lock_seconds:
                self.lock()
        self.after(2000, self.idle_check)


if __name__ == "__main__":
    # start app
    if not USE_FERNET:
        # warn user that cryptography not installed
        root_warn = tk.Tk()
        root_warn.withdraw()
        messagebox.showinfo("Notice", "Cryptography (optional) is not installed. The app will use a fallback XOR cipher which is functional but NOT cryptographically strong.\n\nInstall 'cryptography' for robust encryption: pip install cryptography")
        root_warn.destroy()
    app = DiaryApp()
    app.mainloop()
