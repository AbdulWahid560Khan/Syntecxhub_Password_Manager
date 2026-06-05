import os
import json
import base64
import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

# ─────────────────────────────────────
# FILE NAMES
# ─────────────────────────────────────
VAULT_FILE = "vault.enc"
SALT_FILE  = "salt.key"

# ─────────────────────────────────────
# GENERATE KEY FROM MASTER PASSWORD
# ─────────────────────────────────────
def generate_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = base64.urlsafe_b64encode(
        kdf.derive(master_password.encode())
    )
    return key

# ─────────────────────────────────────
# LOAD OR CREATE SALT
# ─────────────────────────────────────
def load_salt():
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    else:
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        return salt

# ─────────────────────────────────────
# LOAD VAULT (DECRYPT)
# ─────────────────────────────────────
def load_vault(fernet):
    if not os.path.exists(VAULT_FILE):
        return {}
    try:
        with open(VAULT_FILE, "rb") as f:
            encrypted = f.read()
        decrypted = fernet.decrypt(encrypted)
        return json.loads(decrypted.decode())
    except Exception:
        print("❌ Wrong master password!")
        exit()

# ─────────────────────────────────────
# SAVE VAULT (ENCRYPT)
# ─────────────────────────────────────
def save_vault(fernet, vault):
    data = json.dumps(vault).encode()
    encrypted = fernet.encrypt(data)
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted)

# ─────────────────────────────────────
# ADD PASSWORD
# ─────────────────────────────────────
def add_password(fernet, vault):
    site     = input("🌐 Enter website/app name : ").strip()
    username = input("👤 Enter username/email   : ").strip()
    password = getpass.getpass("🔑 Enter password         : ")

    vault[site] = {
        "username": username,
        "password": password
    }
    save_vault(fernet, vault)
    print(f"✅ Password for '{site}' saved successfully!")

# ─────────────────────────────────────
# RETRIEVE PASSWORD
# ─────────────────────────────────────
def retrieve_password(vault):
    site = input("🌐 Enter website/app name to retrieve: ").strip()
    if site in vault:
        print(f"\n✅ Found '{site}':")
        print(f"   👤 Username : {vault[site]['username']}")
        print(f"   🔑 Password : {vault[site]['password']}")
    else:
        print(f"❌ No entry found for '{site}'")

# ─────────────────────────────────────
# DELETE PASSWORD
# ─────────────────────────────────────
def delete_password(fernet, vault):
    site = input("🌐 Enter website/app name to delete: ").strip()
    if site in vault:
        del vault[site]
        save_vault(fernet, vault)
        print(f"✅ '{site}' deleted successfully!")
    else:
        print(f"❌ No entry found for '{site}'")

# ─────────────────────────────────────
# SEARCH PASSWORD
# ─────────────────────────────────────
def search_password(vault):
    keyword = input("🔍 Enter search keyword: ").strip().lower()
    matches = [s for s in vault if keyword in s.lower()]

    if matches:
        print(f"\n✅ Found {len(matches)} result(s):")
        for site in matches:
            print(f"   🌐 {site}")
            print(f"      👤 {vault[site]['username']}")
    else:
        print("❌ No matches found!")

# ─────────────────────────────────────
# LIST ALL PASSWORDS
# ─────────────────────────────────────
def list_all(vault):
    if not vault:
        print("❌ Vault is empty!")
        return
    print(f"\n📋 All saved entries ({len(vault)} total):\n")
    for i, site in enumerate(vault, 1):
        print(f"  {i}. 🌐 {site}")
        print(f"       👤 {vault[site]['username']}")

# ─────────────────────────────────────
# MAIN PROGRAM
# ─────────────────────────────────────
def main():
    print("=" * 45)
    print("    🔐 PASSWORD MANAGER - SyntecxHub")
    print("=" * 45)

    salt   = load_salt()
    master = getpass.getpass("\n🔑 Enter Master Password: ")
    key    = generate_key(master, salt)
    fernet = Fernet(key)
    vault  = load_vault(fernet)

    print("✅ Vault unlocked successfully!\n")

    while True:
        print("\n" + "─" * 45)
        print("  What do you want to do?")
        print("─" * 45)
        print("  1 → ➕ Add new password")
        print("  2 → 🔍 Retrieve password")
        print("  3 → 🗑️  Delete password")
        print("  4 → 🔎 Search passwords")
        print("  5 → 📋 List all entries")
        print("  6 → 🚪 Exit")
        print("─" * 45)

        choice = input("\nEnter choice (1-6): ").strip()

        if choice == "1":
            add_password(fernet, vault)
        elif choice == "2":
            retrieve_password(vault)
        elif choice == "3":
            delete_password(fernet, vault)
        elif choice == "4":
            search_password(vault)
        elif choice == "5":
            list_all(vault)
        elif choice == "6":
            print("\n👋 Goodbye! Stay secure!")
            break
        else:
            print("❌ Invalid choice! Try again.")

if __name__ == "__main__":
    main()