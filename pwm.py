#!/usr/bin/env python3
"""
pwm.py - A secure CLI password manager.

Encrypts passwords with Fernet (symmetric encryption) and protects
the vault with a master password hashed via hashlib.scrypt.

Usage:
    pwm.py --help
    pwm.py init                         Set up master password
    pwm.py add                          Add a new password entry (interactive)
    pwm.py add --service GitHub --username user --password abc123 --url https://github.com --notes "Work account"
    pwm.py get <service>                Retrieve a password by service name
    pwm.py list                         List all stored services
    pwm.py update <service>             Update an entry (interactive)
    pwm.py delete <service>             Delete an entry
    pwm.py search <query>               Search services by name
    pwm.py generate [--length 20] [--no-upper] [--no-digits] [--no-special] [--count 5]
    pwm.py export <output.csv>          Export all passwords as decrypted CSV
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import secrets
import string
import sys
from getpass import getpass

try:
    from cryptography.fernet import Fernet
except ImportError:
    sys.exit(
        "Missing required library 'cryptography'. Install with:\n"
        "    pip install cryptography"
    )


VAULT_PATH = os.path.join(os.path.expanduser("~"), ".pwm_vault")
SALT_PATH = VAULT_PATH + ".salt"
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def _ensure_vault_dir():
    """Create parent directory for vault file if it doesn't exist."""
    os.makedirs(os.path.dirname(VAULT_PATH) or ".", exist_ok=True)


def _load_vault() -> dict:
    """Load the encrypted vault file and return the decrypted dictionary.

    Returns:
        dict: The vault contents keyed by service name, or an empty dict.
    """
    if not os.path.exists(VAULT_PATH):
        return {}
    key = _derive_key()
    fernet = Fernet(key)
    try:
        with open(VAULT_PATH, "rb") as f:
            encrypted_data = f.read()
        decrypted_data = fernet.decrypt(encrypted_data)
        return json.loads(decrypted_data.decode("utf-8"))
    except Exception as exc:
        sys.exit(f"Error: Failed to decrypt vault — {exc}")


def _save_vault(vault: dict) -> None:
    """Encrypt *vault* with the master key and write to disk."""
    key = _derive_key()
    fernet = Fernet(key)
    raw = json.dumps(vault, indent=2, ensure_ascii=False).encode("utf-8")
    encrypted_data = fernet.encrypt(raw)
    _ensure_vault_dir()
    with open(VAULT_PATH, "wb") as f:
        f.write(encrypted_data)


# ---------------------------------------------------------------------------
# Master password / key derivation
# ---------------------------------------------------------------------------

def _get_salt() -> bytes:
    """Return the stored salt, or create one if it does not exist."""
    if os.path.exists(SALT_PATH):
        with open(SALT_PATH, "rb") as f:
            return f.read()
    salt = os.urandom(16)
    _ensure_vault_dir()
    with open(SALT_PATH, "wb") as f:
        f.write(salt)
    return salt


def _derive_key(password: str | None = None) -> bytes:
    """Derive a 32-byte Fernet key from the master password via scrypt.

    The key is base64-encoded since ``Fernet`` requires that format.
    """
    if password is None:
        password = _get_master_password()
    salt = _get_salt()
    raw_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return base64.urlsafe_b64encode(raw_key)


def _get_master_password(confirm: bool = False) -> str:
    """Prompt the user for the master password.

    If the environment variable ``PWM_MASTER_PASSWORD`` is set it will be
    used directly without prompting (useful for scripting / testing).

    Args:
        confirm: If True, prompt twice and verify they match.

    Returns:
        The master password string.
    """
    env_pw = os.environ.get("PWM_MASTER_PASSWORD")
    if env_pw is not None:
        return env_pw
    pw = getpass("Master password: ")
    if confirm:
        pw2 = getpass("Confirm master password: ")
        if pw != pw2:
            sys.exit("Error: Passwords do not match.")
    return pw


def _vault_exists() -> bool:
    """Return True if the vault file exists on disk."""
    return os.path.exists(VAULT_PATH)


# ---------------------------------------------------------------------------
# Init command
# ---------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> None:
    """Set up the master password and create an empty vault.

    Args:
        args: Parsed command-line arguments (unused).
    """
    if _vault_exists():
        print("Vault already exists. Re-initialising will overwrite it.")
        confirm = input("Are you sure? (y/N): ").strip().lower()
        if confirm != "y":
            print("Aborted.")
            return
    pw = _get_master_password(confirm=True)
    # Force salt re-generation on re-init
    salt_path = SALT_PATH
    if os.path.exists(salt_path):
        os.remove(salt_path)
    _get_salt()  # creates fresh salt
    # Derive key to validate it works, then save an empty vault
    key = _derive_key(pw)
    fernet = Fernet(key)
    raw = b"{}"
    encrypted = fernet.encrypt(raw)
    _ensure_vault_dir()
    with open(VAULT_PATH, "wb") as f:
        f.write(encrypted)
    print("✓ Vault initialised successfully.")


# ---------------------------------------------------------------------------
# Add command
# ---------------------------------------------------------------------------

def cmd_add(args: argparse.Namespace) -> None:
    """Add a new password entry.

    Fields may be provided via CLI flags or prompted interactively.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()

    service = args.service or input("Service: ").strip()
    if not service:
        sys.exit("Error: Service name is required.")
    if service in vault:
        sys.exit(f"Error: Entry for '{service}' already exists.")

    username = args.username or input("Username: ").strip() or ""
    password = args.password or getpass("Password: ").strip() or ""
    url = args.url or input("URL: ").strip() or ""
    notes = args.notes or input("Notes: ").strip() or ""

    vault[service] = {
        "username": username,
        "password": password,
        "url": url,
        "notes": notes,
    }
    _save_vault(vault)
    print(f"✓ Added entry for '{service}'.")


# ---------------------------------------------------------------------------
# Get command
# ---------------------------------------------------------------------------

def cmd_get(args: argparse.Namespace) -> None:
    """Display the password entry for a given service.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    service = args.service
    entry = vault.get(service)
    if entry is None:
        sys.exit(f"Error: No entry found for '{service}'.")
    print(f"Service:   {service}")
    print(f"Username:  {entry['username']}")
    print(f"Password:  {entry['password']}")
    print(f"URL:       {entry['url']}")
    print(f"Notes:     {entry['notes']}")


# ---------------------------------------------------------------------------
# List command
# ---------------------------------------------------------------------------

def cmd_list(args: argparse.Namespace) -> None:
    """List all service names stored in the vault.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    if not vault:
        print("Vault is empty.")
        return
    print(f"{'Service':<25} {'Username':<25} {'URL'}")
    print("-" * 80)
    for service, entry in vault.items():
        print(f"{service:<25} {entry.get('username',''):<25} {entry.get('url','')}")


# ---------------------------------------------------------------------------
# Delete command
# ---------------------------------------------------------------------------

def cmd_delete(args: argparse.Namespace) -> None:
    """Delete a password entry by service name.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    service = args.service
    if service not in vault:
        sys.exit(f"Error: No entry found for '{service}'.")
    confirm = input(f"Delete entry for '{service}'? (y/N): ").strip().lower()
    if confirm != "y":
        print("Aborted.")
        return
    del vault[service]
    _save_vault(vault)
    print(f"✓ Deleted entry for '{service}'.")


# ---------------------------------------------------------------------------
# Update command
# ---------------------------------------------------------------------------

def cmd_update(args: argparse.Namespace) -> None:
    """Update an existing password entry.

    Prompts for each field; leave blank to keep the current value.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    service = args.service
    if service not in vault:
        sys.exit(f"Error: No entry found for '{service}'.")
    entry = vault[service]

    print(f"Updating '{service}' (leave blank to keep current value):")
    username = input(f"Username [{entry['username']}]: ").strip()
    if username:
        entry["username"] = username
    password = getpass(f"Password [{entry['password']}]: ").strip()
    if password:
        entry["password"] = password
    url = input(f"URL [{entry['url']}]: ").strip()
    if url:
        entry["url"] = url
    notes = input(f"Notes [{entry['notes']}]: ").strip()
    if notes:
        entry["notes"] = notes

    vault[service] = entry
    _save_vault(vault)
    print(f"✓ Updated entry for '{service}'.")


# ---------------------------------------------------------------------------
# Search command
# ---------------------------------------------------------------------------

def cmd_search(args: argparse.Namespace) -> None:
    """Search services by name (case-insensitive partial match).

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    query = args.query.lower()
    results = {k: v for k, v in vault.items() if query in k.lower()}
    if not results:
        print(f"No services matching '{args.query}'.")
        return
    print(f"{'Service':<25} {'Username':<25} {'URL'}")
    print("-" * 80)
    for service, entry in results.items():
        print(f"{service:<25} {entry.get('username',''):<25} {entry.get('url','')}")


# ---------------------------------------------------------------------------
# Generate command
# ---------------------------------------------------------------------------

def cmd_generate(args: argparse.Namespace) -> None:
    """Generate one or more random strong passwords and print them.

    Args:
        args: Parsed command-line arguments.
    """
    length = args.length
    chars = string.ascii_lowercase
    if not args.no_upper:
        chars += string.ascii_uppercase
    if not args.no_digits:
        chars += string.digits
    if not args.no_special:
        chars += string.punctuation

    if not chars:
        sys.exit("Error: At least one character set must be enabled.")

    for _ in range(args.count):
        password = "".join(secrets.choice(chars) for _ in range(length))
        print(password)


# ---------------------------------------------------------------------------
# Export command
# ---------------------------------------------------------------------------

def cmd_export(args: argparse.Namespace) -> None:
    """Export all entries to a decrypted CSV file.

    Args:
        args: Parsed command-line arguments.
    """
    vault = _load_vault()
    if not vault:
        print("Vault is empty — nothing to export.")
        return
    path = args.output
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["service", "username", "password", "url", "notes"])
        writer.writeheader()
        for service, entry in vault.items():
            writer.writerow({
                "service": service,
                "username": entry["username"],
                "password": entry["password"],
                "url": entry["url"],
                "notes": entry["notes"],
            })
    print(f"✓ Exported {len(vault)} entries to {path}")


# ---------------------------------------------------------------------------
# CLI argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser.

    Returns:
        Configured ``ArgumentParser`` instance.
    """
    parser = argparse.ArgumentParser(
        prog="pwm",
        description="A secure CLI password manager. Encrypts your vault with Fernet "
                    "and protects it with a scrypt-derived master password.",
        epilog="Report issues at: https://github.com/quisware/password-manager-cli",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialise a new vault (set master password)")
    p_init.set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="Add a new password entry")
    p_add.add_argument("--service", help="Service name")
    p_add.add_argument("--username", help="Username or email")
    p_add.add_argument("--password", help="Password (omit for prompt)")
    p_add.add_argument("--url", help="Associated URL")
    p_add.add_argument("--notes", help="Optional notes")
    p_add.set_defaults(func=cmd_add)

    p_get = sub.add_parser("get", help="Retrieve a password entry")
    p_get.add_argument("service", help="Service name")
    p_get.set_defaults(func=cmd_get)

    p_list = sub.add_parser("list", help="List all stored services")
    p_list.set_defaults(func=cmd_list)

    p_del = sub.add_parser("delete", help="Delete a password entry")
    p_del.add_argument("service", help="Service name")
    p_del.set_defaults(func=cmd_delete)

    p_upd = sub.add_parser("update", help="Update a password entry")
    p_upd.add_argument("service", help="Service name")
    p_upd.set_defaults(func=cmd_update)

    p_search = sub.add_parser("search", help="Search services by name")
    p_search.add_argument("query", help="Search query (partial, case-insensitive)")
    p_search.set_defaults(func=cmd_search)

    p_gen = sub.add_parser("generate", help="Generate random strong passwords")
    p_gen.add_argument("--length", type=int, default=20, help="Password length (default: 20)")
    p_gen.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    p_gen.add_argument("--no-digits", action="store_true", help="Exclude digits")
    p_gen.add_argument("--no-special", action="store_true", help="Exclude special characters")
    p_gen.add_argument("--count", type=int, default=1, help="Number of passwords (default: 1)")
    p_gen.set_defaults(func=cmd_generate)

    p_export = sub.add_parser("export", help="Export all entries to a decrypted CSV")
    p_export.add_argument("output", help="Output CSV file path")
    p_export.set_defaults(func=cmd_export)

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Entry point for the password manager."""
    parser = build_parser()
    args = parser.parse_args()

    # Most commands require an initialised vault except ``init``.
    if args.command != "init" and not _vault_exists():
        sys.exit(
            "Error: Vault not found. Run 'pwm init' first to set up your master password."
        )

    args.func(args)


if __name__ == "__main__":
    main()
