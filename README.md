# Password Manager CLI (`pwm`)

A secure, encrypted CLI password manager written in Python. Protect your passwords with a master password and store them encrypted on disk using **Fernet** (symmetric encryption) and **scrypt** key derivation.

---

## Features

- 🔐 **Master password protection** – scrypt key derivation (256-bit)
- 🛡️ **Fernet encryption** – industry-standard symmetric encryption
- ➕ **Add / Get / List / Update / Delete** password entries
- 🔍 **Search** by service name
- 🎲 **Generate** strong random passwords (configurable length, uppercase, digits, special characters)
- 📤 **Export** all entries to decrypted CSV
- 📦 All data stored in `~/.pwm_vault`

---

## Installation

### 1. Requirements

- Python 3.10+
- `cryptography` library

```bash
pip install cryptography
```

### 2. Download

```bash
# Clone the repo
git clone https://github.com/quisware/password-manager-cli.git
cd password-manager-cli

# Or just download pwm.py directly
curl -O https://raw.githubusercontent.com/quisware/password-manager-cli/main/pwm.py
```

### 3. Make it executable (optional)

```bash
chmod +x pwm.py
# Now you can run it as: ./pwm.py <command>
```

---

## Quick Start

### Initialise the vault

```bash
python pwm.py init
```

You will be prompted to create a master password. **This password cannot be recovered** – if you lose it, your data is gone forever.

### Add a password

**Interactive mode:**
```bash
python pwm.py add
```

**Non-interactive (all flags):**
```bash
python pwm.py add \
    --service GitHub \
    --username myuser \
    --password supersecret \
    --url https://github.com \
    --notes "Work account"
```

### Get a password

```bash
python pwm.py get GitHub
```

### List all services

```bash
python pwm.py list
```

### Search services

```bash
python pwm.py search git
```

### Update an entry

```bash
python pwm.py update GitHub
```

### Delete an entry

```bash
python pwm.py delete GitHub
```

### Generate strong passwords

```bash
# Generate a 20-character password (default)
python pwm.py generate

# Generate 5 passwords, 32 characters each
python pwm.py generate --length 32 --count 5

# Exclude special characters
python pwm.py generate --no-special

# Exclude digits and uppercase
python pwm.py generate --no-digits --no-upper
```

### Export to CSV

```bash
python pwm.py export my_passwords.csv
```

---

## Usage Reference

```
usage: pwm [-h] {init,add,get,list,delete,update,search,generate,export} ...

A secure CLI password manager.

positional arguments:
  {init,add,get,list,delete,update,search,generate,export}
    init                Initialise a new vault (set master password)
    add                 Add a new password entry
    get                 Retrieve a password entry
    list                List all stored services
    delete              Delete a password entry
    update              Update a password entry
    search              Search services by name
    generate            Generate random strong passwords
    export              Export all entries to a decrypted CSV

options:
  -h, --help            show this help message and exit
```

---

## Environment Variables

| Variable | Purpose |
|---|---|
| `PWM_MASTER_PASSWORD` | Set the master password non-interactively (useful for scripting / testing) |

---

## Security

- Master password is **never stored** – only a scrypt-derived key is used to encrypt/decrypt the vault
- Each vault uses a **random 16-byte salt** (stored in `~/.pwm_vault.salt`)
- scrypt parameters: `N=2^14`, `r=8`, `p=1` (256-bit derived key)
- Encryption: **Fernet** (AES-128-CBC + HMAC-SHA256)
- Passwords are only decrypted in memory when requested

---

## File Locations

| File | Purpose |
|---|---|
| `~/.pwm_vault` | Encrypted vault (JSON, encrypted with Fernet) |
| `~/.pwm_vault.salt` | scrypt salt (16 random bytes) |

---

## Development

```bash
# Install dev dependencies
pip install cryptography

# Run tests
python test_pwm.py
```

---

## Support

If you find this tool useful, consider supporting development:

[![Donate via PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://paypal.me/quisware/5)

**☕ Buy me a coffee:** [paypal.me/quisware/5](https://paypal.me/quisware/5)

---

## License

MIT License – free to use, modify, and distribute.
