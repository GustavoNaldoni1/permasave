# pms — PermaSave CLI

> Store data permanently on the internet via GitHub Gists.  
> Optional encryption. No external dependencies. Pure Python.

---

## Table of Contents

- [Overview](#overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [First-Time Setup](#first-time-setup)
- [Commands Reference](#commands-reference)
  - [pms config](#pms-config)
  - [pms savetext](#pms-savetext)
  - [pms savefromdisk](#pms-savefromdisk)
  - [pms data](#pms-data)
  - [pms upload](#pms-upload)
  - [pms help](#pms-help)
- [Encryption Details](#encryption-details)
- [Configuration File](#configuration-file)
- [Security Notes](#security-notes)
- [Examples](#examples)
- [License](#license)

---

## Overview

**pms** is a command-line tool that saves text and files to GitHub Gists,
making them accessible from anywhere on the internet.

### Features

- Permanent cloud storage via GitHub Gists
- Optional authenticated encryption
- Upload text and binary files
- Download and restore files from any device
- Zero external dependencies
- Cross-platform support (Windows, Linux, macOS)
- Simple global CLI workflow

---

## Requirements

- Python 3.6+
- A GitHub account
- A GitHub Personal Access Token with the `gist` scope

---

## Installation

### From Source

```bash
git clone https://github.com/your-username/pms-cli.git
cd pms-cli
pip install .
```

### Development Mode

```bash
pip install -e .
```

After installation, the `pms` command becomes globally available.

### Verify Installation

```bash
pms --version
```

---

## First-Time Setup

### 1. Generate a GitHub Token

1. Go to:
   ```text
   https://github.com/settings/tokens
   ```

2. Click:
   ```text
   Generate new token (classic)
   ```

3. Enable only:
   ```text
   gist
   ```

4. Generate and copy the token.

---

### 2. Configure pms

```bash
pms config --token
```

Paste the token when prompted.

The token is validated automatically and stored locally.

---

### 3. Configure Default Visibility (Optional)

```bash
pms config --visibility
```

Toggles between:

- public
- private

Encrypted Gists can safely be public since the content is unreadable without the password.

---

# Commands Reference

---

## pms config

Configure GitHub authentication and default visibility.

### Usage

```text
pms config --token
pms config --visibility
```

### Examples

```bash
pms config --token
pms config --visibility
```

---

## pms savetext

Save text content directly as a GitHub Gist.

### Usage

```text
pms savetext <filename> <description> <content> <true|false> [password]

or

pms st <filename> <description> <content> <true|false> [password]
```

### Arguments

| Argument | Required | Description |
|---|---|---|
| filename | Yes | Output filename |
| description | Yes | Gist description |
| content | Yes | Text content |
| true/false | Yes | Encrypt content |
| password | No | Encryption password |

### Examples

```bash
# Plain text
pms st notes.txt "Shopping List" "milk, eggs, bread" false

# Encrypted text
pms st secret.txt "API Keys" "key=abc123" true mypassword
```

### Output

```text
[OK] Text saved successfully!
  ID:  a1b2c3d4e5f6
  URL: https://gist.github.com/user/a1b2c3d4e5f6
```

---

## pms savefromdisk

Upload a local file to GitHub Gists.

### Usage

```text
pms savefromdisk <path> <true|false> [password]

or

pms sfd <path> <true|false> [password]
```

### Arguments

| Argument | Required | Description |
|---|---|---|
| path | Yes | File path |
| true/false | Yes | Encrypt file |
| password | No | Encryption password |

### Behavior

- UTF-8 files are uploaded directly
- Binary files are Base64 encoded
- Binary uploads include a `PMS_BIN:1` marker
- Maximum supported file size: 10 MB

### Examples

```bash
# Upload text file
pms sfd ./report.md false

# Upload encrypted binary file
pms sfd ./photo.jpg true mypassword
```

---

## pms data

List or delete stored Gists.

### Usage

```text
pms data
pms data <number>

or

pms d
pms d <number>
```

### Examples

```bash
# List all Gists
pms d

# Delete Gist #3
pms d 3
```

### Deletion Flow

1. Lists all Gists
2. Shows the selected Gist details
3. Requires typing the exact Gist ID
4. Displays all files to be deleted
5. Confirms deletion

This prevents accidental removal.

---

## pms upload

Download, decrypt, and restore Gist files.

### Usage

```text
pms upload <url_or_id> <file_number> <save|view> [password]
```

### Arguments

| Argument | Required | Description |
|---|---|---|
| url_or_id | Yes | Gist URL or ID |
| file_number | Yes | File index |
| save/view | Yes | Save to disk or print |
| password | No | Decryption password |

### Behavior

| File Type | Behavior |
|---|---|
| PMS_ENC:1 | Decrypts content |
| PMS_BIN:1 | Base64 decodes |
| Plain text | Prints or saves normally |

### Examples

```bash
# View file
pms upload a1b2c3d4e5f6 1 view

# Save file
pms upload a1b2c3d4e5f6 1 save

# Download encrypted file
pms upload a1b2c3d4e5f6 1 save mypassword
```

### Output

```text
[OK] Decrypted successfully!
[OK] Saved: report.md (1234 characters)

  File:    report.md
  Gist ID: a1b2c3d4e5f6
```

---

## pms help

Display the complete help screen.

### Usage

```text
pms help
```

---

# Encryption Details

`pms` uses a custom authenticated encryption system built entirely with Python standard library primitives.

---

## Cryptographic Components

| Component | Algorithm |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256 |
| Iterations | 100,000 |
| Cipher | HMAC-SHA256 CTR stream |
| Authentication | HMAC-SHA256 |
| Salt | 16 random bytes |
| Nonce | 16 random bytes |
| Comparison | hmac.compare_digest |

---

## Wire Format

```text
Base64(
    salt[16] ||
    nonce[16] ||
    hmac[32] ||
    ciphertext
)
```

---

## Security Properties

- Password brute-force resistance
- Authenticated encryption
- Timing-safe comparisons
- Unique encryption output per save
- No password storage
- No recovery mechanism

If the password is lost, the data is unrecoverable.

---

# Configuration File

Stored at:

```text
~/.pms.json
```

---

## Structure

| Key | Description |
|---|---|
| github_token | Personal access token |
| github_user | Verified username |
| public | Default visibility |
| historico | Saved Gist history |

### Example

```json
{
  "github_token": "ghp_xxxxxxxxxxxx",
  "github_user": "myuser",
  "public": true,
  "historico": [
    {
      "id": "a1b2c3d4e5f6",
      "url": "https://gist.github.com/myuser/a1b2c3d4e5f6",
      "nome": "notes.txt",
      "descricao": "My Notes",
      "data": "2025-01-15T10:30:00"
    }
  ]
}
```

---

## Recommended Permissions

```bash
chmod 600 ~/.pms.json
```

---

# Security Notes

## Token Security

The GitHub token can create and delete Gists.

Protect:

```text
~/.pms.json
```

---

## Password Security

Passwords are never stored.

Use:
- password managers
- encrypted backups
- offline storage

---

## Public Gists

Encrypted public Gists are unreadable without the password, but private visibility adds another protection layer.

---

## No Recovery

There is:
- no password reset
- no recovery key
- no backdoor

Lost passwords permanently lock encrypted data.

---

# Examples

## Complete Workflow

```bash
# Setup
pms config --token
pms config --visibility

# Save encrypted text
pms st passwords.txt "Credentials" "db_pass=xyz789" true mypass

# Save encrypted file
pms sfd ./backup.sql true mypass

# List stored data
pms d

# Download file
pms upload abc123def 1 save mypass

# Delete a Gist
pms d 2
```

---

## Scripting Example

```bash
#!/bin/bash

# Database backup
pms sfd ./database.sql true "$BACKUP_PASSWORD"

# Save system info
CONTENT=$(date; uptime; df -h)

pms st server-status.txt "Server Status" "$CONTENT" false
```

---

# License

This project is licensed under the MIT License.

See `LICENSE` for details.