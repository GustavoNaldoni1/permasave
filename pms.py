#!/usr/bin/env python3
"""
pms — PermaSave CLI v2.1

Store and retrieve data permanently on the internet via GitHub Gists.
Optional encryption using PBKDF2-HMAC-SHA256 key derivation and
HMAC-CTR authenticated encryption (encrypt-then-MAC).

No external dependencies — pure Python 3.6+ standard library.

Commands:
  pms config       Configure GitHub token or default visibility
  pms savetext     Save a text string as a Gist file
  pms savefromdisk Save a local file as a Gist
  pms data         List and optionally delete your Gists
  pms upload       Download and decrypt/view a Gist file
  pms help         Show detailed help for all commands

Aliases:
  st  = savetext
  sfd = savefromdisk
  d   = data
"""

import argparse
import json
import os
import sys
import base64
import time
import hashlib
import hmac
import struct
import re
from datetime import datetime
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


# ================================================================
#  CONSTANTS
# ================================================================

# Path to the local configuration file (stores token, user, history)
CONFIG_FILE = os.path.expanduser("~/.pms.json")

# GitHub REST API base URL
GITHUB_API = "https://api.github.com"

# Current CLI version
VERSION = "2.1"

# Prefix markers written to Gist content to identify format
MARKER_ENC = "PMS_ENC:1"   # Content is encrypted
MARKER_BIN = "PMS_BIN:1"   # Content is raw binary (Base64-encoded)

# Cipher block size in bytes for HMAC-CTR stream cipher
BLOCK_SZ = 32

# PBKDF2 iteration count — high enough to resist brute-force
PBKDF2_ITER = 100_000


# ================================================================
#  TERMINAL COLORS
# ================================================================

class C:
    """ANSI escape codes for colored terminal output."""
    R   = "\033[0m"       # Reset
    B   = "\033[1m"       # Bold
    D   = "\033[2m"       # Dim
    RED = "\033[91m"
    GRN = "\033[92m"
    YLW = "\033[93m"
    BLU = "\033[94m"
    MAG = "\033[95m"
    CYN = "\033[96m"
    WHT = "\033[97m"


# ================================================================
#  OUTPUT HELPERS
# ================================================================

def ok(msg):
    """Print a success message."""
    print(f"  {C.GRN}[OK]{C.R} {msg}")


def err(msg):
    """Print an error message to stderr."""
    print(f"  {C.RED}[ERRO]{C.R} {msg}", file=sys.stderr)


def info(msg):
    """Print an informational message."""
    print(f"  {C.BLU}[i]{C.R} {msg}")


def warn(msg):
    """Print a warning message."""
    print(f"  {C.YLW}[!]{C.R} {msg}")


def field(label, value):
    """Print a label: value pair."""
    print(f"  {C.WHT}{label}:{C.R} {value}")


def divider():
    """Print a horizontal divider line."""
    print(f"  {C.D}{'─' * 60}{C.R}")


def section(title):
    """Print a section header with divider."""
    print()
    print(f"  {C.CYN}{C.B}{title}{C.R}")
    divider()


# ================================================================
#  CONFIGURATION MANAGEMENT
# ================================================================

def load_cfg():
    """
    Load the local configuration from ~/.pms.json.
    Returns a dict with keys like 'github_token', 'github_user',
    'public', 'historico', etc.
    """
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_cfg(cfg):
    """Persist the configuration dict to ~/.pms.json."""
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


def get_token():
    """Return the stored GitHub token, or empty string if none."""
    return load_cfg().get("github_token", "")


# ================================================================
#  CRYPTOGRAPHY
#
#  Scheme: PBKDF2-HMAC-SHA256 for key derivation + HMAC-SHA256
#  in CTR mode for authenticated stream encryption.
#
#  Wire format (Base64-encoded):
#    salt (16B) || nonce (16B) || mac (32B) || ciphertext
#
#  The MAC covers salt + nonce + ciphertext (encrypt-then-MAC).
# ================================================================

def _derive_key(password, salt):
    """
    Derive a 32-byte encryption key from a password and salt
    using PBKDF2-HMAC-SHA256 with PBKDF2_ITER iterations.
    """
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITER, dklen=32
    )


def encrypt(plaintext, password):
    """
    Encrypt a UTF-8 string with the given password.

    Args:
        plaintext:  The string to encrypt.
        password:   The passphrase used for key derivation.

    Returns:
        A Base64-encoded string containing the full encrypted package
        (salt + nonce + HMAC + ciphertext).
    """
    salt = os.urandom(16)
    key = _derive_key(password, salt)
    k_enc = key[:16]    # Encryption subkey
    k_mac = key[16:]    # MAC subkey
    nonce = os.urandom(16)

    data = plaintext.encode("utf-8")
    out = bytearray()

    # HMAC-CTR mode: generate a keystream block by hashing
    # nonce || counter, then XOR with plaintext
    ctr = 0
    for i in range(0, len(data), BLOCK_SZ):
        stream = hmac.new(
            k_enc, nonce + struct.pack(">Q", ctr), "sha256"
        ).digest()
        blk = data[i : i + BLOCK_SZ]
        out.extend(a ^ b for a, b in zip(blk, stream))
        ctr += 1

    ct = bytes(out)

    # HMAC covers: salt || nonce || ciphertext
    mac = hmac.new(k_mac, salt + nonce + ct, "sha256").digest()

    return base64.b64encode(salt + nonce + mac + ct).decode("ascii")


def decrypt(package_b64, password):
    """
    Decrypt a Base64-encoded package produced by encrypt().

    Args:
        package_b64:  The Base64 string from encrypt().
        password:     The passphrase used for key derivation.

    Returns:
        The original plaintext string.

    Raises:
        ValueError: If the password is wrong or data is corrupted
                    (HMAC verification fails).
    """
    raw = base64.b64decode(package_b64)
    salt  = raw[:16]
    nonce = raw[16:32]
    mac_received = raw[32:64]
    ct = raw[64:]

    key = _derive_key(password, salt)
    k_enc = key[:16]
    k_mac = key[16:]

    # Verify HMAC before decryption (constant-time comparison)
    mac_computed = hmac.new(k_mac, salt + nonce + ct, "sha256").digest()
    if not hmac.compare_digest(mac_received, mac_computed):
        raise ValueError("Wrong password or corrupted data")

    # Decrypt using the same HMAC-CTR keystream
    out = bytearray()
    ctr = 0
    for i in range(0, len(ct), BLOCK_SZ):
        stream = hmac.new(
            k_enc, nonce + struct.pack(">Q", ctr), "sha256"
        ).digest()
        blk = ct[i : i + BLOCK_SZ]
        out.extend(a ^ b for a, b in zip(blk, stream))
        ctr += 1

    return bytes(out).decode("utf-8")


# ================================================================
#  HTTP / GITHUB API
# ================================================================

def _http_request(url, data=None, headers=None, method=None):
    """
    Perform an HTTP request using only the standard library.

    Args:
        url:     Full URL to request.
        data:    Dict to send as JSON body (triggers POST by default).
        headers: Dict of HTTP headers.
        method:  HTTP method string (GET, POST, DELETE, etc.).

    Returns:
        Parsed JSON response as a dict.
    """
    if headers is None:
        headers = {}
    headers.setdefault("User-Agent", f"pms/{VERSION}")

    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
        if method is None:
            method = "POST"
    if method is None:
        method = "GET"

    req = Request(url, data=body, headers=headers, method=method)
    with urlopen(req) as resp:
        txt = resp.read().decode("utf-8")
        return json.loads(txt) if txt.strip() else {}


def _gh_headers(token=None):
    """
    Build standard GitHub API headers.

    Args:
        token: Optional GitHub personal access token for auth.

    Returns:
        Dict of HTTP headers.
    """
    h = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"pms/{VERSION}",
    }
    if token:
        h["Authorization"] = f"token {token}"
    return h


def gh_verify_token(token):
    """
    Verify a GitHub token by calling /user.

    Returns:
        The GitHub username (login) if valid, or None.
    """
    try:
        return _http_request(
            f"{GITHUB_API}/user", headers=_gh_headers(token)
        ).get("login")
    except Exception:
        return None


def gh_create_gist(token, filename, content, description="", public=True):
    """
    Create a new GitHub Gist with a single file.

    Args:
        token:       GitHub token.
        filename:    Name of the file inside the Gist.
        content:     File content as string.
        description: Gist description.
        public:      Whether the Gist is publicly visible.

    Returns:
        API response dict (contains 'id' and 'html_url').
    """
    return _http_request(
        f"{GITHUB_API}/gists",
        data={
            "description": description,
            "public": public,
            "files": {filename: {"content": content}},
        },
        headers=_gh_headers(token),
    )


def gh_list_gists(token, per_page=50):
    """
    List the authenticated user's Gists.

    Returns:
        List of Gist summary dicts.
    """
    return _http_request(
        f"{GITHUB_API}/gists?per_page={per_page}",
        headers=_gh_headers(token),
    )


def gh_get_gist(gist_id, token=None):
    """
    Fetch a single Gist by ID. Uses token for private Gists.

    Returns:
        Full Gist detail dict.
    """
    return _http_request(
        f"{GITHUB_API}/gists/{gist_id}", headers=_gh_headers(token)
    )


def gh_delete_gist(token, gist_id):
    """Delete a Gist by ID."""
    req = Request(
        f"{GITHUB_API}/gists/{gist_id}",
        headers=_gh_headers(token),
        method="DELETE",
    )
    urlopen(req)


def gh_fetch_file_content(file_info, token=None):
    """
    Fetch the content of a file inside a Gist.

    Handles both inline content and truncated files (via raw_url).

    Args:
        file_info: The file dict from the Gist API response.
        token:     Optional token for private Gists.

    Returns:
        File content as string.
    """
    content = file_info.get("content", "")

    # If content is complete (not truncated), return it directly
    if content and not file_info.get("truncated"):
        return content

    # Otherwise fetch from raw_url
    raw_url = file_info.get("raw_url", "")
    if not raw_url:
        return content  # Return whatever we have

    headers = {"User-Agent": f"pms/{VERSION}"}
    if token:
        headers["Authorization"] = f"token {token}"

    with urlopen(Request(raw_url, headers=headers)) as resp:
        return resp.read().decode("utf-8")


# ================================================================
#  UTILITY FUNCTIONS
# ================================================================

def extract_gist_id(input_str):
    """
    Extract a Gist ID from various input formats:
      - Full GitHub Gist URL
      - Partial URL
      - Raw hex ID

    Returns:
        The extracted Gist ID string.
    """
    s = input_str.strip()

    # Match: gist.github.com/user/id  or  gist.github.com/id
    m = re.search(r"gist\.github\.com/(?:[\w\-]+/)?([a-f0-9]+)", s)
    if m:
        return m.group(1)

    # Match: github.com/user/gist/id
    m = re.search(r"github\.com/[\w\-]+/gist/([a-f0-9]+)", s)
    if m:
        return m.group(1)

    # If it looks like a raw hex ID
    clean = s.rstrip("/")
    if re.match(r"^[a-f0-9]+$", clean):
        return clean

    # Fallback: take the last path segment
    parts = clean.split("/")
    return parts[-1] if parts else s


def format_date(iso_str):
    """Convert an ISO 8601 date string to DD/MM/YYYY HH:MM."""
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%d/%m/%Y %H:%M")
    except Exception:
        return iso_str[:16]


def human_size(n_bytes):
    """Convert byte count to human-readable string (KB, MB, etc.)."""
    for unit in ("B", "KB", "MB", "GB"):
        if n_bytes < 1024:
            return f"{n_bytes:.1f}{unit}"
        n_bytes /= 1024
    return f"{n_bytes:.1f}TB"


def parse_bool(s):
    """
    Parse a string as boolean. Accepts:
      true, 1, yes, s, sim  → True
      Everything else       → False
    """
    return s.strip().lower() in ("true", "1", "yes", "s", "sim")


def get_password(provided, needed):
    """
    Get encryption password either from CLI argument or interactive prompt.

    Args:
        provided: Password string from CLI (may be None).
        needed:   Whether encryption is requested (bool).

    Returns:
        Password string or None.
    """
    if not needed:
        return None

    if provided and provided.strip():
        return provided.strip()

    # Interactive prompt (when run in a terminal)
    try:
        if sys.stdin.isatty():
            pw = input(f"  {C.WHT}Encryption password:{C.R} ").strip()
            return pw if pw else None
    except (EOFError, KeyboardInterrupt):
        pass

    return None


def print_help():
    """Print the full help screen."""
    c = C
    print()
    print(f"  {c.CYN}{c.B}pms{c.R} {c.D}v{VERSION}{c.R}  —  PermaSave CLI")
    print(f"  {c.D}Store data permanently on the internet via GitHub Gists{c.R}")
    print()
    print(f"  {c.WHT}{c.B}USAGE{c.R}")
    print(f"    pms <command> [options] [arguments]")
    print()
    print(f"  {c.WHT}{c.B}COMMANDS{c.R}")
    print()
    print(f"    {c.GRN}config{c.R}                  Configure token and visibility")
    print(f"      {c.D}--token{c.R}               Set or update GitHub token")
    print(f"      {c.D}--visibility{c.R}          Toggle public / private default")
    print()
    print(f"    {c.GRN}savetext{c.R}  {c.D}(alias: st){c.R}     Save a text string as Gist")
    print(f"      {c.D}<filename>{c.R}           File name (e.g., notes.txt)")
    print(f"      {c.D}<description>{c.R}       Gist description")
    print(f"      {c.D}<content>{c.R}           Text content to save")
    print(f"      {c.D}<true|false>{c.R}        Encrypt? (true = yes)")
    print(f"      {c.D}[password]{c.R}          Encryption password (if encrypt=true)")
    print()
    print(f"    {c.GRN}savefromdisk{c.R}  {c.D}(alias: sfd){c.R} Save a local file as Gist")
    print(f"      {c.D}<path>{c.R}              Path to file on disk")
    print(f"      {c.D}<true|false>{c.R}        Encrypt? (true = yes)")
    print(f"      {c.D}[password]{c.R}          Encryption password (if encrypt=true)")
    print()
    print(f"    {c.GRN}data{c.R}  {c.D}(alias: d){c.R}          List and delete your Gists")
    print(f"      {c.D}[number]{c.R}            Gist number to delete (optional)")
    print(f"      {c.D}{c.RED}Deletion requires typing the exact Gist ID as confirmation{c.R}")
    print()
    print(f"    {c.GRN}upload{c.R}                   Load data from a Gist")
    print(f"      {c.D}<url_or_id>{c.R}         Gist URL or ID")
    print(f"      {c.D}<file_number>{c.R}       File number inside the Gist (1, 2, ...)")
    print(f"      {c.D}<save|view>{c.R}         save = write to disk / view = print")
    print(f"      {c.D}[password]{c.R}          Decryption password (if encrypted)")
    print()
    print(f"    {c.GRN}help{c.R}                     Show this help screen")
    print()
    print(f"  {c.WHT}{c.B}EXAMPLES{c.R}")
    print()
    print(f"    {c.D}# First-time setup{c.R}")
    print(f"    pms config --token")
    print()
    print(f"    {c.D}# Save plain text{c.R}")
    print(f"    pms st notes.txt \"My Notes\" \"Hello world\" false")
    print()
    print(f"    {c.D}# Save encrypted text{c.R}")
    print(f"    pms st secret.txt \"Secret\" \"classified data\" true mypass123")
    print()
    print(f"    {c.D}# Save file from disk (encrypted){c.R}")
    print(f"    pms sfd ./photo.jpg true mypass123")
    print()
    print(f"    {c.D}# List all Gists{c.R}")
    print(f"    pms d")
    print()
    print(f"    {c.D}# Delete Gist #3{c.R}")
    print(f"    pms d 3")
    print()
    print(f"    {c.D}# Download and save to disk{c.R}")
    print(f"    pms upload abc123def 1 save")
    print()
    print(f"    {c.D}# Download encrypted Gist and view{c.R}")
    print(f"    pms upload abc123def 1 view mypass123")
    print()
    print(f"    {c.D}# Toggle visibility{c.R}")
    print(f"    pms config --visibility")
    print()
    print(f"  {c.WHT}{c.B}ENCRYPTION{c.R}")
    print(f"    {c.D}Algorithm:  PBKDF2-HMAC-SHA256 (100k iterations) + HMAC-CTR{c.R}")
    print(f"    {c.D}Auth:       HMAC-SHA256 (encrypt-then-MAC){c.R}")
    print(f"    {c.D}Key:        32 bytes derived from password + random 16B salt{c.R}")
    print(f"    {c.D}NOTE:       Passwords are NEVER stored. If you forget it, data is lost.{c.R}")
    print()
    print(f"  {c.WHT}{c.B}CONFIG FILE{c.R}")
    print(f"    {c.D}{CONFIG_FILE}{c.R}")
    print()


# ================================================================
#  COMMAND: config
# ================================================================

def cmd_config(args):
    """
    Configure the CLI.

    --token       Prompts for a GitHub personal access token, verifies
                  it against the API, and stores it locally.
    --visibility  Toggles the default Gist visibility between
                  public and private.
    """
    if args.token:
        section("GitHub Token Setup")
        print(f"  {C.D}1. Go to: {C.BLU}https://github.com/settings/tokens{C.R}")
        print(f"  {C.D}2. Generate a new token (classic) with scope: {C.GRN}gist{C.R}")
        print()
        token = input(f"  {C.WHT}Paste token here:{C.R} ").strip()
        if not token:
            err("Token is empty.")
            return 1

        # Clear screen to hide token from display
        time.sleep(0.3)
        os.system("cls" if os.name == "nt" else "clear")

        user = gh_verify_token(token)
        if user:
            cfg = load_cfg()
            cfg["github_token"] = token
            cfg["github_user"] = user
            save_cfg(cfg)
            ok(f"Connected as {C.WHT}{C.B}@{user}{C.R}")
        else:
            err("Invalid token or missing 'gist' scope.")
            return 1

    elif args.visibility:
        cfg = load_cfg()
        new_public = not cfg.get("public", True)
        cfg["public"] = new_public
        save_cfg(cfg)
        state = "public" if new_public else "private"
        ok(f"Default visibility: {C.B}{state}{C.R}")

    else:
        err("Specify --token or --visibility. See: pms help")
        return 1

    return 0


# ================================================================
#  COMMAND: savetext
# ================================================================

def cmd_savetext(args):
    """
    Save a text string as a GitHub Gist file.

    Required args:
        filename       File name (e.g., "notes.txt")
        description    Gist description
        content        Text content
        cripto         "true" or "false"

    Optional args:
        cripto_password  Encryption password (required if cripto=true)

    Outputs:
        Gist ID and URL on success.
    """
    token = get_token()
    if not token:
        err("No token configured. Run: pms config --token")
        return 1

    fname = args.filename
    desc = args.description or f"pms - {fname}"
    content = args.content
    do_encrypt = parse_bool(args.cripto)
    public = load_cfg().get("public", True)

    if do_encrypt:
        pw = get_password(args.cripto_password, True)
        if not pw:
            err("Encryption password not provided.")
            return 1

        # Wrap content in a typed JSON package before encrypting
        pkg = json.dumps(
            {"type": "text", "name": fname, "content": content},
            ensure_ascii=False,
        )
        final_content = f"{MARKER_ENC}\n{encrypt(pkg, pw)}"
        desc += " [ENC]"
    else:
        final_content = content

    try:
        resp = gh_create_gist(token, fname, final_content, desc, public)
    except HTTPError as e:
        if e.code == 401:
            err("Token invalid. Run: pms config --token")
        elif e.code == 403:
            err("Rate limited. Try again later.")
        else:
            err(f"GitHub HTTP {e.code}")
        return 1
    except URLError as e:
        err(f"Connection failed: {e.reason}")
        return 1

    ok("Text saved successfully!")
    field("ID",  resp["id"])
    field("URL", f"{C.BLU}{resp['html_url']}{C.R}")
    return 0


# ================================================================
#  COMMAND: savefromdisk
# ================================================================

def cmd_savefromdisk(args):
    """
    Save a local file as a GitHub Gist.

    Text files are saved as-is. Binary files are Base64-encoded.
    Encryption wraps the content in a JSON package before encrypting.

    Required args:
        path_file        Path to the file on disk
        cripto           "true" or "false"

    Optional args:
        cripto_password  Encryption password (required if cripto=true)

    Outputs:
        Gist ID and URL on success.
    """
    token = get_token()
    if not token:
        err("No token configured. Run: pms config --token")
        return 1

    path = os.path.expanduser(args.path_file)
    if not os.path.isfile(path):
        err(f"File not found: {path}")
        return 1

    fname = os.path.basename(path)
    size = os.path.getsize(path)
    if size > 10 * 1024 * 1024:
        err("File too large (GitHub limit: 10 MB per file).")
        return 1

    # Try to read as UTF-8 text; fall back to binary + Base64
    is_binary = False
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_content = f.read()
    except (UnicodeDecodeError, ValueError):
        with open(path, "rb") as f:
            raw_content = base64.b64encode(f.read()).decode("ascii")
        is_binary = True

    do_encrypt = parse_bool(args.cripto)
    desc = f"pms - {fname}"
    public = load_cfg().get("public", True)

    if do_encrypt:
        pw = get_password(args.cripto_password, True)
        if not pw:
            err("Encryption password not provided.")
            return 1

        pkg = json.dumps(
            {
                "type": "file",
                "name": fname,
                "content": raw_content,
                "binary": is_binary,
            },
            ensure_ascii=False,
        )
        final_content = f"{MARKER_ENC}\n{encrypt(pkg, pw)}"
        desc += " [ENC]"
    else:
        # Binary files get a marker prefix for type detection on download
        if is_binary:
            final_content = f"{MARKER_BIN}\n{raw_content}"
        else:
            final_content = raw_content

    try:
        resp = gh_create_gist(token, fname, final_content, desc, public)
    except HTTPError as e:
        if e.code == 401:
            err("Token invalid. Run: pms config --token")
        elif e.code == 403:
            err("Rate limited. Try again later.")
        else:
            err(f"GitHub HTTP {e.code}")
        return 1
    except URLError as e:
        err(f"Connection failed: {e.reason}")
        return 1

    ok(f"File saved ({human_size(size)})")
    field("ID",  resp["id"])
    field("URL", f"{C.BLU}{resp['html_url']}{C.R}")
    return 0


# ================================================================
#  COMMAND: data
# ================================================================

def cmd_data(args):
    """
    List the authenticated user's Gists, and optionally delete one.

    Optional args:
        del_number  The list number (1, 2, 3...) of the Gist to delete.

    When deleting, the user must type the exact Gist ID as confirmation.
    Before deletion, all file contents are printed so the user can
    review what will be lost.
    """
    token = get_token()
    if not token:
        err("No token configured. Run: pms config --token")
        return 1

    try:
        gists = gh_list_gists(token)
    except HTTPError as e:
        if e.code == 401:
            err("Token invalid. Run: pms config --token")
        else:
            err(f"GitHub HTTP {e.code}")
        return 1
    except Exception as e:
        err(str(e))
        return 1

    if not gists:
        info("No Gists found. Use 'savetext' or 'savefromdisk' to create one.")
        return 0

    # ── List all Gists ──
    print()
    for i, g in enumerate(gists, 1):
        desc = g.get("description") or "No description"
        url = g["html_url"]
        date = format_date(g["created_at"])
        file_names = ", ".join(g["files"].keys())
        vis = "public" if g["public"] else "private"
        enc_tag = f" {C.YLW}[ENC]{C.R}" if "[ENC]" in desc else ""

        print(f"  {C.WHT}{C.B}{i:>2}.{C.R} {C.WHT}{desc}{C.R}{enc_tag}")
        print(f"      {C.D}Files:{C.R}    {file_names}")
        print(f"      {C.D}Date:{C.R}    {date}  {C.D}|{C.R} {vis}")
        print(f"      {C.D}ID:{C.R}      {g['id']}")
        print(f"      {C.BLU}{url}{C.R}")
        print()

    info(f"Total: {len(gists)} gist(s)")

    # ── Delete if requested ──
    num = args.del_number
    if num is None:
        return 0

    print()

    if num < 1 or num > len(gists):
        err(f"Invalid number. Choose between 1 and {len(gists)}.")
        return 1

    target = gists[num - 1]
    gid = target["id"]
    gdesc = target.get("description") or ""

    section(f"DELETE GIST #{num}")
    field("Description", gdesc)
    field("ID", f"{C.RED}{gid}{C.R}")
    print()

    # Require exact ID match as confirmation
    confirm = input(
        f"  {C.RED}Type the exact Gist ID to confirm deletion:{C.R} "
    ).strip()

    if confirm != gid:
        err("ID does not match. Operation cancelled.")
        return 1

    # Fetch full content before deleting
    try:
        full_gist = gh_get_gist(gid, token)
    except Exception:
        full_gist = target

    # Display content that will be deleted
    print()
    divider()
    print(f"  {C.RED}Content that will be permanently deleted:{C.R}")
    divider()

    for file_name, file_info in full_gist.get("files", {}).items():
        print(f"\n  {C.WHT}{C.B}─── {file_name} ───{C.R}")
        try:
            fc = gh_fetch_file_content(file_info, token)
            if len(fc) > 3000:
                print(fc[:3000])
                print(
                    f"\n  {C.D}... ({len(fc)} characters total){C.R}"
                )
            else:
                print(fc)
        except Exception:
            print(f"  {C.D}(content unavailable){C.R}")

    print()
    divider()

    # Perform deletion
    try:
        gh_delete_gist(token, gid)
    except Exception as e:
        err(f"Failed to delete: {e}")
        return 1

    # Clean up local history
    cfg = load_cfg()
    cfg["historico"] = [
        h for h in cfg.get("historico", []) if h.get("id") != gid
    ]
    save_cfg(cfg)

    ok(f"Gist deleted: {C.RED}{gid}{C.R}")
    return 0


# ================================================================
#  COMMAND: upload
# ================================================================

def cmd_upload(args):
    """
    Download, optionally decrypt, and save or view a Gist file.

    Required args:
        url_or_id       Gist URL or raw ID
        file_number     File number inside the Gist (1-based)
        mode_action     "save" (write to disk) or "view" (print)

    Optional args:
        cripto_password  Decryption password (if content is encrypted)

    Outputs:
        File name and Gist ID.
    """
    token = get_token()
    gid = extract_gist_id(args.url_or_id)
    mode = args.mode_action.lower()

    # Fetch the Gist
    try:
        gist = gh_get_gist(gid, token)
    except HTTPError as e:
        if e.code == 404:
            err("Gist not found. Check the ID or configure a token.")
        elif e.code == 403:
            err("Access denied. Configure a valid token.")
        else:
            err(f"GitHub HTTP {e.code}")
        return 1
    except URLError as e:
        err(f"Connection failed: {e.reason}")
        return 1

    files = list(gist["files"].items())
    if not files:
        err("Gist is empty — no files found.")
        return 1

    # Show available files
    print()
    desc = gist.get("description") or "No description"
    print(f"  {C.D}Gist:{C.R} {desc}")
    print()
    for i, (fn, fi) in enumerate(files, 1):
        sz = human_size(fi.get("size", 0))
        print(f"    {C.WHT}{i}.{C.R} {fn} {C.D}({sz}){C.R}")
    print()

    fnum = args.file_number
    if fnum < 1 or fnum > len(files):
        err(f"Invalid file number. Choose between 1 and {len(files)}.")
        return 1

    fname, finfo = files[fnum - 1]

    # Download file content
    try:
        raw_content = gh_fetch_file_content(finfo, token)
    except Exception as e:
        err(f"Failed to download: {e}")
        return 1

    # ── Detect format and prepare real content ──
    is_encrypted = raw_content.startswith(MARKER_ENC)
    is_binary = False
    original_name = fname
    file_type = "text"

    if is_encrypted:
        # Decrypt
        pw = get_password(args.cripto_password, True)
        if not pw:
            err("File is encrypted. Password is required.")
            return 1

        try:
            data_b64 = raw_content[len(MARKER_ENC) :].strip()
            json_text = decrypt(data_b64, pw)
            pkg = json.loads(json_text)
        except ValueError as e:
            err(str(e))
            return 1
        except Exception as e:
            err(f"Decryption failed: {e}")
            return 1

        file_type = pkg.get("type", "text")
        original_name = pkg.get("name", fname)
        real_content = pkg.get("content", "")
        is_binary = pkg.get("binary", False)

        ok("Decrypted successfully!")

    elif raw_content.startswith(MARKER_BIN):
        # Binary (unencrypted)
        parts = raw_content.split("\n", 1)
        real_content = parts[1] if len(parts) > 1 else ""
        is_binary = True
        file_type = "file"

    else:
        # Plain text
        real_content = raw_content

    # ── Execute mode ──
    if mode == "save":
        if is_binary:
            data = base64.b64decode(real_content)
            with open(original_name, "wb") as f:
                f.write(data)
            ok(f"Saved: {C.WHT}{original_name}{C.R} ({human_size(len(data))})")
        else:
            with open(original_name, "w", encoding="utf-8") as f:
                f.write(real_content)
            ok(
                f"Saved: {C.WHT}{original_name}{C.R} "
                f"({len(real_content)} characters)"
            )

    elif mode == "view":
        print()
        divider()
        if is_binary:
            data = base64.b64decode(real_content)
            info(
                f"Binary file ({human_size(len(data))}). "
                f"Use 'save' mode to export to disk."
            )
        else:
            max_chars = 5000
            if len(real_content) > max_chars:
                print(real_content[:max_chars])
                print(
                    f"\n  {C.D}... ({len(real_content)} characters total){C.R}"
                )
            else:
                print(real_content)
        divider()

    else:
        err(f"Invalid mode: '{mode}'. Use 'save' or 'view'.")
        return 1

    print()
    field("File",   original_name)
    field("Gist ID", gid)
    return 0


# ================================================================
#  COMMAND: help
# ================================================================

def cmd_help(args):
    """Display the full help screen."""
    print_help()
    return 0


# ================================================================
#  ARGUMENT PARSER
# ================================================================

def build_parser():
    """
    Build the argparse parser with all subcommands and aliases.

    Returns:
        Configured argparse.ArgumentParser instance.
    """
    p = argparse.ArgumentParser(
        prog="pms",
        description=f"pms v{VERSION} — PermaSave CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run 'pms help' for full documentation.",
    )
    p.add_argument("--version", action="version", version=f"pms {VERSION}")

    sub = p.add_subparsers(dest="command", title="commands")

    # ── config ──
    cfg = sub.add_parser(
        "config", help="Configure GitHub token or visibility"
    )
    cfg.add_argument(
        "--token", action="store_true",
        help="Set or update GitHub personal access token"
    )
    cfg.add_argument(
        "--visibility", action="store_true",
        help="Toggle default visibility (public/private)"
    )

    # ── savetext (alias: st) ──
    st = sub.add_parser(
        "savetext", aliases=["st"],
        help="Save a text string as a Gist"
    )
    st.add_argument("filename", help="File name (e.g., notes.txt)")
    st.add_argument("description", help="Gist description")
    st.add_argument("content", help="Text content to save")
    st.add_argument("cripto", help="Encrypt? (true / false)")
    st.add_argument(
        "cripto_password", nargs="?", default=None,
        help="Encryption password (required if encrypt=true)"
    )

    # ── savefromdisk (alias: sfd) ──
    sfd = sub.add_parser(
        "savefromdisk", aliases=["sfd"],
        help="Save a local file as a Gist"
    )
    sfd.add_argument("path_file", help="Path to file on disk")
    sfd.add_argument("cripto", help="Encrypt? (true / false)")
    sfd.add_argument(
        "cripto_password", nargs="?", default=None,
        help="Encryption password (required if encrypt=true)"
    )

    # ── data (alias: d) ──
    dt = sub.add_parser(
        "data", aliases=["d"],
        help="List and delete your Gists"
    )
    dt.add_argument(
        "del_number", nargs="?", type=int, default=None,
        help="Gist number to delete"
    )

    # ── upload ──
    up = sub.add_parser(
        "upload", help="Download and decrypt/view a Gist file"
    )
    up.add_argument("url_or_id", help="Gist URL or ID")
    up.add_argument(
        "file_number", type=int,
        help="File number inside the Gist (1, 2, ...)"
    )
    up.add_argument(
        "mode_action", choices=["save", "view"],
        help="save = write to disk / view = print content"
    )
    up.add_argument(
        "cripto_password", nargs="?", default=None,
        help="Decryption password (if content is encrypted)"
    )

    # ── help ──
    sub.add_parser("help", help="Show detailed help for all commands")

    return p


# ================================================================
#  MAIN ENTRY POINT
# ================================================================

def main():
    """Main entry point for the pms CLI."""

    # Enable ANSI colors on Windows
    if os.name == "nt":
        os.system("")

    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        print_help()
        sys.exit(1)

    # Map aliases to canonical command names
    ALIAS_MAP = {"st": "savetext", "sfd": "savefromdisk", "d": "data"}
    cmd_name = ALIAS_MAP.get(args.command, args.command)

    # Command dispatch table
    HANDLERS = {
        "config":       cmd_config,
        "savetext":     cmd_savetext,
        "savefromdisk": cmd_savefromdisk,
        "data":         cmd_data,
        "upload":       cmd_upload,
        "help":         cmd_help,
    }

    handler = HANDLERS.get(cmd_name)
    if not handler:
        err(f"Unknown command: {cmd_name}")
        print_help()
        sys.exit(1)

    try:
        exit_code = handler(args)
        sys.exit(exit_code or 0)
    except KeyboardInterrupt:
        print()
        sys.exit(130)


if __name__ == "__main__":
    main()
