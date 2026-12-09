import os
import time
import hmac
import hashlib
import traceback
import requests
import pyaes
from flask import Flask, request, jsonify

app = Flask(__name__)

# Aapki Real Guest Account Details
GUEST_UID = "8545483010"
GUEST_PASSWORD = "5C2B5B9C51A37B3653786D27BE10579B6DA324BD91F639786F27E12E2D274602"

APP_ID = "100067"
APP_KEY = "32874819518641608951548651895412"
TOKEN_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
MAJOR_LOGIN_URL = "https://loginbp.ggblueshark.com/MajorLogin"

_cached_jwt = None
_jwt_expiry = 0


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    padded = pkcs7_pad(plaintext, 16)
    encrypted = bytearray()
    prev = iv
    for i in range(0, len(padded), 16):
        block = bytes(a ^ b for a, b in zip(padded[i : i + 16], prev))
        cipher_block = pyaes.AESModeOfOperationECB(key).encrypt(block)
        encrypted.extend(cipher_block)
        prev = cipher_block
    return bytes(encrypted)


def get_garena_access_token():
    payload_str = (
        f"uid={GUEST_UID}&password={GUEST_PASSWORD}&response_type=token"
        f"&client_type=2&client_secret={APP_KEY}&client_id={APP_ID}"
    )
    signature = hmac.new(
        APP_KEY.encode(), payload_str.encode(), hashlib.sha256
    ).hexdigest()

    headers = {
        "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 9;en;US;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": f"Signature {signature}",
    }
    data = {
        "uid": GUEST_UID,
        "password": GUEST_PASSWORD,
        "response_type": "token",
        "client_type": "2",
        "client_secret": APP_KEY,
        "client_id": APP_ID,
    }
    res = requests.post(TOKEN_URL, headers=headers, data=data, timeout=12)
    return res.json()


def get_game_jwt():
    global _cached_jwt, _jwt_expiry
    now = time.time()
    if _cached_jwt and now < _jwt_expiry:
        return _cached_jwt, None

    token_data = get_garena_access_token()
    access_token = token_data.get("access_token")
    open_id = token_data.get("open_id")

    if not access_token:
        return None, {"step": "oauth_token", "detail": token_data}

    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    login_payload = {
        "access_token": access_token,
        "open_id": open_id,
        "platform": "4",
        "region": "IND",
    }
    try:
        res = requests.post(
            MAJOR_LOGIN_URL, headers=headers, data=login_payload, timeout=12
        )
        try:
            j = res.json()
            jwt_token = j.get("token") or j.get("jwt") or j.get("access_token")
            if jwt_token:
                _cached_jwt = jwt_token
                _jwt_expiry = now + 300
                return jwt_token, None
        except Exception:
            pass

        _cached_jwt = access_token
        _jwt_expiry = now + 300
        return access_token, None
    except Exception as e:
        return None, {"step": "major_login", "error": str(e)}


def extract_nickname_from_proto(data: bytes):
    i = 0
    n = len(data)
    candidates = []
    while i < n:
        if i + 2 >= n:
            break
        tag = data[i]
        wire_type = tag & 0x07
        field_num = tag >> 3
        i += 1
        if wire_type == 0:
            while i < n and (data[i] & 0x80):
                i += 1
            i += 1
        elif wire_type == 2:
            length = 0
            shift = 0
            while i < n:
                b = data[i]
                i += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            if 0 < length <= (n - i):
                chunk = data[i : i + length]
                try:
                    text = chunk.decode("utf-8")
                    if (
                        2 <= len(text) <= 24
                        and all(c.isprintable() for c in text)
                        and not text.startswith("http")
                    ):
                        candidates.append((field_num, text))
                except Exception:
                    nested = extract_nickname_from_proto(chunk)
                    if nested:
                        return nested
                i += length
            else:
                break
        elif wire_type == 5:
            i += 4
        elif wire_type == 1:
            i += 8
        else:
            break

    for fnum, txt in candidates:
        if fnum == 3:
            return txt
    return candidates[0][1] if candidates else None


def fetch_player_profile(uid: str, region: str = "IND"):
    jwt_token, err = get_game_jwt()
    if not jwt_token:
        return None, err

    region_hosts = {
        "IND": "https://client.ind.freefiremobile.com/GetPlayerPersonalShow",
        "BR": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "US": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "SG": "https://clientbp.ggblueshark.com/GetPlayerPersonalShow",
    }
    url = region_hosts.get(region.upper(), region_hosts["IND"])

    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
        "Authorization": f"Bearer {jwt_token}",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB48",
        "Content-Type": "application/octet-stream",
    }

    uid_int = int(uid)
    varint_bytes = bytearray()
    while True:
        to_write = uid_int & 0x7F
        uid_int >>= 7
        if uid_int:
            varint_bytes.append(to_write | 0x80)
        else:
            varint_bytes.append(to_write)
            break
    proto_payload = b"\x08" + bytes(varint_bytes) + b"\x10\x01"

    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    encrypted_body = aes_cbc_encrypt(proto_payload, key, iv)

    res = requests.post(url, headers=headers, data=encrypted_body, timeout=12)
    if res.status_code == 200 and res.content:
        nickname = extract_nickname_from_proto(res.content)
        if nickname:
            return {
                "uid": str(uid),
                "nickname": nickname,
                "region": region.upper(),
            }, None

    return None, {"status": res.status_code, "raw_len": len(res.content)}


@app.route("/")
def home():
    return jsonify({
        "status": "online",
        "service": "LootVault Free Fire & FF MAX API",
        "guest_uid": GUEST_UID,
    })


@app.route("/player-info")
def player_info():
    try:
        uid = request.args.get("uid", "").strip()
        region = request.args.get("region", "IND").strip().upper()

        if not uid or not uid.isdigit():
            return jsonify({"success": False, "error": "Valid numeric UID required"}), 400

        profile, err = fetch_player_profile(uid, region)
        if profile:
            return jsonify({
                "success": True,
                "uid": profile["uid"],
                "nickname": profile["nickname"],
                "name": profile["nickname"],
                "region": profile["region"],
                "AccountInfo": {
                    "AccountName": profile["nickname"],
                    "AccountUID": profile["uid"],
                    "AccountRegion": profile["region"],
                },
            })

        return jsonify({
            "success": False,
            "error": "Could not fetch player nickname",
            "debug": err,
        }), 502
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e),
            "trace": traceback.format_exc(),
        }), 500
