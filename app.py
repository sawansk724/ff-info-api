import os
import time
import hmac
import hashlib
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# Aapki Real Guest Account Details
GUEST_UID = "8545483010"
GUEST_PASSWORD = "5C2B5B9C51A37B3653786D27BE10579B6DA324BD91F639786F27E12E2D274602"

# Garena Official MSDK Endpoints & Keys
APP_ID = "100067"
APP_KEY = "32874819518641608951548651895412"
TOKEN_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
MAJOR_LOGIN_URL = "https://loginbp.ggblueshark.com/MajorLogin"
GET_PLAYER_URL = "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"

# In-memory token cache (taaki har request par naya login na karna pade)
_cached_jwt = None
_jwt_expiry = 0


def get_garena_access_token():
    """Step 1: Guest UID + Password se Garena OAuth Access Token leta hai"""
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
    """Step 2: Access Token ko Game Server JWT Token mein convert karta hai"""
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
        "Accept-Encoding": "gzip",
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
        # Kuch endpoints JSON dete hain, kuch protobuf/binary—dono handle karein
        try:
            j = res.json()
            jwt_token = j.get("token") or j.get("jwt") or j.get("access_token")
            if jwt_token:
                _cached_jwt = jwt_token
                _jwt_expiry = now + 300  # 5 minutes cache
                return jwt_token, None
        except Exception:
            pass

        # Fallback: direct access_token bhi kuch endpoints par kaam karta hai
        _cached_jwt = access_token
        _jwt_expiry = now + 300
        return access_token, None
    except Exception as e:
        return None, {"step": "major_login", "error": str(e)}


def fetch_player_profile(uid: str, region: str = "IND"):
    """Step 3: Garena IND Server se UID ka asli Nickname aur Level nikalta hai"""
    jwt_token, err = get_game_jwt()
    if not jwt_token:
        return None, err

    # Region ke hisab se Garena server URL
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
    }

    # Garena API ko hex/protobuf payload chahiye hota hai—simple JSON + protobuf fallback
    try:
        # Varint encode UID for protobuf field 1 (tag 0x08) and field 2 = 1 (0x10 0x01)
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

        # AES-CBC encryption with Garena standard static key/iv
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad

        key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
        iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted_body = cipher.encrypt(pad(proto_payload, AES.block_size))

        headers["Content-Type"] = "application/octet-stream"
        res = requests.post(url, headers=headers, data=encrypted_body, timeout=12)

        if res.status_code == 200 and res.content:
            # Extract printable UTF-8 nickname strings from protobuf response
            raw = res.content
            nickname = extract_nickname_from_proto(raw)
            if nickname:
                return {
                    "uid": str(uid),
                    "nickname": nickname,
                    "region": region.upper(),
                }, None
        return None, {"status": res.status_code, "raw_len": len(res.content)}
    except Exception as e:
        return None, {"error": str(e)}


def extract_nickname_from_proto(data: bytes):
    """Protobuf binary response se player ka asli nickname parse karta hai"""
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
        if wire_type == 0:  # varint
            while i < n and (data[i] & 0x80):
                i += 1
            i += 1
        elif wire_type == 2:  # length-delimited (string or nested message)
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
                # Field 3 inside AccountInfoBasic is almost always nickname
                try:
                    text = chunk.decode("utf-8")
                    if (
                        2 <= len(text) <= 24
                        and all(c.isprintable() for c in text)
                        and not text.startswith("http")
                    ):
                        candidates.append((field_num, text))
                except Exception:
                    # Nested protobuf message—recurse inside it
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

    # Prioritize field 3 (Garena nickname field), otherwise first valid string
    for fnum, txt in candidates:
        if fnum == 3:
            return txt
    return candidates[0][1] if candidates else None


@app.route("/")
def home():
    return jsonify({
        "status": "online",
        "service": "LootVault Free Fire & FF MAX API",
        "guest_uid": GUEST_UID,
    })


@app.route("/player-info")
def player_info():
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
