from flask import Flask, request, jsonify
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import os
import base64
import json
from datetime import datetime, timezone, timedelta
import time
import my_pb2
import output_pb2
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, Optional

app = Flask(__name__)
SESSION = requests.Session()
KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

# Platform Mapping (Only 6 platforms as specified)
PLATFORM_MAP = {
    3: "Facebook",
    4: "Guest",
    5: "VK",
    8: "Google",
    10: "AppleId",
    11: "X (Twitter)"
}

def log_info(message):
    print(f"[INFO] {message}")

def log_error(message):
    print(f"[ERROR] {message}")

def log_debug(message):
    print(f"[DEBUG] {message}")

def convert_timestamp_to_human_readable(timestamp_seconds: int) -> Dict[str, Any]:
    """
    Convert Unix timestamp (in seconds) to human readable format in UTC and IST
    """
    try:
        # Convert to datetime object (UTC)
        utc_time = datetime.fromtimestamp(timestamp_seconds, tz=timezone.utc)
        
        # Convert to IST (UTC+5:30)
        ist_offset = timedelta(hours=5, minutes=30)
        ist_time = utc_time + ist_offset
        
        # Calculate time remaining
        current_time = int(time.time())
        time_remaining = timestamp_seconds - current_time
        
        # Convert to days, hours, minutes, seconds
        days = time_remaining // (24 * 3600)
        hours = (time_remaining % (24 * 3600)) // 3600
        minutes = (time_remaining % 3600) // 60
        seconds = time_remaining % 60
        
        # Check if expired
        is_expired = time_remaining <= 0
        
        return {
            "timestamp": timestamp_seconds,
            "utc_time": utc_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "ist_time": ist_time.strftime("%Y-%m-%d %H:%M:%S IST"),
            "time_remaining_seconds": time_remaining,
            "time_remaining_human": f"{days} days, {hours} hours, {minutes} minutes, {seconds} seconds" if time_remaining > 0 else "Expired",
            "is_expired": is_expired,
            "days_remaining": days if not is_expired else 0,
            "hours_remaining": hours if not is_expired else 0,
            "minutes_remaining": minutes if not is_expired else 0,
            "seconds_remaining": seconds if not is_expired else 0
        }
    except Exception as e:
        log_error(f"Error converting timestamp: {e}")
        return {
            "timestamp": timestamp_seconds,
            "utc_time": "Invalid timestamp",
            "ist_time": "Invalid timestamp",
            "time_remaining_seconds": 0,
            "time_remaining_human": "Invalid timestamp",
            "is_expired": True,
            "error": str(e)
        }

def get_token_inspect_data(access_token: str) -> Optional[Dict[str, Any]]:
    """Inspect access token and return user data with expiry time"""
    try:
        resp = SESSION.get(
            f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}",
            timeout=15,
            verify=False
        )
        data = resp.json()
        
        if 'open_id' in data and 'platform' in data and 'uid' in data:
            # Check for expiry_time in the response
            if 'expiry_time' in data:
                expiry_info = convert_timestamp_to_human_readable(data['expiry_time'])
                data['expiry_info'] = expiry_info
            
            # Also check for 'expires_in' (if provided in seconds from now)
            elif 'expires_in' in data:
                expires_at = int(time.time()) + data['expires_in']
                expiry_info = convert_timestamp_to_human_readable(expires_at)
                data['expiry_info'] = expiry_info
            
          
            
            return data
    except Exception as e:
        log_error(f"Error inspecting token: {e}")
    return None

def decode_jwt_token(jwt_token: str) -> Optional[Dict[str, Any]]:
    """Decode JWT token and return payload"""
    try:
        parts = jwt_token.split('.')
        if len(parts) != 3:
            return None
        
        payload = parts[1]
        padding = 4 - (len(payload) % 4)
        if padding != 4:
            payload += '=' * padding
        
        decoded_bytes = base64.urlsafe_b64decode(payload)
        decoded_str = decoded_bytes.decode('utf-8')
        payload_data = json.loads(decoded_str)
        
        # Convert JWT expiry time to human readable format
        if 'exp' in payload_data:
            expiry_info = convert_timestamp_to_human_readable(payload_data['exp'])
            payload_data['expiry_info'] = expiry_info
        
        # Also check for 'iat' (issued at)
        if 'iat' in payload_data:
            iat_info = convert_timestamp_to_human_readable(payload_data['iat'])
            payload_data['issued_at_info'] = iat_info
        
        return payload_data
    except Exception as e:
        log_error(f"Error decoding JWT token: {e}")
        return None

def extract_params_from_url(url: str) -> Dict[str, str]:
    """Extract parameters from help.garena.com URL"""
    try:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        result = {}
        if 'access_token' in params:
            result['access_token'] = params['access_token'][0]
        if 'region' in params:
            result['region'] = params['region'][0]
        if 'account_id' in params:
            result['game_uid'] = params['account_id'][0]
        if 'nickname' in params:
            result['nickname'] = params['nickname'][0]
        if 'game' in params:
            result['game'] = params['game'][0]
        if 'lang' in params:
            result['language'] = params['lang'][0]
            
        return result
    except Exception as e:
        log_error(f"Error extracting params from URL: {e}")
        return {}

def eat_to_access_token(eat_token: str) -> Dict[str, Any]:
    """Convert EAT token to access_token and user details"""
    try:
        # First, try to call the support callback
        callback_url = f"https://api-otrss.garena.com/support/callback/?access_token={eat_token}"
        
        response = SESSION.get(
            callback_url,
            allow_redirects=True,
            timeout=30,
            verify=False
        )
        
        # Check if we got redirected to help.garena.com
        if 'help.garena.com' in response.url:
            params = extract_params_from_url(response.url)
            
            if 'access_token' in params:
                # Inspect the access token to get platform info
                token_data = get_token_inspect_data(params['access_token'])
                
                if token_data:
                    platform_type = token_data.get('platform', 4)
                    platform_name = PLATFORM_MAP.get(platform_type, "Unknown")
                    
                    response_data = {
                        'success': True,
                        'eat_token': eat_token,
                        'access_token': params['access_token'],
                        'region': params.get('region'),
                        'game_uid': params.get('game_uid'),
                        'nickname': params.get('nickname'),
                        'game': params.get('game', 'FF'),
                        'language': params.get('language', 'en'),
                        'platform_type': platform_type,
                        'platform_name': platform_name,
                        'open_id': token_data.get('open_id'),
                        'uid': token_data.get('uid'),
                        
                    }
                    
                    # Add expiry info if available
                    if 'expiry_info' in token_data:
                        response_data['access_token_expiry'] = token_data['expiry_info']
                    
                    # Add create time info if available
                    
                    return response_data
        
        return {
            'success': False,
            'error': 'INVALID_EAT_TOKEN',
            'message': 'Unable to convert EAT token. Token may be invalid or expired.'
        }
        
    except Exception as e:
        log_error(f"Error converting EAT token: {e}")
        return {
            'success': False,
            'error': 'CONVERSION_ERROR',
            'message': str(e)
        }

def login(uid, access_token, open_id, platform_type):
    """Login and get JWT token"""
    log_debug(f"Starting login for UID {uid} with platform_type {platform_type}")
    url = "https://loginbp.ggblueshark.com/MajorLogin"
    
    game_data = my_pb2.GameData()
    game_data.timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    game_data.game_name = "Free Fire"
    game_data.game_version = 1
    game_data.version_code = "1.120.1"
    game_data.os_info = "iOS 18.4"
    game_data.device_type = "Handheld"
    game_data.network_provider = "Verizon Wireless"
    game_data.connection_type = "WIFI"
    game_data.screen_width = 1170
    game_data.screen_height = 2532
    game_data.dpi = "460"
    game_data.cpu_info = "Apple A15 Bionic"
    game_data.total_ram = 6144
    game_data.gpu_name = "Apple GPU (5-core)"
    game_data.gpu_version = "Metal 3"
    
    # Ensure uid is string
    game_data.user_id = str(uid)
    
    game_data.ip_address = "172.190.111.97"
    game_data.language = "en"
    game_data.open_id = str(open_id)
    game_data.access_token = str(access_token)
    game_data.platform_type = int(platform_type)
    
    # Convert all numeric fields to proper types
    game_data.field_99 = str(platform_type)
    game_data.field_100 = str(platform_type)
    
    serialized_data = game_data.SerializeToString()
    padded_data = pad(serialized_data, AES.block_size)
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    encrypted_data = cipher.encrypt(padded_data)
    
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/octet-stream",
        "Expect": "100-continue",
        "X-GA": "v1 1",
        "X-Unity-Version": "2018.4.11f1",
        "ReleaseVersion": "OB52",
        "Content-Length": str(len(encrypted_data))
    }
    
    try:
        response = SESSION.post(url, data=encrypted_data, headers=headers, timeout=30, verify=False)
        
        if response.status_code == 200:
            jwt_msg = output_pb2.Garena_420()
            jwt_msg.ParseFromString(response.content)
            
            if jwt_msg.token:
                log_debug(f"Login successful for UID {uid}, token: {jwt_msg.token[:10]}...")
                return jwt_msg.token
        else:
            error_text = response.content.decode().strip()
            log_debug(f"API MajorLogin returned status {response.status_code}: {error_text}")
            
            if error_text == "BR_PLATFORM_INVALID_PLATFORM":
                return {"error": "INVALID_PLATFORM", "message": "this account is registered on another platform"}
            elif error_text == "BR_GOP_TOKEN_AUTH_FAILED":
                return {"error": "INVALID_TOKEN", "message": "AccessToken invalid."}
            elif error_text == "BR_PLATFORM_INVALID_OPENID":
                return {"error": "INVALID_OPENID", "message": "OpenID invalid."}
                
    except Exception as e:
        log_error(f"UID {uid}: Error in JWT request - {e}")
    
    return None

@app.route('/')
def index():
    """API Home Page"""
    return jsonify({
        "success": True,
        "message": "Free Fire Token Converter API",
        "endpoints": {
            "/eat-to-access": "Convert EAT token to access_token and user details",
            "/access-to-jwt": "Convert access_token to JWT token",
            "/eat-to-jwt": "Convert EAT token directly to JWT token",
            "/platforms": "Get all supported platform types",
            "/check-expiry": "Check expiry time for any timestamp"
        },
        "features": {
            "shows_access_token_expiry": "Yes (UTC & IST)",
            "shows_time_remaining": "Yes (in seconds and human readable)",
            "shows_token_status": "Yes (expired/active)",
            "platforms_supported": "6 (Facebook, Guest, VK, Google, AppleId, X)"
        },
        "credits": {
            "developer": "@btcXbitcoin",
            "main_channel": "@mukeshhhhhk",
            "apis_channel": "@mukeshhhhhk"
        }
    })

@app.route('/eat-to-access', methods=['GET'])
def eat_to_access():
    """Convert EAT token to access_token and user details"""
    eat_token = request.args.get('eat_token')
    
    if not eat_token:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMETER",
            "message": "eat_token parameter is required"
        }), 400
    
    result = eat_to_access_token(eat_token)
    
    if result.get('success'):
        # Add current time for reference
        current_time = datetime.now(timezone.utc)
        current_ist = current_time + timedelta(hours=5, minutes=30)
        
        result['current_time'] = {
            "utc": current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "ist": current_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
            "timestamp": int(time.time())
        }
        
        # Add credits to response
        result['credits'] = {
            "developer": "@btcXbitcoin",
            "main_channel": "@mukeshhhhhk",
            "apis_channel": "@mukeshhhhhk"
        }
    
    return jsonify(result)

@app.route('/access-to-jwt', methods=['GET'])
def access_to_jwt():
    """Convert access_token directly to JWT token, using the same response format as /eat-to-jwt."""
    access_token = request.args.get('access_token')

    if not access_token:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMETER",
            "message": "access_token parameter is required"
        }), 400

    # Inspect the access token to obtain the UID, OpenID and platform.
    token_data = get_token_inspect_data(access_token)
    if not token_data:
        return jsonify({
            "success": False,
            "error": "INVALID_ACCESS_TOKEN",
            "message": "Unable to inspect access_token. It may be invalid or expired."
        }), 400

    uid = token_data.get('uid')
    open_id = token_data.get('open_id')
    platform_type = token_data.get('platform', 4)

    if not uid or not open_id:
        return jsonify({
            "success": False,
            "error": "INCOMPLETE_TOKEN_DATA",
            "message": "The token inspection response did not contain UID and OpenID."
        }), 400

    try:
        platform_type_int = int(platform_type)
    except (TypeError, ValueError):
        platform_type_int = 4

    uid_str = str(uid)
    open_id_str = str(open_id)

    jwt_token = login(uid_str, access_token, open_id_str, platform_type_int)

    if isinstance(jwt_token, dict) and 'error' in jwt_token:
        return jsonify({
            "success": False,
            "error": jwt_token.get("error"),
            "message": jwt_token.get("message")
        }), 400

    if not jwt_token:
        return jsonify({
            "success": False,
            "error": "JWT_GENERATION_FAILED",
            "message": "Failed to generate JWT token"
        }), 500

    decoded_token = decode_jwt_token(jwt_token)
    platform_name = PLATFORM_MAP.get(platform_type_int, "Unknown")

    current_time = datetime.now(timezone.utc)
    current_ist = current_time + timedelta(hours=5, minutes=30)

    response_data = {
        "success": True,
        "access_token": access_token,
        "jwt_token": jwt_token,
        "decoded_jwt": decoded_token if decoded_token else {},
        "user_details": {
            "platform_type": platform_type_int,
            "platform_name": platform_name,
            "open_id": open_id_str,
            "uid": uid_str
        },
        "current_time": {
            "utc": current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "ist": current_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
            "timestamp": int(time.time())
        },
        "credits": {
            "developer": "@btcXbitcoin",
            "main_channel": "@mukeshhhhhk",
            "tag": "api_dev"
        }
    }

    if 'expiry_info' in token_data:
        response_data['access_token_expiry'] = token_data['expiry_info']

    if decoded_token and 'expiry_info' in decoded_token:
        response_data['jwt_expiry'] = decoded_token['expiry_info']

    return jsonify(response_data)


@app.route('/eat-to-jwt', methods=['GET'])
def direct_eat_to_jwt():
    """Convert EAT token directly to JWT token"""
    eat_token = request.args.get('eat_token')
    
    if not eat_token:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMETER",
            "message": "eat_token parameter is required"
        }), 400
    
    # First convert EAT to access_token
    eat_result = eat_to_access_token(eat_token)
    
    if not eat_result.get('success'):
        return jsonify(eat_result), 400
    
    access_token = eat_result.get('access_token')
    platform_type = eat_result.get('platform_type')
    open_id = eat_result.get('open_id')
    uid = eat_result.get('uid')
    
    # Convert to proper types
    uid_str = str(uid) if uid else ""
    platform_type_int = int(platform_type) if platform_type else 4
    open_id_str = str(open_id) if open_id else ""
    
    # Now convert access_token to JWT
    jwt_token = login(uid_str, access_token, open_id_str, platform_type_int)
    
    if isinstance(jwt_token, dict) and 'error' in jwt_token:
        return jsonify({
            "success": False,
            "error": jwt_token.get("error"),
            "message": jwt_token.get("message")
        }), 400
    
    if not jwt_token:
        return jsonify({
            "success": False,
            "error": "JWT_GENERATION_FAILED",
            "message": "Failed to generate JWT token"
        }), 500
    
    # Decode JWT token
    decoded_token = decode_jwt_token(jwt_token)
    
    # Get platform name
    platform_name = PLATFORM_MAP.get(platform_type_int, "Unknown")
    
    # Add current time for reference
    current_time = datetime.now(timezone.utc)
    current_ist = current_time + timedelta(hours=5, minutes=30)
    
    # Prepare response
    response = {
        "success": True,
        "eat_token": eat_token,
        "access_token": access_token,
        "jwt_token": jwt_token,
        "decoded_jwt": decoded_token if decoded_token else {},
        "user_details": {
            "region": eat_result.get('region'),
            "game_uid": eat_result.get('game_uid'),
            "nickname": eat_result.get('nickname'),
            "platform_type": platform_type_int,
            "platform_name": platform_name,
            "open_id": open_id_str,
            "uid": uid_str,
            
        },
        "current_time": {
            "utc": current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "ist": current_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
            "timestamp": int(time.time())
        },
        "credits": {
            "developer": "@@btcXbitcoin",
            "main_channel": "@mukeshhhhhk",
            "tag": "api_dev"
        }
    }
    
    # Add access token expiry info if available
    if 'access_token_expiry' in eat_result:
        response['access_token_expiry'] = eat_result['access_token_expiry']
    
    # Add create time info if available
    
    
    # Add JWT expiry info if available
    if decoded_token and 'expiry_info' in decoded_token:
        response['jwt_expiry'] = decoded_token['expiry_info']
    
    return jsonify(response)

@app.route('/platforms', methods=['GET'])
def get_platforms():
    """Get all supported platform types"""
    return jsonify({
        "success": True,
        "platforms": PLATFORM_MAP,
        "total_platforms": len(PLATFORM_MAP),
        "note": "Only 6 platforms are supported as specified",
        "credits": {
            "developer": "@btcXbitcoin",
            "main_channel": "@mukeshhhhhk",
            "apis_channel": "@mukeshhhhhk"
        }
    })

@app.route('/check-expiry', methods=['GET'])
def check_expiry():
    """Check expiry time for a timestamp"""
    timestamp = request.args.get('timestamp')
    
    if not timestamp:
        return jsonify({
            "success": False,
            "error": "MISSING_PARAMETER",
            "message": "timestamp parameter is required (in seconds)"
        }), 400
    
    try:
        timestamp_int = int(timestamp)
        expiry_info = convert_timestamp_to_human_readable(timestamp_int)
        
        # Add current time for reference
        current_time = datetime.now(timezone.utc)
        current_ist = current_time + timedelta(hours=5, minutes=30)
        
        return jsonify({
            "success": True,
            "input_timestamp": timestamp_int,
            "expiry_info": expiry_info,
            "current_time": {
                "utc": current_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "ist": current_ist.strftime("%Y-%m-%d %H:%M:%S IST"),
                "timestamp": int(time.time())
            },
            "credits": {
                "developer": "@btcXbitcoin",
                "main_channel": "@mukeshhhhhk",
                "apis_channel": "@mukeshhhhhk",
                "note": "API provided by btc Free Fire Team"
            }
        })
    except ValueError:
        return jsonify({
            "success": False,
            "error": "INVALID_TIMESTAMP",
            "message": "Timestamp must be a valid integer"
        }), 400

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "success": False,
        "error": "NOT_FOUND",
        "message": "Endpoint not found"
    }), 404

@app.errorhandler(500)
def server_error(error):
    return jsonify({
        "success": False,
        "error": "SERVER_ERROR",
        "message": "Internal server error"
    }), 500

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8000))
    log_info(f'Starting API server on port {port}')
    app.run(host='0.0.0.0', port=port, debug=True)