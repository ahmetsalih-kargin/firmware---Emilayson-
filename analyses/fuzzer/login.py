import requests
from hashlib import md5
import base64
import time
import math
from urllib.parse import urlsplit

trans_5C = "".join(chr(x ^ 0x5C) for x in range(256))
trans_36 = "".join(chr(x ^ 0x36) for x in range(256))
blocksize = md5().block_size

# dlink default is 'admin'/'' but password not be null
BASIC_CRED = {
    "asus": (b"admin", b"admin"),
    "belkin": (b"admin", b""),
    "dlink": (b"admin", b""),
    "netgear": (b"admin", b"password"),
    "linksys": (b"admin", b"admin"),
    "tplink": (b"admin", b"admin"),
    "trendnet": (b"admin", b""),
    "zyxel": (b"admin", b"1234"),
}
CRED = {"dlink": ["admin", "admin"]}
PRIVATE_KEY = ""
MAX_REDIRECTS = 5


def origin(url):
    parts = urlsplit(url)
    return parts.scheme, parts.netloc if ":" in parts.netloc else parts.netloc + ":80"


def request(method, url, session=None, **kwargs):
    """requests.request, or that of session, but it follows a redirect only to the
    scheme, host and port of url (login pages answer 302). The firmware answers here:
    with `307 Location: http://127.0.0.1/` we would send the payload, as root, to a
    service of the host or to the LAN."""
    if session is None:
        with requests.Session() as session:
            return request(method, url, session, **kwargs)
    r = session.request(method, url, allow_redirects=False, **kwargs)
    for _ in range(MAX_REDIRECTS):
        if r.next is None or origin(r.next.url) != origin(url):
            break
        r = session.send(r.next, timeout=kwargs.get("timeout"), allow_redirects=False)
    return r


def hmac_md5(key, msg):
    if len(key) > blocksize:
        key = md5(key).digest()
    key = str(key) + "\x00" * (blocksize - len(key))

    o_key_pad = key.translate(trans_5C).encode()
    i_key_pad = key.translate(trans_36).encode()
    return md5(o_key_pad + md5(i_key_pad + msg.encode()).digest())


def HNAP_AUTH(SOAPAction, privateKey):
    b = math.floor(int(time.time())) % 2000000000
    b = str(b)[:-2]
    h = (
        hmac_md5(privateKey, b + '"http://purenetworks.com/HNAP1/' + SOAPAction + '"')
        .hexdigest()
        .upper()
    )
    return h + " " + b


def check_login_type(ip):
    headers = requests.utils.default_headers()
    headers[
        "User-Agent"
    ] = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; Touch; rv:11.0) like Gecko"
    # headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
    headers["Referer"] = "http://" + ip
    try:
        r = request("get", "http://" + ip, headers=headers)
    except:
        return "connction error"

    if r.status_code == 401:
        return "basic"
    elif r.text.find("/info/Login.html") != -1:  # dlink hnap
        return "dlink_hnap"
    elif (
        r.text.find("log_pass") != -1 or r.text.find("login_auth.asp") != -1
    ):  # dlink normal login
        return "dlink_asp"
    elif r.text.find("setup_top.htm") != -1:
        return "belkin"
    elif (
        r.text.find("location.replace('login.htm')") != -1
        or r.text.find("login.ccp") != -1
    ):
        return "trendnet_ccp"
    else:
        return "unknown"


def get_session(brand, ip):
    s = requests.Session()
    login_type = check_login_type(ip)
    if login_type == "basic":
        s.auth = BASIC_CRED[brand]
        return login_type, s

    elif login_type == "dlink_asp":
        username, password = BASIC_CRED[brand]
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        headers["Cache-Control"] = "max-age=0"
        payload = {
            "html_response_page": "login_fail.asp",
            "login_name": "YWRtaW4A",
            "login_pass": "",
            "graph_id": "d360e",
            "log_pass": "",
            "graph_code": "",
            "Login": "Log In",
        }
        request("post", "http://{}/login.cgi".format(ip), s, headers=headers, data=payload)
        return login_type, s

    elif login_type == "dlink_hnap":
        username, password = CRED[brand]
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["SOAPAction"] = '"http://purenetworks.com/HNAP1/Login"'
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip + "/info/Login.html"
        headers["Content-Type"] = "text/xml; charset=UTF-8"
        headers["X-Requested-With"] = "XMLHttpRequest"

        payload = '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Login xmlns="http://purenetworks.com/HNAP1/"><Action>request</Action><Username>Admin</Username><LoginPassword></LoginPassword><Captcha></Captcha></Login></soap:Body></soap:Envelope>'
        r = request("post", "http://" + ip + "/HNAP1/", headers=headers, data=payload)
        data = r.text

        challenge = str(data[data.find("<Challenge>") + 11 : data.find("</Challenge>")])
        cookie = str(data[data.find("<Cookie>") + 8 : data.find("</Cookie>")])
        publicKey = str(data[data.find("<PublicKey>") + 11 : data.find("</PublicKey>")])

        PRIVATE_KEY = hmac_md5(publicKey + password, challenge).hexdigest().upper()
        md5_password = hmac_md5(PRIVATE_KEY, challenge).hexdigest().upper()

        cookies = {"uid": cookie}
        headers["HNAP_AUTH"] = HNAP_AUTH("Login", PRIVATE_KEY)
        payload = (
            '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Login xmlns="http://purenetworks.com/HNAP1/"><Action>login</Action><Username>Admin</Username><LoginPassword>'
            + md5_password
            + "</LoginPassword><Captcha></Captcha></Login></soap:Body></soap:Envelope>"
        )
        request(
            "post", "http://" + ip + "/HNAP1/", headers=headers, data=payload, cookies=cookies
        )
        return login_type, cookies

    elif login_type == "belkin":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        headers["Cache-Control"] = "max-age=0"
        payload = {
            "totalMSec": "1539994224.535",
            "pws": "d41d8cd98f00b204e9800998ecf8427e",
            "arc_action": "login",
            "pws_temp": "",
            "action": "Submit",
        }
        request("post", "http://" + ip + "/login.cgi", s, headers=headers, data=payload)
        return login_type, s

    elif login_type == "trendnet_ccp":
        headers = requests.utils.default_headers()
        headers[
            "User-Agent"
        ] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36"
        headers["Origin"] = "http://" + ip
        headers["Referer"] = "http://" + ip
        payload = {
            "totalMSec": "1539994224.535",
            "pws": "d41d8cd98f00b204e9800998ecf8427e",
            "arc_action": "login",
            "pws_temp": "",
            "action": "Submit",
        }
        payload = {
            "html_response_page": "login_fail.htm",
            "login_name": "",
            "username": "admin",
            "password": "admin",
            "curr_language": "",
            "login_n": "admin",
            "login_pass": "admin",
            "lang_select": "0",
            "login": "Login",
        }
        r = request("post", "http://" + ip + "/login.ccp", s, headers=headers, data=payload)
        return login_type, s

    else:
        return login_type, s
