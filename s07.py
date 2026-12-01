import json, os, base64, zlib, hmac, hashlib, time, ssl, urllib.request
from base.spider import Spider

_B = "http://103.45.132.22:19987/app/bn"
_CTX = ssl._create_unverified_context()
_HDR = {"Content-Type": "application/x-protobuf", "User-Agent": "okhttp/4.12.0", "Connection": "close"}
_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_A = _P - 3
_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def _pv(v):
    o = b""
    while v & ~0x7F:
        o += bytes([(v & 0x7F) | 0x80])
        v >>= 7
    return o + bytes([v])


def _v(f, v):
    return _pv(f << 3) + _pv(v)


def _b(f, d):
    return _pv((f << 3) | 2) + _pv(len(d)) + d


def _pp(d):
    o = []
    i = 0
    n = len(d)
    while i < n:
        t = 0
        s = 0
        while True:
            x = d[i]
            i += 1
            t |= (x & 0x7F) << s
            s += 7
            if not (x & 0x80):
                break
        f = t >> 3
        w = t & 7
        if w == 0:
            v = 0
            s = 0
            while True:
                x = d[i]
                i += 1
                v |= (x & 0x7F) << s
                s += 7
                if not (x & 0x80):
                    break
            o.append((f, 0, v))
        elif w == 2:
            ln = 0
            s = 0
            while True:
                x = d[i]
                i += 1
                ln |= (x & 0x7F) << s
                s += 7
                if not (x & 0x80):
                    break
            o.append((f, 2, d[i:i + ln]))
            i += ln
        elif w == 5:
            o.append((f, 5, int.from_bytes(d[i:i + 4], "little")))
            i += 4
        elif w == 1:
            o.append((f, 1, int.from_bytes(d[i:i + 8], "little")))
            i += 8
        else:
            raise ValueError("wt")
    return o


def _gm8(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        h = a & 0x80
        a = (a << 1) & 0xFF
        if h:
            a ^= 0x1B
        b >>= 1
    return p


def _rl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _mksb():
    iv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gm8(i, j) == 1:
                iv[i] = j
                break
    return [iv[i] ^ _rl8(iv[i], 1) ^ _rl8(iv[i], 2) ^ _rl8(iv[i], 3) ^ _rl8(iv[i], 4) ^ 0x63 for i in range(256)]


_S = _mksb()
_IS = [0] * 256
for _i, _x in enumerate(_S):
    _IS[_x] = _i
_RC = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]


def _ek(k):
    nk = len(k) // 4
    nr = nk + 6
    w = [list(k[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_S[x] for x in t]
            t[0] ^= _RC[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_S[x] for x in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _st(b):
    return [list(b[i::4]) for i in range(4)]


def _fs(s):
    o = bytearray(16)
    for c in range(4):
        for r in range(4):
            o[4 * c + r] = s[r][c]
    return bytes(o)


def _ark(s, w, n):
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[n * 4 + c][r]


def _eb(bl, w, nr):
    s = _st(bl)
    _ark(s, w, 0)
    for n in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                s[r][c] = _S[s[r][c]]
        for r in range(1, 4):
            s[r] = s[r][r:] + s[r][:r]
        if n != nr:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gm8(a[0], 2) ^ _gm8(a[1], 3) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _gm8(a[1], 2) ^ _gm8(a[2], 3) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _gm8(a[2], 2) ^ _gm8(a[3], 3)
                s[3][c] = _gm8(a[0], 3) ^ a[1] ^ a[2] ^ _gm8(a[3], 2)
        _ark(s, w, n)
    return _fs(s)


def _db(bl, w, nr):
    s = _st(bl)
    _ark(s, w, nr)
    for n in range(nr - 1, -1, -1):
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r]
        for r in range(4):
            for c in range(4):
                s[r][c] = _IS[s[r][c]]
        _ark(s, w, n)
        if n != 0:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _gm8(a[0], 14) ^ _gm8(a[1], 11) ^ _gm8(a[2], 13) ^ _gm8(a[3], 9)
                s[1][c] = _gm8(a[0], 9) ^ _gm8(a[1], 14) ^ _gm8(a[2], 11) ^ _gm8(a[3], 13)
                s[2][c] = _gm8(a[0], 13) ^ _gm8(a[1], 9) ^ _gm8(a[2], 14) ^ _gm8(a[3], 11)
                s[3][c] = _gm8(a[0], 11) ^ _gm8(a[1], 13) ^ _gm8(a[2], 9) ^ _gm8(a[3], 14)
    return _fs(s)


def _cbc_e(k, iv, d):
    w, nr = _ek(k)
    o = b""
    p = iv
    for i in range(0, len(d), 16):
        p = _eb(bytes(x ^ y for x, y in zip(d[i:i + 16], p)), w, nr)
        o += p
    return o


def _cbc_d(k, iv, d):
    w, nr = _ek(k)
    o = b""
    p = iv
    for i in range(0, len(d), 16):
        bl = d[i:i + 16]
        o += bytes(x ^ y for x, y in zip(_db(bl, w, nr), p))
        p = bl
    return o


def _gf(x, y):
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _gh(h, c):
    x = 0
    for i in range(0, len(c), 16):
        bl = c[i:i + 16]
        if len(bl) < 16:
            bl = bl + b"\x00" * (16 - len(bl))
        x = _gf(x ^ int.from_bytes(bl, "big"), h)
    return _gf(x ^ (len(c) * 8), h)


def _gcm_e(k, iv, pt):
    w, nr = _ek(k)
    h = int.from_bytes(_eb(b"\x00" * 16, w, nr), "big")
    j = iv + b"\x00\x00\x00\x01"
    c = int.from_bytes(j, "big")
    ct = b""
    for i in range(0, len(pt), 16):
        c = (c & ~0xFFFFFFFF) | ((c + 1) & 0xFFFFFFFF)
        ks = _eb(c.to_bytes(16, "big"), w, nr)
        ct += bytes(a ^ b for a, b in zip(pt[i:i + 16], ks))
    return ct + (_gh(h, ct) ^ int.from_bytes(_eb(j, w, nr), "big")).to_bytes(16, "big")


def _gcm_d(k, iv, ct):
    w, nr = _ek(k)
    ct = ct[:-16]
    j = iv + b"\x00\x00\x00\x01"
    c = int.from_bytes(j, "big")
    pt = b""
    for i in range(0, len(ct), 16):
        c = (c & ~0xFFFFFFFF) | ((c + 1) & 0xFFFFFFFF)
        ks = _eb(c.to_bytes(16, "big"), w, nr)
        pt += bytes(a ^ b for a, b in zip(ct[i:i + 16], ks))
    return pt


def _ea(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        l = ((3 * x1 * x1 + _A) * pow(2 * y1, _P - 2, _P)) % _P
    else:
        l = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (l * l - x1 - x2) % _P
    return (x3, (l * (x1 - x3) - y1) % _P)


def _em(k, p):
    r = None
    while k:
        if k & 1:
            r = _ea(r, p)
        p = _ea(p, p)
        k >>= 1
    return r


_PID = {"NBY": 25, "rose": 22, "qsvip": 26, "CO4K": 22, "covip": 22, "NB4K": 40, "KZNB": 41, "newxfyun": 38, "pylg": 39, "mgtv": 22, "JD4K": 32, "qq": 22}
_CAND = (32, 25, 22, 36, 42, 26, 40, 41, 38, 39, 23, 33, 34, 35, 30, 28, 27)
_DCT = ("dyttm3u8", "bfzym3u8", "lzm3u8", "ffm3u8", "cctv", "beiyong")
_CAT = (
    # ★ 首页默认落地 tab = 本表第一项（当前「推荐」）；如无明确需求，禁止改动本表顺序。
    #   当前顺序：推荐(落地) → 电视剧 → 电影 → 综艺 → 动漫 → 短剧 → 纪录片 → 直播 → 其他。
    #   注：壳端另有自带「推荐」tab（读 homeVideoContent，本源已置空）；若与本项重名重复，见 D 节备注。
    ("推荐", 48, (("今日最受欢迎影剧", 48), ("热门综合", 7))),
    ("电视剧", 9, (("全部剧集", 9), ("本周大陆剧排行榜", 34), ("本周美剧排行榜", 35), ("本周韩剧排行榜", 36), ("本周英剧排行榜", 37), ("本周日剧排行榜", 38), ("本周泰剧排行榜", 39), ("本周印度剧排行榜", 40), ("本周香港剧排行榜", 41), ("本周台湾剧排行榜", 42), ("本周西班牙排行榜", 43), ("本周法剧排行榜", 44), ("本周俄罗斯剧排行榜", 45), ("国剧新片榜", 29), ("韩剧新片榜", 30), ("美剧新片榜", 31), ("日剧新片榜", 32), ("泰剧新片榜", 33), ("美剧人气榜", 67), ("韩剧人气榜", 68), ("日剧热度榜", 69), ("海外剧人气榜", 80))),
    ("电影", 8, (("全部电影", 8), ("豆瓣高分电影Top250", 65), ("海外电影上升榜", 79), ("今日最热门电影", 50))),
    ("综艺", 10, (("全部综艺", 10), ("海外综艺热度飙升榜", 75), ("今日最热门综艺", 57))),
    ("动漫", 11, (("全部动漫", 11), ("最受欢迎的日漫", 72), ("少儿带娃必看榜", 73), ("今日最热门动漫", 59))),
    ("短剧", 12, (("全部短剧", 12), ("今日最热门短剧", 61))),
    ("纪录片", 46, (("本周纪录片排行榜", 46),)),
    ("直播", 64, (("直播频道", 64),)),
    ("其他", 47, (("本周其他排行榜", 47),)),
)

# v9.29 封面回退（实测依据）：下列图床在本网络不可达——https 连接被重置(RST)、
# http 只返回 HTML 警示页（非图片魔数），同源镜像与第三方图片代理均无效；
# 而详情接口 f13/f14/f15 的封面（腾讯/爱奇艺/优酷/华视等）实测 7/7 可达。
# 命中坏图床的条目改为：先取条目自带 f7（0 额外请求）→ 再取详情封面（1 次 RPC）。
# 如不需要此行为，把 _PIC_FIX 置 False 即可整体关闭（源码逻辑其余不受影响）。
_PIC_FIX = True
_PICBAD = ("img.lzipic.com", "fffgood.com", "image.tmdb.org")
_PICCACHE = {}


class Spider(Spider):
    def getName(self):
        return "咕噜咕噜"

    def init(self, extend=""):
        self._k = None
        self._sid = None
        self._c = {}

    def _post(self, data, hd):
        r = urllib.request.Request(_B + "/v2", data=data, headers=hd, method="POST")
        with urllib.request.urlopen(r, timeout=25, context=_CTX) as f:
            return f.read()

    def _hs(self):
        pv = int.from_bytes(os.urandom(32), "big") % _N
        pb = _em(pv, (_GX, _GY))
        pub = b"\x04" + pb[0].to_bytes(32, "big") + pb[1].to_bytes(32, "big")
        inn = _v(1, 0) + _v(2, 1) + _v(3, 1)
        out = _b(1, pub) + _b(2, b"1.0.0") + _b(3, inn)
        ka = os.urandom(16).hex().encode()
        c = zlib.compress(out, 5)
        n = 16 - (len(c) % 16)
        c += bytes([n]) * n
        iv = os.urandom(16)
        pay = base64.b64encode(iv + _cbc_e(ka, iv, c))
        hd = dict(_HDR)
        hd["Content-Length"] = str(len(pay))
        hd["X-Handshake-Key"] = ka.decode()
        rb = self._post(pay, hd)
        dc = base64.b64decode(rb + b"=" * (-len(rb) % 4))
        pt = _cbc_d(ka, dc[:16], dc[16:])
        m = pt[-1]
        if 1 <= m <= 16:
            pt = pt[:-m]
        sid = None
        sp = None
        for f, w, v in _pp(zlib.decompress(pt)):
            if f == 1 and w == 2:
                sid = v.decode()
            if f == 2 and w == 2:
                sp = v
        sx = int.from_bytes(sp[1:33], "big")
        sy = int.from_bytes(sp[33:65], "big")
        sh = _em(pv, (sx, sy))[0].to_bytes(32, "big")
        h1 = hmac.new(sid.encode(), sh, hashlib.sha256).digest()
        buf = b""
        pr = b""
        i = 1
        while len(buf) < 32:
            pr = hmac.new(h1, pr + b"v2-session" + bytes([i]), hashlib.sha256).digest()
            buf += pr
            i += 1
        self._sid = sid
        self._k = buf[:32]

    def _rpc(self, op, sub, pay):
        for _ in range(2):
            if not self._k:
                try:
                    self._hs()
                except Exception:
                    return None
            rid = int(time.time() * 1000)
            body = _v(1, rid) + _v(2, op) + _v(3, sub) + _b(4, b"") + _b(5, b"") + _b(6, pay) + _v(7, int(time.time() * 1000))
            co = zlib.compressobj(6, zlib.DEFLATED, -15)
            cmp = co.compress(body) + co.flush()
            iv = os.urandom(12)
            outer = _v(1, rid) + _b(2, iv + _gcm_e(self._k, iv, cmp))
            hd = dict(_HDR)
            hd["Content-Length"] = str(len(outer))
            hd["X-Session-Id"] = self._sid
            hd["X-Player-Page-Protection"] = "1"
            try:
                rb = self._post(outer, hd)
            except Exception:
                rb = None
            if not rb:
                self._k = None
                continue
            try:
                enc = None
                for f, w, v in _pp(rb):
                    if f == 2 and w == 2:
                        enc = v
                if enc is None or len(enc) < 28:
                    return None
                return zlib.decompressobj(-15).decompress(_gcm_d(self._k, enc[:12], enc[12:]))
            except Exception:
                self._k = None
        return None

    def _body(self, r):
        if not r:
            return None
        for f, w, v in _pp(r):
            if f == 4 and w == 2:
                return v
        return None

    def _fld(self, it):
        m = {}
        for f, w, v in it:
            m.setdefault(f, []).append((w, v))
        return m

    def _str(self, m, f):
        x = m.get(f)
        if not x:
            return ""
        for w, v in x:
            if w == 2:
                try:
                    return v.decode()
                except Exception:
                    return ""
        return ""

    def _ent(self, data):
        out = []

        def w(b, d):
            if d > 7:
                return
            try:
                it = _pp(b)
            except Exception:
                return
            m = self._fld(it)
            if 1 in m and m[1][0][0] == 0 and m[1][0][1] > 1000 and 3 in m and m[3][0][0] == 2:
                out.append(m)
                return
            for f, wt, v in it:
                if wt == 2 and len(v) > 0:
                    w(v, d + 1)

        w(data, 0)
        return out

    def _pic_host(self, u):
        # v9.29：取封面 URL 主机名（小写，忽略端口/query），用于坏图床判定
        try:
            return u.split("://", 1)[-1].split("/", 1)[0].split("?")[0].lower()
        except Exception:
            return ""

    def _pic_bad(self, u):
        # v9.29：是否命中不可达图床名单 _PICBAD
        return bool(u) and u.startswith("http") and self._pic_host(u) in _PICBAD

    def _cover(self, vid):
        # v9.29：坏图床条目的封面回退——详情接口取第一个非坏图床封面（13/14/15），按 id 缓存
        k = str(vid)
        if k in _PICCACHE:
            return _PICCACHE[k]
        u = ""
        try:
            d = self._body(self._rpc(3, 62, _v(1, int(vid)) + _b(4, b"APP_PLATFORM_ANDROID_TV") + _v(5, 1)))
            if d:
                f = self._fld(_pp(d))
                for n in (13, 14, 15):
                    s2 = self._str(f, n)
                    if s2.startswith("http") and not self._pic_bad(s2):
                        u = s2
                        break
        except Exception:
            u = ""
        if len(_PICCACHE) < 500:
            _PICCACHE[k] = u
        return u

    def _pic(self, m, vid):
        # v9.29：封面取值 = f6；f6 落坏图床时先试自带 f7（0 额外请求），再试详情封面，
        # 都不行则退回原图（保证不劣化）。_PIC_FIX=False 时行为与旧版一致。
        u = self._str(m, 6)
        if not _PIC_FIX or not self._pic_bad(u):
            return u
        alt = self._str(m, 7)
        if alt.startswith("http") and not self._pic_bad(alt):
            return alt
        return self._cover(vid) or u

    def _vod(self, m):
        yr = ""
        if 2 in m and m[2][0][0] == 0:
            yr = str(m[2][0][1])
        ar = []
        for w, v in m.get(14, []):
            if w == 2:
                ar.append(v.decode("utf-8", "replace"))
        dr = []
        for w, v in m.get(15, []):
            if w == 2:
                dr.append(v.decode("utf-8", "replace"))
        tg = []
        for w, v in m.get(17, []):
            if w == 2:
                tg.append(v.decode("utf-8", "replace"))
        return {"vod_id": str(m[1][0][1]), "vod_name": self._str(m, 3), "vod_pic": self._pic(m, str(m[1][0][1])),
                "vod_year": yr, "vod_remarks": self._str(m, 11), "vod_actor": ",".join(ar[:6]),
                "vod_director": ",".join(dr[:3]), "vod_area": self._str(m, 16),
                "vod_content": self._str(m, 20), "type_name": ",".join(tg[:3]),
                "vod_play_from": "", "vod_play_url": ""}

    def _mods(self, d):
        out = []
        for f, w, v in _pp(d):
            if f == 1 and w == 2:
                m = self._fld(_pp(v)) if v else {}
                if 1 in m and 2 in m:
                    out.append((str(m[1][0][1]), m[2][0][1].decode("utf-8", "replace")))
        return out

    def homeContent(self, filter):
        cls = []
        flt = {}
        try:
            for nm, did, subs in _CAT:
                cls.append({"type_id": str(did), "type_name": nm})
                if len(subs) > 1:
                    flt[str(did)] = [{"key": "sub", "name": "分类", "value": [{"n": n, "v": str(i)} for n, i in subs]}]
            known = set()
            for _nm, _did, _subs in _CAT:
                known.add(str(_did))
                for _n, _i in _subs:
                    known.add(str(_i))
            d = self._body(self._rpc(3, 74, b""))
            if d:
                for cid, nm in self._mods(d):
                    if cid not in known:
                        cls.append({"type_id": cid, "type_name": nm})
        except Exception:
            pass
        return {"class": cls, "filters": flt, "list": []}

    def homeVideoContent(self):
        # v9.28：按需求清空首页推荐流——不发起任何 RPC，直接返回空列表。
        # 恢复方式：换回「取模块 48(推荐) 的 75 号接口前 18 条」实现（见预改备份 gulu_pre_nofeed.py.bak）。
        return {"list": []}

    def categoryContent(self, tid, pg, filter, extend):
        lst = []
        pc = 1
        mid = tid
        try:
            for src in (extend, filter):
                if isinstance(src, dict):
                    for k in ("sub", "type", "cid", "id", "class"):
                        if src.get(k):
                            mid = str(src.get(k)).split("$")[0].split("|")[0]
                            break
                if str(mid) != str(tid):
                    break
            mid = int(mid)
        except Exception:
            mid = int(tid)
        try:
            d = self._body(self._rpc(3, 75, _v(1, mid) + _v(2, int(pg))))
            if d:
                for f, w, v in _pp(d):
                    if f == 2 and w == 2:
                        for f2, w2, v2 in _pp(v):
                            if f2 == 2 and w2 == 2:
                                for f3, w3, v3 in _pp(v2):
                                    if f3 == 3 and w3 == 0 and v3 > 1:
                                        pc = v3
                for m in self._ent(d):
                    lst.append(self._vod(m))
        except Exception:
            pass
        if not lst:
            pc = 1
        return {"page": int(pg), "pagecount": pc, "limit": len(lst), "total": len(lst), "list": lst}

    def searchContent(self, key, quick, pg=1):
        lst = []
        try:
            pl = _b(1, key.encode()) + _v(2, int(pg)) + _v(3, 20) + _b(5, _v(1, 1) + _v(2, 1))
            d = self._body(self._rpc(3, 61, pl))
            if d:
                for m in self._ent(d):
                    lst.append(self._vod(m))
        except Exception:
            pass
        if not lst:
            lst = self._cache_search(key)
        return {"page": int(pg), "pagecount": 1, "limit": len(lst), "total": len(lst), "list": lst}

    def _cache_search(self, key):
        if not self._c:
            return []
        k = key.strip().lower()
        out = []
        for v in self._c.values():
            if k in v["vod_name"].lower() and len(out) < 30:
                out.append(v)
        return out

    def detailContent(self, ids):
        vid = ids[0] if isinstance(ids, list) else ids
        vod = {"vod_id": str(vid), "vod_name": "", "vod_pic": "", "vod_year": "", "vod_area": "",
               "vod_actor": "", "vod_director": "", "vod_content": "", "type_name": "",
               "vod_remarks": "", "vod_play_from": "", "vod_play_url": ""}
        try:
            d = self._body(self._rpc(3, 62, _v(1, int(vid)) + _b(4, b"APP_PLATFORM_ANDROID_TV") + _v(5, 1)))
            if not d:
                return {"list": [vod]}
            it = _pp(d)
            m = self._fld(it)
            vod["vod_name"] = self._str(m, 5)
            vod["vod_pic"] = self._str(m, 13)
            tg = []
            for w, v in m.get(12, []):
                if w == 2:
                    tg.append(v.decode("utf-8", "replace"))
            vod["type_name"] = ",".join(tg[:4])
            ar = []
            for w, v in m.get(17, []):
                if w == 2:
                    ar.append(v.decode("utf-8", "replace"))
            vod["vod_actor"] = ",".join(ar[:8])
            # 简介：显式字段优先 —— f71=HTML 完整简介（去标签）→ f21=纯文本短简介；
            # 兜底启发式必须带「汉字占比」闸门：否则 f75 播放线路块（最大 7 KB 的协议数据）
            # 会被「最长字符串」规则误选，壳端显示成 rose_xxx 之类的乱码串。
            c = self._str(m, 71)
            if c:
                o = []
                sk = False
                for ch in c:
                    if ch == "<":
                        sk = True
                    elif ch == ">":
                        sk = False
                    elif not sk:
                        o.append(ch)
                c = "".join(o).replace("&nbsp;", " ").replace("&amp;", "&").strip()
            if not c:
                c = self._str(m, 21)
            if not c:
                best = ""
                for f, w, v in it:
                    if w == 2 and f not in (13, 14, 15):
                        try:
                            s = v.decode()
                        except Exception:
                            continue
                        if len(s) < 40:
                            continue
                        hz = 0
                        for ch in s:
                            if "\u4e00" <= ch <= "\u9fff":
                                hz += 1
                        if hz * 4 < len(s):
                            continue
                        if len(s) > len(best):
                            best = s
                c = best
            vod["vod_content"] = c
            froms = []
            urls = []
            for f, w, v in it:
                if f == 75 and w == 2:
                    g = self._fld(_pp(v))
                    if 1 not in g or 2 not in g:
                        continue
                    nm = g[1][0][1].decode("utf-8", "replace")
                    eps = []
                    for w2, v2 in g.get(2, []):
                        if w2 != 2:
                            continue
                        e = self._fld(_pp(v2))
                        tk = e.get(3)
                        if not tk:
                            continue
                        t = tk[0][1].decode("utf-8", "replace")
                        lb = e.get(4)
                        ln = lb[0][1].decode("utf-8", "replace") if lb else str(len(eps) + 1)
                        if not ln.strip():
                            ln = str(len(eps) + 1)
                        eps.append(ln + "$" + nm + "|" + t)
                    if eps:
                        froms.append(nm)
                        urls.append("#".join(eps))
            vod["vod_play_from"] = "$$$".join(froms)
            vod["vod_play_url"] = "$$$".join(urls)
        except Exception:
            pass
        return {"list": [vod]}

    def _try(self, pid, t):
        d = self._body(self._rpc(3, 69, _v(1, pid) + _b(2, t.encode())))
        if not d:
            return ""
        for f, w, v in _pp(d):
            if f == 2 and w == 2:
                s = v.decode("utf-8", "replace")
                if s.startswith("http"):
                    return s
        return ""

    def playerContent(self, flag, id, vipFlags):
        g = flag
        t = id
        if isinstance(id, str) and "|" in id:
            g, t = id.split("|", 1)
        u = ""
        try:
            if g in _DCT and t.startswith("http"):
                u = t
            else:
                pid = _PID.get(g)
                if pid:
                    u = self._try(pid, t)
                if not u:
                    for p2 in _CAND:
                        if p2 == pid:
                            continue
                        u = self._try(p2, t)
                        if u:
                            break
        except Exception:
            u = ""
        return {"parse": 0, "playUrl": "", "url": u, "header": ""}
