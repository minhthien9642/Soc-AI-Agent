from __future__ import annotations

from array import array
import hashlib
import json
import math
import threading
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

QUERY_INSTRUCTION = "Instruct: Given a SOC analyst question, retrieve the stored security alerts and cases that answer it\nQuery: "
INTENT_INSTRUCTION = "Instruct: Identify what kind of answer a SOC analyst question asks for\nQuery: "
SCHEMA = """CREATE TABLE IF NOT EXISTS assistant_vectors (
    key TEXT PRIMARY KEY, content_hash TEXT NOT NULL, model TEXT NOT NULL, vector BLOB NOT NULL)"""

# intent -> (canonical wording the planner recognises, example questions)
INTENTS = {
    "overview": ("tình hình tổng quan", [
        "tình hình an ninh hiện tại ra sao", "điểm qua tình trạng hệ thống giúp tôi", "báo cáo nhanh ca trực hôm nay",
        "mọi thứ ổn chứ", "hệ thống mình dạo này thế nào", "how is our security posture today", "give me a quick rundown",
        "what is going on in the environment"]),
    "danger": ("cái nào nguy hiểm nhất", [
        "vụ nào đáng ngại nhất", "có mối đe doạ nghiêm trọng nào không", "mối nguy lớn nhất hiện giờ là gì",
        "có gì khẩn cấp đáng sợ không", "sự cố nào tệ nhất", "what is the biggest threat right now",
        "anything really bad happening", "show me the scariest alerts"]),
    "count": ("có bao nhiêu alert", [
        "tổng cộng có mấy cảnh báo", "số lượng cảnh báo là bao nhiêu", "đếm giúp tôi số cảnh báo",
        "có tất cả mấy vụ", "how many detections do we have", "total number of alerts"]),
    "daily": ("trung bình mỗi ngày bao nhiêu alert", [
        "mỗi hôm có khoảng mấy cảnh báo", "tần suất cảnh báo theo ngày", "bình quân một ngày bao nhiêu vụ",
        "xu hướng cảnh báo mấy ngày gần đây", "ngày nào nhiều cảnh báo nhất", "alerts per day on average",
        "what is the daily alert volume"]),
    "rank": ("nên xử lý alert nào trước", [
        "tôi nên ưu tiên xem cái nào", "việc gì cần làm trước tiên", "bắt đầu từ đâu bây giờ",
        "cái nào cần xử lý gấp", "where should I start", "what should I triage first"]),
    "list": ("liệt kê các alert", [
        "cho tôi xem các cảnh báo", "kể tên các cảnh báo đã ghi nhận", "hiển thị danh sách cảnh báo",
        "show me the alerts", "list the detections"]),
    "hosts": ("host nào bị nhiều alert nhất", [
        "máy nào bị dính nhiều nhất", "thiết bị nào bị nhắm tới nhiều", "server nào gặp nhiều sự cố nhất",
        "which machines are hit the most", "most targeted computers"]),
    "techniques": ("kỹ thuật mitre nào xuất hiện nhiều nhất", [
        "kẻ tấn công dùng kỹ thuật gì nhiều", "chiến thuật tấn công phổ biến nhất", "các kỹ thuật att&ck hay gặp",
        "which attack techniques do we see most"]),
    "source_ips": ("ip nguồn nào xuất hiện nhiều nhất", [
        "địa chỉ tấn công nào xuất hiện nhiều", "kẻ tấn công đến từ đâu", "những địa chỉ nào hay tấn công mình",
        "top attacking addresses"]),
}
# Questions that must keep going to the cited model answer (explanations), used to keep the intent threshold honest.
NOT_A_QUERY = ["giải thích vì sao alert này độc hại", "phân tích chi tiết diễn biến vụ tấn công", "tóm tắt case này giúp tôi",
               "lệnh này làm gì", "explain how this attack works", "why was this marked benign",
               "cách chặn IP này trên firewall", "nên viết rule sigma thế nào", "how do I isolate this host"]


def pack(vector):
    return array("f", vector).tobytes()


def unpack(blob):
    values = array("f")
    values.frombytes(blob)
    return values


def cosine(a, b):
    # vectors are L2-normalised by the server
    return math.fsum(x * y for x, y in zip(a, b))


class EmbeddingClient:
    def __init__(self, settings):
        self.url = (getattr(settings, "embedding_url", "") or "").rstrip("/")
        self.model = getattr(settings, "embedding_model_name", "soc-embed") or "soc-embed"
        self.enabled = bool(getattr(settings, "embedding_enabled", False) and self.url)
        parts = urlsplit(self.url) if self.url else None
        if parts and (parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "localhost", "::1"}):
            self.enabled = False                      # alert text never leaves the machine
        self._opener = build_opener(ProxyHandler({}))
        self._down_until = 0.0
        self._intents = None
        self._lock = threading.Lock()

    def embed(self, texts, *, timeout=20):
        """L2-normalised vectors, or None when the server is unavailable (then callers use keyword search only)."""
        import time
        if not self.enabled or not texts or time.monotonic() < self._down_until:
            return None
        body = json.dumps({"input": [text[:6000] for text in texts], "model": self.model}).encode()
        try:
            with self._opener.open(Request(self.url + "/embeddings", data=body, headers={"Content-Type": "application/json"}), timeout=timeout) as response:
                data = json.loads(response.read(64 << 20))["data"]
            vectors = [item["embedding"] for item in sorted(data, key=lambda item: item["index"])]
        except (OSError, ValueError, KeyError, TypeError):
            self._down_until = time.monotonic() + 30   # do not slow every question while the server is down
            return None
        out = []
        for vector in vectors:
            norm = math.sqrt(math.fsum(x * x for x in vector)) or 1.0
            out.append([x / norm for x in vector])
        return out

    # -- run cards ---------------------------------------------------------------------------------------------
    def sync(self, connect, cards):
        """Embed cards whose content changed; cards = {key: text}. Returns {key: vector} for every card with a vector.

        connect() opens a store connection (Store._connect). The embedding server is called with no connection open:
        the store connection holds the process-wide database lock, and a slow embedding call must not stall triage.
        """
        hashes = {key: hashlib.sha256(text.encode()).hexdigest() for key, text in cards.items()}
        with connect() as db:
            db.executescript(SCHEMA)
            stored = {row[0]: (row[1], row[2]) for row in db.execute("SELECT key,content_hash,model FROM assistant_vectors")}
        missing = [key for key, digest in hashes.items() if stored.get(key) != (digest, self.model)]
        fresh = []
        for offset in range(0, len(missing), 32):
            batch = missing[offset:offset + 32]
            vectors = self.embed([cards[key] for key in batch], timeout=60)
            if vectors is None:
                break
            fresh.extend((key, hashes[key], self.model, pack(vector)) for key, vector in zip(batch, vectors))
        keys = list(cards)
        result = {}
        with connect() as db:
            if fresh:
                db.executemany("INSERT INTO assistant_vectors(key,content_hash,model,vector) VALUES(?,?,?,?) "
                               "ON CONFLICT(key) DO UPDATE SET content_hash=excluded.content_hash,model=excluded.model,vector=excluded.vector", fresh)
            for offset in range(0, len(keys), 500):
                chunk = keys[offset:offset + 500]
                for key, blob in db.execute("SELECT key,vector FROM assistant_vectors WHERE model=? AND key IN (" + ",".join("?" * len(chunk)) + ")",
                                            [self.model, *chunk]):
                    result[key] = unpack(blob)
        return result

    def rank(self, question, vectors, *, limit=20):
        """[(key, similarity)] best first, or [] without a question vector."""
        query = self.embed([QUERY_INSTRUCTION + question], timeout=8)
        if not query or not vectors:
            return []
        q = query[0]
        return sorted(((key, cosine(q, vector)) for key, vector in vectors.items()), key=lambda item: -item[1])[:limit]

    # -- intents -----------------------------------------------------------------------------------------------
    def intent(self, question, *, threshold=0.72, margin=0.03):
        """(intent, canonical wording, similarity) for a confident match, else None."""
        with self._lock:
            if self._intents is None:
                examples = [(name, text) for name, (_, texts) in INTENTS.items() for text in texts] + [("none", text) for text in NOT_A_QUERY]
                vectors = self.embed([INTENT_INSTRUCTION + text for _, text in examples], timeout=60)
                if vectors is None:
                    return None
                self._intents = [(name, vector) for (name, _), vector in zip(examples, vectors)]
        query = self.embed([INTENT_INSTRUCTION + question], timeout=8)
        if not query:
            return None
        best = {}
        for name, vector in self._intents:
            score = cosine(query[0], vector)
            best[name] = max(best.get(name, -1.0), score)
        ordered = sorted(best.items(), key=lambda item: -item[1])
        name, score = ordered[0]
        # the margin guards against questions that are not data questions at all; two data intents may be close
        # ("mấy vụ mỗi ngày": count vs daily) and the closest one is still the best reading
        if name == "none" or score < threshold or score - best.get("none", -1.0) < margin:
            return None
        return name, INTENTS[name][0], round(score, 3)


def rrf(*rankings, k=60):
    """Reciprocal Rank Fusion of several best-first key lists."""
    scores = {}
    for ranking in rankings:
        for position, key in enumerate(ranking):
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + position + 1)
    return [key for key, _ in sorted(scores.items(), key=lambda item: -item[1])]
