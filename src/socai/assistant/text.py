from __future__ import annotations

import re
import unicodedata


def folded(value: str) -> str:
    value = value.casefold().replace("đ", "d")
    return "".join(c for c in unicodedata.normalize("NFD", value) if not unicodedata.combining(c))


STOP_WORDS = set("a an the and or is are was were to for of on in with what which why how please can you i me my la gi nao nhu the tai sao hay voi cua cho toi minh ban nhung cac mot co da dang duoc trong tren ve tu den va hoac nay do ay truoc qua ngay gio phut thang nam case cases alert alerts run su kien lich xu ly liet ke tong hop tom tat bao nhieu dem tim kiem thong tin chung gan day dan nguon nhat phan tich ket qua recent recently processed summarize list source sources".split())


def search_terms(message: str) -> list[str]:
    # Tokens become quoted literals. FTS operators, SQL and user punctuation are
    # never passed through as query syntax. remove_diacritics handles Vietnamese.
    tokens = re.findall(r"[^\W_]+", folded(message), flags=re.UNICODE)
    return list(dict.fromkeys(token for token in tokens if token not in STOP_WORDS and len(token) >= 2))[:16]


def report_content_question(message):
    question = folded(message)
    return bool(re.search(r"\b(saved|stored|report|bao cao|dang luu|da luu|da danh gia|da ket luan|da khuyen nghi)\b", question)
                and re.search(r"\b(ai|report|bao cao|assessment|recommend|recommendations|khuyen nghi|nhan dinh|ket luan)\b", question))
