from __future__ import annotations

import difflib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

LIST_LIMIT = 20          # records written into the answer
CITED_RECORDS = 7        # S2..S8; S1 is the query itself (ChatTurn.source_refs holds 8)


def folded(value: str) -> str:
    value = value.casefold().replace("đ", "d")
    return "".join(c for c in unicodedata.normalize("NFD", value) if not unicodedata.combining(c))


COUNT = r"\b(bao nhieu|how many|so luong|tong so|dem|number of|count|so sanh|compare)\b"
LIST = (r"\b(liet ke|danh sach|list|show me|thong ke)\b"
        r"|\b(alerts?|canh bao|cases?|hosts?|may chu|may|su kien)\s+nao\b"
        r"|\b(nhung|cac)\s+(alerts?|canh bao|cases?|hosts?|may chu|su kien)\b.*\b(nao|gi)\b"
        r"|\bwhich\s+(alerts?|cases?|hosts?|machines?|servers?)\b"
        r"|\b(cac|nhung|all|the)\s+(alerts?|canh bao|cases?)\s+(trong|tu|from|in|of|gan day|recent)\b")
RANK = (r"\b(uu tien|xu ly truoc|xem truoc|lam truoc|quan trong nhat|nguy hiem nhat|nghiem trong nhat|khan cap nhat"
        r"|prioriti[sz]e|handle first|most urgent|most critical|most dangerous)\b")
ATTENTION = (r"\b(can (toi |minh )?xu ly|can lam gi|needs? (my |our )?attention|what needs|what should i (handle|look at)"
             r"|(should|do) i look at|look at first|nen xem (gi|cai nao)( truoc)?|xem (gi|cai nao) truoc"
             r"|xu ly (\w+ )?nao truoc|(alert|canh bao|case|cai) nao (truoc|dau tien)|which (one|alert|case) first)\b")
# Whole-picture questions: "how are things?", "anything worrying?", "summary of the last 24 hours", "what's new since yesterday?"
OVERVIEW = (r"\b(tinh hinh|tong quan|tom tat|bao cao nhanh|summary|summari[sz]e|overview|status|ca truc|on khong|on chu"
            r"|co gi (dang lo|dang chu y|moi|bat thuong|nghiem trong|dac biet|khong)|dang lo|what'?s new|anything new|what happened"
            r"|how (are|is) (things|everything|it going)|anything (worrying|to worry|unusual))\b")
NEXT_STEPS = (r"\b(nen lam gi|lam gi tiep|lam gi bay gio|buoc tiep( theo)?|xu ly (no |cai nay |case nay )?(the nao|ra sao|nhu the nao|sao)"
              r"|next steps?|what should (i|we) do|how (should|do) (i|we) (handle|respond)|khuyen nghi|recommend(ation)?s?|ung pho)\b")
EXISTENCE = r"\bco\b.*\b(khong|ko|k|chua|nao)\b|\b(is there|are there|any|anything|did we|have we|do we)\b|\bxuat hien\b"
TECHNIQUE = r"\b(mitre|ky thuat|techniques?|tactics?|chien thuat|att ?&? ?ck)\b"
SOURCE_IP = r"\b(ip nguon|source ips?|ips? tan cong|attacker ips?|dia chi ip|ips?)\b"
MOST = r"\b(nhieu nhat|top|most|pho bien|thuong gap|hay gap|xuat hien nhieu|common)\b"
UNASSIGNED = r"\b(chua (co )?(ai|nguoi) (nhan|phu trach|xu ly)|chua (duoc )?(phan cong|giao|nhan)|unassigned|no owner|nobody)\b"
OVERDUE = r"\b(tre han|qua han|overdue|breach(ed)?|vuot sla|het han sla|late)\b"
USER = r"\b(?:user|tai khoan|account|nguoi dung)\s+([a-z0-9][\w.\\-]{2,63})"
# "Is anything dangerous?", "the most serious one": malicious or Critical/High alerts, benign excluded.
DANGER = r"\b(nguy hiem|nghiem trong|dang so|nguy co cao|rui ro cao|dangerous|severe|serious|risky|high risk)\b"
SUPERLATIVE = (r"\b(nguy hiem nhat|nghiem trong nhat|khan cap nhat|quan trong nhat|dang lo nhat|rui ro nhat"
               r"|most (dangerous|critical|urgent|severe|serious|important|risky)|worst)\b")
# Average / per-day questions ("mỗi ngày bao nhiêu alert", "trung bình thì sao"); "mức trung bình" is the Medium severity.
AVERAGE = (r"(?<!muc )(?<!uu tien )(?<!do )\btrung binh\b|\b(binh quan|average|avg|moi ngay|per day|a day|each day|hang ngay|theo ngay"
           r"|tung ngay|moi hom|xu huong|trend|daily|phan bo theo ngay)\b")
# Severity words map to the UI labels: P1 Khẩn cấp/Critical, P2 Cao/High, P3 Trung bình/Medium, P4 Thấp/Low.
PRIORITY_WORDS = (
    ("p1", r"\b(khan cap|critical|urgent|p1)\b"),
    ("p2", r"\b(muc|uu tien|severity|priority|do)\s+cao\b|\b(alerts?|canh bao|su kien)\s+(muc\s+)?cao\b|/\s*cao\b|\bhigh\b|\bp2\b"),
    ("p3", r"\b(muc|uu tien|severity|priority)\s+trung binh\b|\bmedium\b|\bp3\b"),
    ("p4", r"\b(muc|uu tien|severity|priority)\s+thap\b|\blow\b|\bp4\b"),
)
AT_LEAST = r"\b(tro len|or (above|higher)|and above|at least|it nhat)\b"
EVENT_TIME = "COALESCE(json_extract(a.normalized,'$.event_time'),a.created_at)"


def priorities_in(q: str) -> list[str]:
    found = [level for level, pattern in PRIORITY_WORDS if re.search(pattern, q)]
    if found and re.search(AT_LEAST, q):
        found = ["p1", "p2", "p3", "p4"][: int(max(found)[1])]
    return sorted(set(found))

# SOC topics an analyst asks about in plain words -> words searched in the stored alert (title, rule, raw fields) and ATT&CK tags.
TOPICS = {
    "powershell": (r"\b(powershell|pwsh)\b", ["powershell", "pwsh"], []),
    "credential access": (r"\b(lsass|dump (credential|mat khau)|credential( dump(ing)?| access)?|mimikatz|comsvcs|danh cap (mat khau|thong tin dang nhap)|trich xuat mat khau)\b",
                          ["lsass", "comsvcs", "mimikatz", "procdump", "sekurlsa"], ["attack.credential_access", "attack.t1003"]),
    "lateral movement": (r"\b(lateral( movement)?|di chuyen ngang|lan rong|psexec|wmi|winrm|remote service)\b",
                         ["psexec", "wmic", "winrm", "lateral", "admin$"], ["attack.lateral_movement"]),
    "ransomware": (r"\b(ransomware|ma hoa du lieu|tong tien|shadow cop(y|ies)|vssadmin)\b", ["vssadmin", "shadow", "wbadmin", "bcdedit", "ransom"],
                   ["attack.t1490", "attack.t1486"]),
    "reverse shell": (r"\b(reverse shell|revshell|shell nguoc)\b", ["reverse shell", "/dev/tcp", "nc -e", "bash -i"], []),
    "sql injection": (r"\b(sql ?injection|sqli|chen sql)\b", ["sql injection", "union select"], []),
    "xss": (r"\b(xss|cross site scripting)\b", ["cross site scripting", "<script"], []),
    "brute force": (r"\b(brute ?force|do mat khau|dang nhap that bai|failed log ?ins?|password spray)\b", ["failed", "brute", "that bai"], []),
    "persistence": (r"\b(persistence|duy tri|scheduled tasks?|tac vu (theo lich|lap lich)|crontab|cron|run key)\b", ["schtasks", "scheduled task", "cron"], ["attack.persistence"]),
    "defense evasion": (r"\b(defense evasion|ne tranh|tat defender|disable defender|defender|antivirus)\b", ["defender", "tamper"], ["attack.defense_evasion"]),
    "discovery": (r"\b(discovery|trinh sat|enumeration|do tham|whoami)\b", ["whoami", "net group", "enumeration", "discovery"], ["attack.discovery"]),
    "office / phishing": (r"\b(phishing|lua dao|macro|winword|office)\b", ["winword", "excel.exe", "outlook", "macro"], ["attack.initial_access", "attack.t1566.001"]),
    "web attack": (r"\b(tan cong web|web attacks?|path traversal|jndi|log4j|log4shell)\b", ["path traversal", "jndi", "log4j", "sql injection", "cross site"], []),
    "command and control": (r"\b(c2|command and control|beacon|cobalt strike)\b", ["beacon", "cobalt"], ["attack.command_and_control"]),
    "exfiltration": (r"\b(exfiltration|exfil|ro ri du lieu|danh cap du lieu)\b", ["exfil"], ["attack.exfiltration"]),
    "privilege escalation": (r"\b(privilege escalation|leo thang( dac quyen)?|privesc|local system)\b", ["privilege", "local system"], ["attack.privilege_escalation"]),
    "download": (r"\b(tai (file|script|ma doc)|download(ed|s)?)\b", ["downloadstring", "invoke-webrequest", "curl", "wget", "download"], []),
    "kubernetes": (r"\b(kubernetes|k8s|kubectl)\b", ["kubectl", "kubernetes"], []),
}
TOPIC_STOP = {"khong", "ko", "k", "nao", "gi", "chua", "the", "a", "an", "any", "nhe", "vay", "alert", "alerts", "canh", "bao", "case", "cases",
              "host", "hosts", "cai", "do", "nay", "it", "this", "that", "minh", "toi", "khong?"}
VOCABULARY = ["alert", "alerts", "canh", "case", "cases", "host", "hosts", "powershell", "lsass", "malicious", "benign", "credential",
              "ransomware", "lateral", "injection", "mimikatz", "kubectl", "schtasks", "reverse", "shell", "phishing", "defender"]


def normalize_typos(q: str) -> str:
    """Repair obvious misspellings of SOC words ("alrt", "powershel") so intent rules still apply."""
    out = []
    for token in q.split():
        if len(token) >= 4 and token.isalpha() and token not in VOCABULARY:
            close = difflib.get_close_matches(token, VOCABULARY, n=1, cutoff=0.82)
            token = close[0] if close else token
        out.append(token)
    return " ".join(out)


def topics_in(q: str):
    """(names, terms, tags) of SOC topics named in the folded question; a free keyword after "ve / lien quan / about" otherwise."""
    names, terms, tags = [], [], []
    for name, (pattern, words, attack) in TOPICS.items():
        if re.search(pattern, q):
            names.append(name); terms += words; tags += attack
    if not names:
        m = re.search(r"\b(?:ve|lien quan(?: toi| den)?|related to|about|involving|chua|containing|mentioning)\s+([a-z0-9_.:/\\-]{3,40}(?:\s+[a-z0-9_.:/\\-]{3,40})?)", q)
        if m:
            words = [w for w in m.group(1).split() if w not in TOPIC_STOP]
            if words and not re.fullmatch(r"\d+", words[0]):
                phrase = " ".join(words)
                names, terms = [phrase], [phrase]
    return names, list(dict.fromkeys(terms)), list(dict.fromkeys(tags))
ANAPHORA = (r"\b(trong so do|so do|trong do|chung|cac alert (do|nay|tren)|nhung alert (do|nay|tren)|cac case (do|nay|tren)"
            r"|vay|those|these|them|among them|of those|of these)\b")
ATTRIBUTION = r"\b(apt|nhom|threat actor|actor|attribution|quy ket|thuoc ve|chien dich|campaign|group)\b"
IPV4 = r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
HASH = r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b"

VERDICT_WORDS = {
    "malicious": r"\b(malicious|doc hai|co dau hieu tan cong|bi tan cong|tan cong|attack(ed|s)?)\b",
    "benign": r"\b(benign|hop le|lanh tinh|vo hai|legitimate)\b",
    "inconclusive": r"\b(inconclusive|chua du bang chung|chua ket luan|chua xac dinh|can ngu canh|needs context)\b",
}
VERDICT_LABEL = {"vi": {"malicious": "độc hại", "benign": "hợp lệ", "inconclusive": "cần xác minh", None: "chưa phân loại"},
                 "en": {"malicious": "malicious", "benign": "benign", "inconclusive": "needs verification", None: "not assessed"}}
SEVERITY_WORD = {"vi": {"p1": "Khẩn cấp", "p2": "Cao", "p3": "Trung bình", "p4": "Thấp"}, "en": {"p1": "Critical", "p2": "High", "p3": "Medium", "p4": "Low"}}


@dataclass
class Plan:
    intent: str                      # count | list | rank | indicator
    entity: str = "alerts"           # alerts | hosts | cases
    verdict: str | None = None
    verdict_field: str = "ai"        # ai | analyst
    review: str | None = None        # pending | reviewed
    priorities: list[str] = field(default_factory=list)
    case_status: str | None = None   # open | closed
    indicator: str | None = None
    attribution: bool = False
    why: bool = False
    exclude_benign: bool = False
    topics: list[str] = field(default_factory=list)
    terms: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    user: str | None = None
    unassigned: bool = False
    overdue: bool = False
    compare: bool = False
    danger: bool = False
    filters: dict = field(default_factory=dict)

    def conditions(self, language: str) -> list[str]:
        vi = language != "en"
        out = []
        if self.topics:
            out.append(("liên quan " if vi else "related to ") + " / ".join(self.topics))
        if self.user:
            out.append(("tài khoản " if vi else "account ") + self.user)
        if self.unassigned:
            out.append("case chưa phân công" if vi else "unassigned case")
        if self.overdue:
            out.append("case quá hạn" if vi else "overdue case")
        if self.verdict:
            who = ("analyst" if self.verdict_field == "analyst" else "AI")
            out.append((f"{who} kết luận {VERDICT_LABEL['vi'][self.verdict]}" if vi else f"{who} verdict {self.verdict}"))
        if self.review:
            out.append(("chưa analyst review" if self.review == "pending" else "đã analyst review") if vi else
                       ("awaiting analyst review" if self.review == "pending" else "analyst reviewed"))
        if self.danger:
            out.append("AI kết luận độc hại hoặc mức Khẩn cấp/Cao, không tính alert hợp lệ" if vi else "malicious or Critical/High, benign excluded")
        if self.priorities:
            words = SEVERITY_WORD["vi" if vi else "en"]
            out.append(("mức " if vi else "severity ") + " / ".join(f"{words[p]} ({p.upper()})" for p in self.priorities))
        if self.case_status:
            out.append(("case " + ("đang mở" if self.case_status == "open" else "đã đóng")) if vi else f"case {self.case_status}")
        f = self.filters
        if f.get("host"):
            out.append(("host " if vi else "host ") + f["host"])
        if f.get("case_id"):
            out.append(("case " if vi else "case ") + f["case_id"][:8])
        if f.get("_run_ids"):
            out.append(("trong các alert của câu trả lời trước" if vi else "within the alerts of the previous answer"))
        if f.get("since") or f.get("until"):
            out.append(("thời gian sự kiện " if vi else "event time ") + (f.get("since", "…")[:16].replace("T", " ") + " → " + f.get("until", "…")[:16].replace("T", " ") + " UTC"))
        if self.indicator:
            out.append(("chứa " if vi else "containing ") + self.indicator)
        return out


def scoped_analysis(q: str, scoped: bool) -> bool:
    return scoped and bool(re.search(r"\b(tom tat|phan tich|giai thich|explain|analy[sz]e)\b", q))


def plan_question(message: str, filters: dict, *, followup: bool = False) -> Plan | None:
    q = normalize_typos(re.sub(r"[?!,;]+|[.:](?=\s|$)", " ", folded(message)))
    ip = re.search(IPV4, message)
    digest = re.search(HASH, message)
    indicator = (ip or digest).group(0) if (ip or digest) else None
    count, listing, rank = bool(re.search(COUNT, q)), bool(re.search(LIST, q)), bool(re.search(RANK, q))
    topic_names, topic_terms, topic_tags = topics_in(q)
    user = re.search(USER, q)
    user = user.group(1) if user and user.group(1) not in TOPIC_STOP | {"nay", "do", "la", "co", "cua", "dang"} else None
    exists = bool(re.search(EXISTENCE, q))
    scoped = bool(filters.get("case_id") or filters.get("run_id") or filters.get("host") or filters.get("_run_ids"))
    analysis = bool(re.search(r"\b(tom tat|summari[sz]e|phan tich|analy[sz]e|giai thich|explain|dien bien|vi sao|tai sao|why)\b", q))
    if analysis and (scoped or topic_names) and not (count or listing or rank or indicator):
        return None      # "summarise this case", "explain the PowerShell case": a cited model analysis, not a record list
    if indicator and not (filters.get("case_id") or filters.get("run_id")):
        plan = Plan("indicator", indicator=indicator.lower() if digest and not ip else indicator)
        plan.attribution = bool(re.search(ATTRIBUTION, q))
    elif re.search(NEXT_STEPS, q) and (scoped or topic_names or user) and not re.search(r"\b(report|bao cao|conclude[ds]?|ket luan)\b", q):
        plan = Plan("next_steps")
    elif re.search(TECHNIQUE, q) and (re.search(MOST, q) or re.search(r"\b(nao|which|what)\b", q) or count or listing):
        plan = Plan("techniques")
    elif re.search(SOURCE_IP, q) and (re.search(MOST, q) or listing or re.search(r"\b(nao|which)\b", q)):
        plan = Plan("source_ips")
    elif re.search(AVERAGE, q) and not scoped_analysis(q, scoped):
        plan = Plan("daily")
    elif re.search(SUPERLATIVE, q) or (re.search(DANGER, q) and not count and (exists or re.search(r"\b(nao|gi|which|what|any)\b", q))):
        plan = Plan("rank", danger=True)
    elif re.search(ATTENTION, q) or (rank and (followup or re.search(r"\b(alerts?|canh bao|cases?|su kien|host)\b", q))):
        plan = Plan("rank")
    elif count:
        plan = Plan("count")
    elif priorities_in(q) and (exists or re.search(r"\b(xem|tra|show|cho (toi|minh) (xem|biet)|nhung|cac|nao|gi|list|what|which|alerts?|canh bao|su kien)\b", q)):
        plan = Plan("list")
    elif listing or re.search(UNASSIGNED, q) or (re.search(OVERDUE, q) and re.search(r"\bcases?\b", q)):
        plan = Plan("list")
    elif (topic_names or user) and (exists or len(q.split()) <= 6 or re.search(r"\b(lam gi|bat thuong|gi|what|did)\b", q)):
        plan = Plan("list")
    elif re.search(OVERVIEW, q) and not scoped:
        plan = Plan("overview")
    elif (exists or re.search(r"\b(cai nao|con (cai|alert) nao|which ones?)\b", q)) and re.search(
            r"\b(tan cong|attack(ed|s|ing)?|xam nhap|compromis\w*|hack\w*|doc hai|malicious|bat thuong|dang lo|benign|hop le|lanh tinh|inconclusive|can xac minh|chua du bang chung)\b", q):
        plan = Plan("list")
    else:
        return None
    if filters.get("run_id") and plan.intent != "next_steps":   # one explicit record is a lookup/analysis, not a list
        return None
    plan.topics, plan.terms, plan.tags, plan.user = topic_names, topic_terms, topic_tags, user
    if re.search(r"\b(hosts?|may chu|machines?|servers?)\b", q) and plan.intent in {"count", "list"} and not filters.get("host"):
        plan.entity = "hosts"
    elif (re.search(r"\bcases?\b", q) and not re.search(r"\b(alerts?|canh bao)\b", q)) or re.search(UNASSIGNED, q):
        plan.entity = "cases"
    plan.unassigned = bool(re.search(UNASSIGNED, q))
    plan.overdue = bool(re.search(OVERDUE, q)) and plan.entity == "cases"
    if any(name in {"web attack"} for name in topic_names):
        q = re.sub(r"\btan cong web\b", " ", q)
    if re.search(r"\b(bao nham|false positives?|duong tinh gia|fps?)\b", q):
        q += " benign"
    if len([v for v, pattern in VERDICT_WORDS.items() if re.search(pattern, q)]) > 1 or re.search(r"\b(so sanh|compare|versus|vs)\b", q):
        q = re.sub("|".join(VERDICT_WORDS.values()), " ", q)       # a comparison counts every verdict instead of filtering one
        plan.compare = bool(re.search(r"\b(so sanh|compare|versus|vs)\b", q))
        if plan.intent in {"list", "overview"} and re.search(r"\b(so sanh|compare)\b", q):
            plan.intent = "count"
    analyst = bool(re.search(r"\banalyst\b", q) and re.search(r"\b(ket luan|danh gia|verdict|xac nhan|review)\b", q))
    for verdict, pattern in VERDICT_WORDS.items():
        if re.search(pattern, q):
            plan.verdict, plan.verdict_field = verdict, ("analyst" if analyst else "ai")
            break
    if re.search(r"\b(cho|chua)\s+(analyst\s+)?(review|duyet|xu ly)\b|\bchua duoc (review|duyet|xem)\b|\b(pending|awaiting) (analyst )?review\b|\bcho analyst\b", q):
        plan.review = "pending"
    elif re.search(r"\bda (duoc )?(analyst )?(review|duyet)\b|\breviewed\b", q):
        plan.review = "reviewed"
    plan.priorities = [] if re.search(SUPERLATIVE, q) else priorities_in(q)
    if plan.danger:
        plan.exclude_benign = True
    if re.search(r"\b(dang mo|chua dong|open)\b", q):
        plan.case_status = "open"
    elif re.search(r"\b(da dong|closed|resolved)\b", q):
        plan.case_status = "closed"
    plan.why = bool(re.search(r"\b(vi sao|tai sao|why|ly do|can cu|because|reason)\b", q)) or plan.intent == "rank"
    plan.filters = {k: v for k, v in filters.items() if k in {"host", "case_id", "since", "until", "_run_ids", "run_id"}}
    if re.search(ATTENTION, q):
        # "What needs my attention (today)?" means the open backlog, whenever it arrived; benign results are not work.
        plan.review = "pending"
        plan.exclude_benign = True
        plan.filters.pop("since", None)
        plan.filters.pop("until", None)
    return plan


def _records(db, plan: Plan, *, ignore_time: bool = False):
    """Latest alert-scope assessment per stored alert, filtered by the plan. Parameterised; no user SQL."""
    where, args = [], []
    f = plan.filters
    if f.get("host"):
        where.append("EXISTS (SELECT 1 FROM json_each(json_extract(a.normalized,'$.entities.hosts')) h WHERE lower(h.value)=?)")
        args.append(f["host"].casefold())
    if f.get("case_id"):
        where.append("a.case_id=?"); args.append(f["case_id"])
    if f.get("_run_ids"):
        ids = list(f["_run_ids"])[:50]
        where.append("r.run_id IN (" + ",".join("?" * len(ids)) + ")"); args.extend(ids)
    if f.get("run_id"):
        where.append("a.alert_id=(SELECT alert_id FROM runs WHERE run_id=?)"); args.append(f["run_id"])
    if plan.terms or plan.tags:
        # words are searched in the stored alert (title, rule, raw event fields); tags in the Sigma rule's ATT&CK tags
        found = ["instr(lower(a.normalized),?)>0"] * len(plan.terms)
        args.extend(term.lower() for term in plan.terms)
        if plan.tags:
            found.append("EXISTS (SELECT 1 FROM json_each(COALESCE(json_extract(a.normalized,'$.raw.sigma_rule.tags'),'[]')) t WHERE lower(t.value) IN ("
                         + ",".join("?" * len(plan.tags)) + "))")
            args.extend(plan.tags)
        where.append("(" + " OR ".join(found) + ")")
    if plan.user:
        where.append("EXISTS (SELECT 1 FROM json_each(COALESCE(json_extract(a.normalized,'$.entities.users'),'[]')) u WHERE instr(lower(u.value),?)>0)")
        args.append(plan.user.lower())
    if plan.unassigned:
        where.append("EXISTS (SELECT 1 FROM soc_cases c WHERE c.case_id=a.case_id AND COALESCE(c.owner,'')='' AND c.status NOT IN ('closed','resolved'))")
    if plan.overdue:
        where.append("EXISTS (SELECT 1 FROM soc_cases c WHERE c.case_id=a.case_id AND c.status NOT IN ('closed','resolved') AND julianday(c.sla_due_at)<julianday('now'))")
    if f.get("since") and not ignore_time:
        where.append("julianday(" + EVENT_TIME + ")>=julianday(?)"); args.append(f["since"])
    if f.get("until") and not ignore_time:
        where.append("julianday(" + EVENT_TIME + ")<=julianday(?)"); args.append(f["until"])
    if plan.verdict:
        where.append(("r.analyst_verdict" if plan.verdict_field == "analyst" else "r.ai_verdict") + "=?"); args.append(plan.verdict)
    if plan.exclude_benign:
        where.append("COALESCE(r.ai_verdict,'')<>'benign'")
    if plan.danger:
        where.append("(r.ai_verdict='malicious' OR COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority) IN ('p1','p2'))")
    if plan.review == "pending":
        where.append("r.review_status='pending'")
    elif plan.review == "reviewed":
        where.append("r.review_status<>'pending'")
    if plan.priorities:
        where.append("COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority) IN (" + ",".join("?" * len(plan.priorities)) + ")")
        args.extend(plan.priorities)
    if plan.case_status:
        where.append("EXISTS (SELECT 1 FROM soc_cases c WHERE c.case_id=a.case_id AND c.status " + ("NOT IN" if plan.case_status == "open" else "IN") + " ('closed','resolved'))")
    if plan.indicator:
        where.append("(EXISTS (SELECT 1 FROM json_each(json_extract(a.normalized,'$.entities.ips')) i WHERE i.value=?)"
                     " OR EXISTS (SELECT 1 FROM json_each(json_extract(a.normalized,'$.entities.hashes')) x WHERE lower(x.value)=?)"
                     " OR instr(json_extract(a.normalized,'$.raw'),?)>0"
                     # decoded observations of the alert itself (an IP inside a base64 PowerShell payload, a decoded URL); SIEM
                     # context events and TI answers mention other alerts' indicators and do not count
                     " OR EXISTS (SELECT 1 FROM runs rr JOIN evidence e ON e.run_id=rr.run_id WHERE rr.alert_id=a.alert_id"
                     " AND json_extract(e.observation,'$.tool') IN ('inspect_encoded_command','inspect_web_request') AND instr(e.observation,?)>0))")
        args.extend([plan.indicator, plan.indicator.lower(), plan.indicator, plan.indicator])
    sql = """SELECT a.alert_id,a.case_id,a.created_at AS received_at,""" + EVENT_TIME + """ AS event_at,a.normalized,r.run_id,r.ai_verdict,r.analyst_verdict,r.review_status,
               r.analysis_status,r.priority AS rule_priority,
               COALESCE(json_extract(r.result,'$.ai_priority.priority'),r.priority) AS priority,
               json_extract(r.result,'$.assessment.summary') AS summary,
               json_extract(r.result,'$.assessment.attack_outcome') AS outcome,
               json_extract(r.result,'$.assessment.recommendations') AS recommendations,
               json_extract(a.normalized,'$.raw.sigma_rule.tags') AS attack_tags,
               COALESCE(json_extract(a.normalized,'$.raw.source_ip'),json_extract(a.normalized,'$.entities.ips[0]')) AS source_ip,
               (SELECT status FROM soc_cases c WHERE c.case_id=a.case_id) AS case_status,
               (SELECT owner FROM soc_cases c WHERE c.case_id=a.case_id) AS case_owner,
               (SELECT sla_due_at FROM soc_cases c WHERE c.case_id=a.case_id) AS case_due
        FROM alerts a JOIN runs r ON r.alert_id=a.alert_id AND r.scope='alert'
         AND r.revision=(SELECT MAX(r2.revision) FROM runs r2 WHERE r2.alert_id=a.alert_id AND r2.scope='alert')"""
    if where:
        sql += " WHERE " + " AND ".join(where)
    order = (" ORDER BY CASE r.ai_verdict WHEN 'malicious' THEN 0 WHEN 'inconclusive' THEN 1 WHEN 'benign' THEN 3 ELSE 2 END,"
             " priority ASC, CASE r.review_status WHEN 'pending' THEN 0 ELSE 1 END, julianday(event_at) DESC"
             if plan.intent == "rank" else " ORDER BY priority ASC, julianday(event_at) DESC")
    rows = []
    for row in db.execute(sql + order + " LIMIT 5000", args):
        item = dict(row)
        normalized = json.loads(item.pop("normalized") or "{}")
        entities = normalized.get("entities") or {}
        item["title"] = normalized.get("title") or normalized.get("rule_description") or "Alert"
        item["hosts"] = entities.get("hosts") or []
        item["users"] = entities.get("users") or []
        item["event_time"] = normalized.get("event_time")
        for key in ("recommendations", "attack_tags"):
            try:
                item[key] = json.loads(item[key]) if item.get(key) else []
            except (TypeError, ValueError):
                item[key] = []
        rows.append(item)
    return rows


def _first_sentence(text, limit=220):
    text = " ".join(str(text or "").split())
    cut = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return (cut[:limit] + "…") if len(cut) > limit else cut


def _grouped(rows):
    """Identical alerts (same rule, host, verdict, severity) are shown once with a count."""
    groups, order = {}, []
    for row in rows:
        key = (row["title"], tuple(h.casefold() for h in row["hosts"]), row["ai_verdict"], row["priority"], row.get("analyst_verdict"))
        if key in groups:
            groups[key][1] += 1
        else:
            groups[key] = [row, 1]
            order.append(key)
    return [tuple(groups[key]) for key in order]


def _event_date(row):
    value = str(row.get("event_at") or row.get("received_at") or "")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value[:10] or "?"
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).date().isoformat()


def _parse(value):
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def execute(db, plan: Plan, language: str = "vi"):
    """Return (answer, citations, meta). Citations: S1 = the query, S2.. = the first listed records."""
    vi = language != "en"
    if plan.intent == "daily" and plan.filters.get("since") and plan.filters.get("until") and             (_parse(plan.filters["until"]) - _parse(plan.filters["since"])).total_seconds() <= 86400:
        plan.intent = "count"           # "per day" over a single day is just that day's count
    rows = _records(db, plan)
    now = datetime.now(timezone.utc).isoformat()
    conditions = plan.conditions(language)
    scope_text = ("; ".join(conditions) if conditions else ("toàn bộ alert đã lưu" if vi else "all stored alerts"))
    verdict_order = {"malicious": 0, "inconclusive": 1, "benign": 3}
    ranked = lambda items: sorted(items, key=lambda r: (verdict_order.get(r["ai_verdict"], 2), str(r["priority"] or "p9"),
                                                         r["review_status"] != "pending"))
    groups = _grouped(rows)
    if plan.intent == "overview":
        focus = ranked([r for r in rows if r["review_status"] == "pending" and r["ai_verdict"] != "benign"])
        groups = _grouped(focus)
        cited = [row for row, _ in groups][:CITED_RECORDS]
    elif plan.intent == "next_steps":
        cited = [r for r in ranked(rows) if r["recommendations"]][:3]
    elif plan.entity == "hosts" or plan.intent in {"techniques", "source_ips", "daily"}:
        cited = []
    else:
        cited = [row for row, _ in groups][:CITED_RECORDS]
    marker = {row["run_id"]: "[S" + str(i + 2) + "]" for i, row in enumerate(cited)}
    verdict_counts, priority_counts = {}, {}
    for row in rows:
        verdict_counts[row["ai_verdict"] or "none"] = verdict_counts.get(row["ai_verdict"] or "none", 0) + 1
        priority_counts[row["priority"] or "none"] = priority_counts.get(row["priority"] or "none", 0) + 1
    lang = "vi" if vi else "en"
    verdict_text = lambda counts: ", ".join(f"{VERDICT_LABEL[lang].get(k if k != 'none' else None, k)}: {v}" for k, v in
                                            sorted(counts.items(), key=lambda kv: verdict_order.get(kv[0], 2)))
    priority_text = lambda counts: ", ".join(f"{SEVERITY_WORD[lang].get(k, k)}: {v}" for k, v in sorted(counts.items()) if k in SEVERITY_WORD[lang])

    def line(row, rank=None, n=1, reason=False):
        host = ", ".join(row["hosts"][:2]) or ("không rõ host" if vi else "unknown host")
        lang = "vi" if vi else "en"
        head = (f"{rank}. " if rank else "- ") + f"**{row['title']}** — {host} · {SEVERITY_WORD[lang].get(row['priority'], '—')}"
        verdict = VERDICT_LABEL[lang].get(row["ai_verdict"], row["ai_verdict"])
        body = f", {verdict}"
        if row.get("analyst_verdict"):
            body += (", analyst: " if vi else ", analyst: ") + VERDICT_LABEL[lang].get(row["analyst_verdict"], str(row["analyst_verdict"]))
        if n > 1:
            body += (f" · {n} alert giống nhau" if vi else f" · {n} identical alerts")
        if (reason or (plan.intent != "rank" and plan.why)) and row.get("summary"):
            body += ". " + _first_sentence(row["summary"], 160 if reason else 220)
        return head + body + " " + marker.get(row["run_id"], "[S1]")

    lines = []
    if plan.intent == "overview":
        n = len(rows)
        if not n:
            lines.append((f"Không có alert nào ({scope_text}). [S1]" if vi else f"No alerts ({scope_text}). [S1]"))
        else:
            parts = ", ".join(f"{verdict_counts.get(k, 0)} {VERDICT_LABEL[lang][k]}" for k in ("malicious", "inconclusive", "benign") if verdict_counts.get(k))
            lines.append((f"**{n} alert** ({scope_text}): {parts}. [S1]" if vi else f"**{n} alerts** ({scope_text}): {parts}. [S1]"))
            p1 = sum(1 for r in focus if r["priority"] == "p1")
            p2 = sum(1 for r in focus if r["priority"] == "p2")
            lines.append((f"Đang chờ xử lý: **{len(focus)}** alert chưa review (không tính alert hợp lệ) — {p1} Khẩn cấp, {p2} Cao. [S1]" if vi
                          else f"Waiting for action: **{len(focus)}** unreviewed alerts (benign excluded) — {p1} Critical, {p2} High. [S1]"))
        open_cases = db.execute("SELECT COUNT(*), SUM(COALESCE(owner,'')=''), SUM(julianday(sla_due_at)<julianday('now')) FROM soc_cases WHERE status NOT IN ('closed','resolved')").fetchone()
        if open_cases and open_cases[0]:
            lines.append((f"Case đang mở: {open_cases[0]} — {open_cases[1] or 0} chưa phân công, {open_cases[2] or 0} quá hạn. [S1]" if vi
                          else f"Open cases: {open_cases[0]} — {open_cases[1] or 0} unassigned, {open_cases[2] or 0} overdue. [S1]"))
        if focus:
            lines.append("Nên xem trước:" if vi else "Look at these first:")
            for i, (row, n) in enumerate(groups[:5]):
                lines.append(line(row, rank=i + 1, n=n))
    elif plan.intent == "daily":
        dates = {}
        for row in rows:
            entry = dates.setdefault(_event_date(row), {"alerts": 0, "verdicts": {}})
            entry["alerts"] += 1
            entry["verdicts"][row["ai_verdict"] or "none"] = entry["verdicts"].get(row["ai_verdict"] or "none", 0) + 1
        today = datetime.now(timezone.utc)
        if plan.filters.get("since"):
            end = _parse(plan.filters["until"]) if plan.filters.get("until") else today
            span = max(1, round((end - _parse(plan.filters["since"])).total_seconds() / 86400))
        elif dates:
            earliest = db.execute("SELECT MIN(julianday(" + EVENT_TIME + ")) FROM alerts a").fetchone()[0]
            first = min(datetime.fromisoformat(min(dates)).date(),
                        (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(days=earliest - 2440587.5)).date() if earliest else today.date())
            last = _parse(plan.filters["until"]).date() if plan.filters.get("until") else today.date()
            span = max(1, (max(last, datetime.fromisoformat(max(dates)).date()) - first).days + 1)
        else:
            span = 1
        n = len(rows)
        lines.append((f"Trung bình **{n / span:.1f} alert/ngày** ({scope_text}): {n} alert trong {span} ngày. [S1]" if vi
                      else f"On average **{n / span:.1f} alerts/day** ({scope_text}): {n} alerts over {span} days. [S1]"))
        if dates and not plan.filters.get("since") and len(dates) < span:
            lines.append((f"Chỉ {len(dates)}/{span} ngày có alert; tính riêng các ngày đó: {n / len(dates):.1f} alert/ngày. "
                          f"Khoảng tính từ ngày đầu tiên có dữ liệu ({first}) tới hôm nay. [S1]" if vi else
                          f"Only {len(dates)}/{span} days had alerts; over those days alone: {n / len(dates):.1f} alerts/day. "
                          f"The span runs from the first day with data ({first}) to today. [S1]"))
        if dates:
            peak = max(dates.items(), key=lambda kv: (kv[1]["alerts"], kv[0]))
            lines.append((f"Ngày nhiều nhất: {peak[0]} với {peak[1]['alerts']} alert ({verdict_text(peak[1]['verdicts'])}). [S1]" if vi
                          else f"Busiest day: {peak[0]} with {peak[1]['alerts']} alerts ({verdict_text(peak[1]['verdicts'])}). [S1]"))
            if not plan.verdict:
                lines.append(("Theo kết luận AI — " if vi else "By AI verdict — ") + verdict_text(verdict_counts) + ". [S1]")
            if len(plan.priorities) != 1:
                lines.append(("Theo mức ưu tiên — " if vi else "By priority — ") + priority_text(priority_counts) + ". [S1]")
            lines.append("Theo ngày (giờ sự kiện, UTC):" if vi else "Per day (event time, UTC):")
            ordered_dates = sorted(dates.items())
            for date, entry in ordered_dates[-14:]:
                lines.append(f"- {date}: {entry['alerts']} alert — {verdict_text(entry['verdicts'])} [S1]")
            if len(ordered_dates) > 14:
                lines.append((f"… và {len(ordered_dates) - 14} ngày sớm hơn. [S1]" if vi else f"… and {len(ordered_dates) - 14} earlier days. [S1]"))
    elif plan.intent == "next_steps":
        if not cited:
            lines.append(("Các alert trong phạm vi này chưa có khuyến nghị nào được lưu. [S1]" if vi else "No stored recommendations for alerts in this scope. [S1]"))
        else:
            lines.append(("Khuyến nghị đã lưu từ phân tích AI (chưa phải quyết định của analyst):" if vi
                          else "Recommendations stored by the AI analysis (not yet an analyst decision):"))
            for row in cited:
                lines.append(line(row))
                for rec in row["recommendations"][:4]:
                    lines.append(f"  - {rec} {marker[row['run_id']]}")
            lines.append(("Chặn IP, cô lập host và các phản ứng khác cần analyst đề xuất và được duyệt ở tab Phản ứng của case. [S1]" if vi
                          else "Blocking an IP, isolating a host and other responses must be proposed and approved in the case's Response tab. [S1]"))
    elif plan.intent in {"techniques", "source_ips"}:
        counter = {}
        for row in rows:
            keys = ([t for t in row["attack_tags"] if str(t).lower().startswith("attack.")] if plan.intent == "techniques"
                    else ([row["source_ip"]] if row.get("source_ip") else []))
            for key in keys:
                entry = counter.setdefault(str(key).lower(), {"name": str(key), "alerts": 0, "malicious": 0, "titles": []})
                entry["alerts"] += 1
                entry["malicious"] += row["ai_verdict"] == "malicious"
                if row["title"] not in entry["titles"]:
                    entry["titles"].append(row["title"])
        ordered = sorted(counter.values(), key=lambda e: (-e["alerts"], -e["malicious"], e["name"]))
        if plan.intent == "techniques":
            label = lambda name: (name[7:].upper() if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", name.lower()) else name[7:].replace("_", " ").replace("-", " ").title())
            covered = sum(1 for row in rows if row["attack_tags"])
            lines.append((f"{covered}/{len(rows)} alert có thẻ MITRE ATT&CK từ Sigma rule ({scope_text}). Xuất hiện nhiều nhất: [S1]" if vi
                          else f"{covered}/{len(rows)} alerts carry MITRE ATT&CK tags from their Sigma rule ({scope_text}). Most frequent: [S1]"))
        else:
            label = lambda name: name
            covered = sum(1 for row in rows if row.get("source_ip"))
            lines.append((f"{covered}/{len(rows)} alert có IP ({scope_text}). IP xuất hiện nhiều nhất: [S1]" if vi
                          else f"{covered}/{len(rows)} alerts carry an IP ({scope_text}). Most frequent: [S1]"))
        for entry in ordered[:10]:
            lines.append(f"- {label(entry['name'])}: {entry['alerts']} alert" + ((f", {entry['malicious']} AI độc hại" if vi else f", {entry['malicious']} malicious") if entry["malicious"] else "")
                         + " — " + "; ".join(entry["titles"][:3]) + " [S1]")
    elif plan.entity == "hosts":
        hosts = {}
        for row in rows:
            for host in row["hosts"] or ["?"]:
                h = hosts.setdefault(host.casefold(), {"name": host, "alerts": 0, "malicious": 0, "titles": [], "top": None})
                h["alerts"] += 1
                h["malicious"] += row["ai_verdict"] == "malicious"
                if row["title"] not in h["titles"]:
                    h["titles"].append(row["title"])
                if h["top"] is None:          # rows are already ordered by priority
                    h["top"] = row
        ordered = sorted(hosts.values(), key=lambda h: (-h["malicious"], -h["alerts"], h["name"]))
        head = (f"Có **{len(ordered)} host** khớp điều kiện ({scope_text}), từ {len(rows)} alert. [S1]" if vi
                else f"**{len(ordered)} hosts** match ({scope_text}), from {len(rows)} alerts. [S1]")
        lines.append(head)
        if plan.intent != "count" or len(ordered) <= LIST_LIMIT:
            for h in ordered[:LIST_LIMIT]:
                why = ""
                if plan.why and h["top"] and h["top"].get("summary"):
                    why = (" — nhận định AI (chưa xác nhận): " if vi else " — AI assessment (unverified): ") + _first_sentence(h["top"]["summary"], 180)
                lines.append(f"- {h['name']}: {h['alerts']} alert" + ((f", {h['malicious']} AI độc hại" if vi else f", {h['malicious']} malicious") if h["malicious"] else "")
                             + " — " + "; ".join(h["titles"][:3]) + why + " [S1]")
            if len(ordered) > LIST_LIMIT:
                lines.append((f"… và {len(ordered) - LIST_LIMIT} host khác. [S1]" if vi else f"… and {len(ordered) - LIST_LIMIT} more hosts. [S1]"))
    elif plan.entity == "cases":
        cases = {}
        for row in rows:
            c = cases.setdefault(row["case_id"], {"row": row, "alerts": 0, "malicious": 0})
            c["alerts"] += 1
            c["malicious"] += row["ai_verdict"] == "malicious"
        lines.append((f"Có **{len(cases)} case** khớp điều kiện ({scope_text}), gồm {len(rows)} alert. [S1]" if vi
                      else f"**{len(cases)} cases** match ({scope_text}), {len(rows)} alerts. [S1]"))
        if plan.intent != "count" or len(cases) <= LIST_LIMIT:
            for c in list(cases.values())[:LIST_LIMIT]:
                lines.append(line(c["row"]) + ((f" · {c['alerts']} cảnh báo" if vi else f" · {c['alerts']} alerts") if c["alerts"] > 1 else ""))
    else:
        if plan.intent == "indicator":
            lines.append((f"{plan.indicator} xuất hiện trong **{len(rows)} alert** đã lưu. [S1]" if vi
                          else f"{plan.indicator} appears in **{len(rows)} stored alerts**. [S1]"))
            if plan.attribution:
                lines.append(("Dữ liệu SOC đã lưu không có thông tin quy kết (attribution) nhóm APT/chiến dịch cho chỉ báo này; "
                              "kết luận nhóm tấn công cần nguồn threat intelligence bên ngoài và analyst xác minh. [S1]") if vi else
                             ("The stored SOC data holds no APT/campaign attribution for this indicator; attribution requires external "
                              "threat intelligence and analyst verification. [S1]"))
        elif plan.intent == "rank" and plan.danger:
            if rows:
                p1 = priority_counts.get("p1", 0)
                pending = sum(1 for r in rows if r["review_status"] == "pending")
                lines.append((f"Có **{len(rows)} alert nguy hiểm** ({scope_text}): {verdict_counts.get('malicious', 0)} độc hại, {p1} mức Khẩn cấp, "
                              f"{pending} chưa analyst review. Nguy hiểm nhất trước: [S1]" if vi else
                              f"**{len(rows)} dangerous alerts** ({scope_text}): {verdict_counts.get('malicious', 0)} malicious, {p1} Critical, "
                              f"{pending} not yet reviewed. Most dangerous first: [S1]"))
            else:
                lines.append((f"Không có alert nguy hiểm nào ({scope_text}). [S1]" if vi else f"No dangerous alerts ({scope_text}). [S1]"))
        elif plan.intent == "rank":
            if plan.review == "pending":
                lines.append((f"{len(rows)} cảnh báo đang chờ xử lý, xếp theo mức cần làm trước:" if vi else f"{len(rows)} alerts are waiting, in the order to handle them:") + " [S1]"
                             if rows else ("Không có cảnh báo nào đang chờ xử lý." if vi else "Nothing is waiting for action.") + " [S1]")
            else:
                lines.append((f"Xếp {len(rows)} cảnh báo ({scope_text}) theo mức nguy hiểm — độc hại và mức cao trước:" if vi
                              else f"{len(rows)} alerts ({scope_text}) ranked by danger — malicious and high severity first:") + " [S1]")
        else:
            lines.append((f"Có **{len(rows)} alert** khớp điều kiện ({scope_text}). [S1]" if vi
                          else f"**{len(rows)} alerts** match ({scope_text}). [S1]"))
            if not plan.verdict and rows:
                lines.append(("Theo kết luận AI — " if vi else "By AI verdict — ") + verdict_text(verdict_counts) + ". [S1]")
            if len(plan.priorities) != 1 and rows:
                lines.append(("Theo mức ưu tiên — " if vi else "By priority — ") + priority_text(priority_counts) + ". [S1]")
        cap = 0 if plan.compare else 10 if plan.intent in {"rank", "count"} else LIST_LIMIT
        if plan.intent == "count" and len(rows) > cap > 0:
            lines.append((f"{cap} alert ưu tiên cao nhất:" if vi else f"Top {cap} by priority:"))
        for i, (row, n) in enumerate(groups[:cap]):
            lines.append(line(row, rank=i + 1 if plan.intent == "rank" else None, n=n, reason=plan.danger and i < 3))
        shown = sum(n for _, n in groups[:cap])
        if rows and cap and shown < len(rows):
            lines.append((f"… còn {len(rows) - shown} alert khác; lọc thêm theo host, mức ưu tiên hoặc thời gian để xem. [S1]" if vi
                          else f"… {len(rows) - shown} more alerts; narrow by host, priority or time. [S1]"))
    if not rows and plan.intent not in {"overview", "next_steps"}:
        if plan.filters.get("since") or plan.filters.get("until"):
            outside = len(_records(db, plan, ignore_time=True))
            lines.append((f"Không có alert nào khớp trong khoảng thời gian này; ngoài khoảng đó có {outside} alert khớp các điều kiện còn lại. [S1]" if vi
                          else f"Nothing matches in this time window; {outside} alerts match the other conditions outside it. [S1]"))
        elif plan.intent != "rank":
            lines.append(("Không có bản ghi nào khớp trong toàn bộ dữ liệu đã lưu. [S1]" if vi else "No stored record matches. [S1]"))
    answer = "\n".join(lines)

    excerpt = (("Điều kiện: " if vi else "Conditions: ") + scope_text + "\n" + ("Số alert khớp: " if vi else "Matching alerts: ") + str(len(rows)))
    query_source = {"id": "S1", "kind": "store_query", "title": ("Truy vấn có cấu trúc trên SQLite" if vi else "Structured SQLite query"),
                    "case_id": plan.filters.get("case_id"), "run_id": None, "evidence_id": None, "comment_id": None, "run_scope": "store",
                    "workload": None, "snapshot_id": None, "review_status": "reference", "source_role": "authoritative_store_query",
                    "excerpt": excerpt, "excerpt_truncated": False, "facts_are_reported_not_verified": False,
                    "facts": [{"key": "intent", "label": "intent", "value": plan.intent}, {"key": "entity", "label": "entity", "value": plan.entity},
                              {"key": "conditions", "label": "conditions", "value": scope_text}, {"key": "matches", "label": "matches", "value": str(len(rows))}],
                    "source_time": now, "count_scope": "all authoritative alerts, latest alert-scope assessment each"}
    citations = [query_source]
    for i, row in enumerate(cited):
        citations.append({"id": "S" + str(i + 2), "kind": "alert_record", "title": row["title"], "case_id": row["case_id"], "run_id": row["run_id"],
                          "evidence_id": None, "comment_id": None, "run_scope": "alert", "workload": "alert_triage", "snapshot_id": None,
                          "review_status": row["review_status"], "source_role": "authoritative_alert_record",
                          "excerpt": f"{', '.join(row['hosts'])} · AI {row['ai_verdict']} · {str(row['priority']).upper()} · " + _first_sentence(row.get("summary"), 300),
                          "excerpt_truncated": False, "facts_are_reported_not_verified": True,
                          "facts": [{"key": "host", "label": "Host", "value": ", ".join(row["hosts"])},
                                    {"key": "ai_verdict", "label": "AI verdict", "value": str(row["ai_verdict"])},
                                    {"key": "priority", "label": "Priority", "value": str(row["priority"])},
                                    {"key": "review_status", "label": "Review", "value": str(row["review_status"])}],
                          "source_time": row.get("event_time") or row["received_at"]})
    meta = {"intent": plan.intent, "entity": plan.entity, "matches": len(rows), "conditions": conditions, "verdict_counts": verdict_counts,
            "priority_counts": priority_counts, "danger": plan.danger, "time_basis": "event time, fallback ingestion time"}
    return answer, citations, meta


ENTITY_WORDS = r"\b(alerts?|canh bao|cases?|hosts?|may chu|su kien)\b"


def answer_question(db, message: str, filters: dict, language: str = "vi", *, followup: bool = False):
    """Plan and execute; returns None when the question is not a count/list/rank/indicator question.

    "How many open cases and how many await review?" is two counts: each clause is planned separately (a clause without
    its own entity word inherits the previous one) and answered with its own query source.
    """
    q = folded(message)
    clauses = [q]
    if re.search(COUNT, q):
        parts = re.split(r"\s+(?:va|and|con|,)\s+(?=(?:co\s+)?(?:bao nhieu|how many))", q)
        clauses = [p for p in parts if p.strip()] or [q]
    plans = []
    for clause in clauses:
        plan = plan_question(clause if len(clauses) > 1 else message, filters, followup=followup)
        if plan is None:
            return None
        if plans and not re.search(ENTITY_WORDS, clause):
            plan.entity = plans[-1].entity
        plans.append(plan)
    if len(plans) == 1:
        return execute(db, plans[0], language)
    lines, citations, metas = [], [], []
    for index, plan in enumerate(plans, 1):
        answer, cites, meta = execute(db, plan, language)
        head = answer.split("\n", 1)[0].replace("[S1]", f"[S{index}]")
        lines.append(head)
        source = dict(cites[0]); source["id"] = f"S{index}"
        citations.append(source)
        metas.append(meta)
    lines.append(answer.rsplit("\n", 1)[-1])     # the shared basis sentence
    return "\n".join(lines), citations, {"intent": "multi_count", "parts": metas}
