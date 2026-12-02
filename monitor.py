#!/usr/bin/env python3
"""
ES 每日檢查（WordPress 網站入侵早期警示）。只讀網站資料，不修改網站。

用法：
  monitor.py               每日檢查；有異常就寄信，每週一另寄一封正常回報
  monitor.py --dry-run     檢查但不寄信，把報告印出來
  monitor.py --accept      把目前狀態當成正常（自己更新外掛、加帳號之後執行）
  monitor.py --test-mail   只寄一封測試信

設定：同目錄的 site.json（網站）與 smtp.env（寄信帳號，權限 600）。
狀態：state/ 目錄。紀錄：/var/log/es-monitor.log。
"""
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate

BASE = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.path.join(BASE, "state")
NOW = dt.datetime.now(dt.timezone.utc)

with open(os.path.join(BASE, "site.json"), encoding="utf-8") as f:
    CFG = json.load(f)

ARGS = set(sys.argv[1:])
DRY = "--dry-run" in ARGS
ACCEPT = "--accept" in ARGS


def log(msg):
    print(f"[{NOW:%Y-%m-%d %H:%M:%S}Z] {msg}", flush=True)


def load_state(name, default):
    p = os.path.join(STATE_DIR, name + ".json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    return default


def save_state(name, data):
    if DRY:
        return
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    p = os.path.join(STATE_DIR, name + ".json")
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(p + ".tmp", p)


# ---------- 寄信 ----------
def read_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def send_mail(subject, body):
    env = read_env(os.path.join(BASE, "smtp.env"))
    to = [a.strip() for a in env["MAIL_TO"].split(",") if a.strip()]
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = env.get("MAIL_FROM") or env["SMTP_USER"]
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=False)
    msg.set_content(body)
    port = int(env.get("SMTP_PORT", "587"))
    ctx = ssl.create_default_context()
    if port == 465:
        s = smtplib.SMTP_SSL(env["SMTP_HOST"], port, context=ctx, timeout=30)
    else:
        s = smtplib.SMTP(env["SMTP_HOST"], port, timeout=30)
        s.starttls(context=ctx)
    with s:
        if env.get("SMTP_USER"):
            s.login(env["SMTP_USER"], env["SMTP_PASS"])
        s.send_message(msg)


# ---------- WordPress 端 ----------
def wp_facts(since):
    c = CFG["wp_container"]
    src = os.path.join(BASE, "wp-check.php")
    subprocess.run(["docker", "cp", src, f"{c}:/tmp/es-wp-check.php"], check=True, capture_output=True)
    try:
        r = subprocess.run(["docker", "exec", c, "php", "/tmp/es-wp-check.php", CFG["site_host"], since],
                           capture_output=True, text=True, timeout=300)
    finally:
        subprocess.run(["docker", "exec", c, "rm", "-f", "/tmp/es-wp-check.php"], capture_output=True)
    marker = "===ES-MONITOR-JSON==="
    if marker not in r.stdout:
        raise RuntimeError("WordPress 檢查沒有輸出結果：" + (r.stderr or r.stdout)[-500:])
    return json.loads(r.stdout.split(marker, 1)[1].strip())


# ---------- 檔案 ----------
PHP_LIKE = re.compile(r"\.(php\d?|phtml|phar|pht|shtml|cgi|pl|py|sh)$", re.I)


def file_manifest():
    root = CFG["wp_path"]
    uploads = os.path.join(root, "wp-content", "uploads")
    skip = [os.path.join(root, p) for p in CFG.get("file_skip", [])]
    manifest, upload_exec = {}, []
    for d, dirs, files in os.walk(root):
        if d.startswith(uploads):
            for fn in files:
                if PHP_LIKE.search(fn) and fn != "index.php":
                    upload_exec.append(os.path.relpath(os.path.join(d, fn), root))
                elif fn == "index.php":
                    p = os.path.join(d, fn)
                    if os.path.getsize(p) > 100:  # WordPress 的 index.php 只有一行註解
                        upload_exec.append(os.path.relpath(p, root))
                elif fn == ".htaccess":
                    upload_exec.append(os.path.relpath(os.path.join(d, fn), root))
            continue
        if any(d.startswith(s) for s in skip):
            dirs[:] = []
            continue
        for fn in files:
            if fn.endswith(".php") or fn in (".htaccess", ".user.ini"):
                p = os.path.join(d, fn)
                try:
                    with open(p, "rb") as f:
                        manifest[os.path.relpath(p, root)] = hashlib.md5(f.read()).hexdigest()
                except OSError:
                    pass
    return manifest, sorted(upload_exec)


# ---------- nginx log ----------
LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')


def log_lines():
    d = CFG["nginx_log_dir"]
    for name in ("access.log.1", "access.log"):
        p = os.path.join(d, name)
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                yield from f


def scan_logs(since_dt):
    login = CFG["login_path"].rstrip("/")
    logins, rest_writes, failed = {}, {}, {}
    for line in log_lines():
        m = LOG_RE.match(line)
        if not m:
            continue
        ip, ts, method, path, status = m.groups()
        try:
            t = dt.datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if t < since_dt:
            continue
        p = path.split("?", 1)[0].rstrip("/")
        if method == "POST" and p in (login, "/wp-login.php"):
            if status == "302":
                logins.setdefault(ip, []).append(t.strftime("%m-%d %H:%M"))
            else:
                failed[ip] = failed.get(ip, 0) + 1
        elif method in ("POST", "PUT", "PATCH", "DELETE") and re.search(r"(/wp-json/wp/v2/|rest_route=/wp/v2/)", path) and status.startswith("2"):
            rest_writes.setdefault(ip, []).append(f"{t:%m-%d %H:%M} {method} {p}")
    return logins, rest_writes, failed


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ES-monitor/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


# ---------- 主流程 ----------
def main():
    if "--test-mail" in ARGS:
        send_mail(f"[ES 監控] {CFG['name']} 測試信", f"這是 {CFG['name']}（{CFG['site_url']}）每日檢查的測試信。\n收到這封信代表寄信設定正確。\n")
        log("測試信已寄出")
        return

    last = load_state("last_run", {})
    since = last.get("time") or (NOW - dt.timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    since_dt = dt.datetime.strptime(since, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    alerts, info = [], []

    # 1. WordPress 資料
    wp = wp_facts(since)
    base = load_state("baseline", None)
    first = base is None or ACCEPT
    if first:
        base = {"users": wp["users"], "options": wp["options"], "user_admin_roles": wp["user_admin_roles"]}

    for uid, u in wp["users"].items():
        b = base["users"].get(uid)
        if not b:
            alerts.append(f"新帳號：{u['login']}（{','.join(u['roles'])}，{u['email']}，建立於 {u['registered']} UTC）")
        else:
            if b["roles"] != u["roles"]:
                alerts.append(f"帳號 {u['login']} 的角色被改了：{','.join(b['roles'])} → {','.join(u['roles'])}")
            if b["email"] != u["email"]:
                alerts.append(f"帳號 {u['login']} 的 Email 被改了：{b['email']} → {u['email']}")
    for uid, b in base["users"].items():
        if uid not in wp["users"]:
            alerts.append(f"帳號被刪除：{b['login']}")
    if wp["user_admin_roles"] != base["user_admin_roles"]:
        alerts.append(f"能管理帳號的角色變了：{', '.join(base['user_admin_roles'])} → {', '.join(wp['user_admin_roles'])}")
    for k, v in wp["options"].items():
        if base["options"].get(k) != v:
            alerts.append(f"網站設定 {k} 被改了：\n    原本：{base['options'].get(k)}\n    現在：{v}")
    for p in wp["app_passwords"]:
        login = wp["users"].get(str(p["user_id"]), {}).get("login", p["user_id"])
        alerts.append(f"帳號 {login} 有應用程式密碼「{p['name']}」（建立於 {p['created']} UTC）。這是這次入侵用的手法，請立刻確認。")

    for t in CFG.get("forbidden_post_types", []):
        if wp["counts"].get(t, 0) > 0:
            alerts.append(f"出現 {wp['counts'][t]} 筆「{t}」類型的內容。這個網站沒有使用這個類型，可能是垃圾文。")
    prev_counts = load_state("counts", {})
    for t, n in wp["counts"].items():
        d = n - prev_counts.get(t, n)
        if d >= CFG.get("daily_growth_alert", 15) and t not in ("revision", "attachment", "acf-field", "llar_digest_day"):
            alerts.append(f"「{t}」類型一天內多了 {d} 筆（{prev_counts.get(t)} → {n}）")

    for err in wp.get("errors", []):
        alerts.append(f"檢查腳本的資料庫查詢出錯，部分項目沒有檢查到：{err}")
    for s in wp["suspicious"]:
        alerts.append(f"可疑內容：{s['where']}（ID {s['id']}）：{s['snippet']}")

    changed_lines = []
    for c in wp["changed"]:
        changed_lines.append(f"  {'新增' if c['new'] else '修改'} {c['type']} #{c['id']} {c['title']}（{c['author']}，{c['time']} UTC）")
    if changed_lines:
        info.append(f"上次檢查後新增或修改的內容（{len(changed_lines)} 筆）：\n" + "\n".join(changed_lines[:40]))

    # 2. 檔案
    manifest, upload_exec = file_manifest()
    for f in upload_exec:
        alerts.append(f"uploads 裡有可執行的檔案：{f}（上傳資料夾不該有程式檔）")
    old_manifest = load_state("files", None)
    if old_manifest is not None and not ACCEPT:
        added = sorted(set(manifest) - set(old_manifest))
        removed = sorted(set(old_manifest) - set(manifest))
        modified = sorted(k for k in manifest if k in old_manifest and manifest[k] != old_manifest[k])
        if added or removed or modified:
            parts = []
            for label, lst in (("新增", added), ("修改", modified), ("刪除", removed)):
                if lst:
                    parts.append(f"  {label} {len(lst)} 個：" + "、".join(lst[:15]) + ("…" if len(lst) > 15 else ""))
            alerts.append("WordPress 程式檔有變動（如果是自己更新外掛或核心，確認後執行 --accept）：\n" + "\n".join(parts))
    if old_manifest is None or ACCEPT:
        save_state("files", manifest)

    # 3. 登入與 REST 寫入（host nginx log，真實 IP）
    logins, rest_writes, failed = scan_logs(since_dt)
    known = load_state("known_ips", {"ips": CFG.get("trusted_ips", [])})
    known_ips = set(known["ips"]) | set(CFG.get("trusted_ips", []))
    for ip, times in logins.items():
        if ip not in known_ips:
            alerts.append(f"後台被一個沒見過的 IP 登入：{ip}（{len(times)} 次，{', '.join(times[:5])} UTC）。如果是同事或客戶，可以忽略，下次就不會再通知。")
        else:
            info.append(f"後台登入：{ip}（{len(times)} 次）")
    for ip, reqs in rest_writes.items():
        if ip not in known_ips and ip not in logins:
            alerts.append(f"有 IP 沒登入後台就透過 API 寫入內容：{ip}，{len(reqs)} 次，例如：\n    " + "\n    ".join(reqs[:5]))
    total_failed = sum(failed.values())
    if total_failed:
        top = sorted(failed.items(), key=lambda x: -x[1])[:3]
        info.append(f"登入失敗 {total_failed} 次，最多的 IP：" + "、".join(f"{ip}（{n}）" for ip, n in top))
    known_ips |= set(logins)

    # 4. 前台與 sitemap
    try:
        sm = fetch(CFG["site_url"].rstrip("/") + CFG.get("sitemap_path", "/sitemap.xml"))
        n_loc = sm.count("<loc>")
        prev = load_state("sitemap", {}).get("count")
        if prev is not None and n_loc - prev >= max(20, prev * 0.2):
            alerts.append(f"sitemap 網址數量暴增：{prev} → {n_loc}（垃圾文常會被列進 sitemap）")
        bad = sorted(set(re.findall(r"<loc>([^<]*(?:casino|slot|betting|essay|hausarbeit)[^<]*)</loc>", sm, re.I)))[:5]
        for u in bad:
            alerts.append(f"sitemap 裡有可疑網址：{u}")
        info.append(f"sitemap 網址數：{n_loc}")
    except Exception as e:
        n_loc = None
        info.append(f"sitemap 讀取失敗：{e}")
    try:
        home = fetch(CFG["site_url"])
        m = re.search(r"(casino|kasino|slot gacor|togel|sportsbook|viagra|ghostwrit|hausarbeit|賭場|娛樂城|博彩|代寫)", home, re.I)
        if m:
            alerts.append(f"首頁 HTML 出現可疑字「{m.group(1)}」")
    except Exception as e:
        alerts.append(f"首頁打不開：{e}")

    # 5. 硬碟
    du = shutil.disk_usage("/")
    pct = du.used * 100 // (du.used + du.free)  # 跟 df 的算法一樣
    if pct >= CFG.get("disk_alert_pct", 97):
        alerts.append(f"硬碟使用率 {pct}%（剩 {du.free // 2**20} MB）")
    info.append(f"硬碟使用率 {pct}%（剩 {du.free // 2**20} MB）")

    # ---------- 報告 ----------
    taipei = NOW.astimezone(dt.timezone(dt.timedelta(hours=8)))
    head = f"{CFG['name']}（{CFG['site_url']}）每日檢查\n檢查時間：{taipei:%Y-%m-%d %H:%M} 台北時間\n檢查範圍：{since} UTC 之後\n"
    body = head + "\n"
    if alerts:
        body += f"⚠️ 發現 {len(alerts)} 項需要確認：\n\n" + "\n\n".join(f"{i}. {a}" for i, a in enumerate(alerts, 1)) + "\n\n"
    else:
        body += "✅ 沒有發現異常。\n\n"
    body += "其他資訊：\n" + "\n".join("- " + i for i in info) + "\n"
    body += f"\n---\n腳本：{BASE}/monitor.py（主機 {CFG.get('server_label', '')}）\n如果變動是自己做的（更新外掛、新增帳號），確認後在主機執行：python3 {BASE}/monitor.py --accept\n"

    weekly = taipei.weekday() == CFG.get("weekly_report_weekday", 0)
    if DRY:
        print(body)
    elif first and not ACCEPT:
        log("第一次執行：已建立基準，不寄信")
    elif alerts:
        send_mail(f"[ES 監控] ⚠️ {CFG['name']}：發現 {len(alerts)} 項異常", body)
        log(f"發現 {len(alerts)} 項異常，已寄信")
    elif weekly:
        send_mail(f"[ES 監控] {CFG['name']} 每週回報：正常", body)
        log("正常，已寄每週回報")
    else:
        log("正常")

    if first:
        save_state("baseline", base)
    save_state("counts", wp["counts"])
    save_state("known_ips", {"ips": sorted(known_ips)})
    if n_loc is not None:
        save_state("sitemap", {"count": n_loc})
    save_state("last_run", {"time": NOW.strftime("%Y-%m-%d %H:%M:%S"), "alerts": len(alerts)})
    if ACCEPT:
        log("已把目前狀態設為正常基準")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"檢查失敗：{e!r}")
        if not DRY and "--test-mail" not in ARGS:
            try:
                send_mail(f"[ES 監控] ❌ {CFG['name']}：每日檢查執行失敗", f"{CFG['name']} 的每日檢查沒有跑完：\n\n{e!r}\n\n請上主機看 /var/log/es-monitor.log。")
            except Exception as e2:
                log(f"失敗通知也寄不出去：{e2!r}")
        sys.exit(1)
