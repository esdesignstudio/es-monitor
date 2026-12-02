# es-monitor：WordPress 每日入侵檢查

ES 範本（Nuxt + headless WordPress、Docker）的網站可以裝這支腳本，讓入侵在客戶發現之前先被我們察覺。每天跑一次，有異常就寄信，每週一就算正常也會寄一封回報。

它只讀資料，不會修改網站。執行環境是 Python 3 標準函式庫，不用另外安裝套件；在 1G RAM 的主機上跑一次大約 3 秒。

起因是 2026-11 大武山入侵事件：攻擊者盜用了閒置的 `test` 帳號，再用應用程式密碼透過 REST API 灌了 3,688 篇垃圾文。事件經過記在工作 wiki 的「2026-11 大武山入侵清除」和「2026-12 大武山每日入侵檢查」。

## 檢查項目

| 類別 | 什麼情況會通知 |
|---|---|
| 帳號 | 新增或刪除帳號；角色或 Email 被改；能管理帳號的角色有變 |
| 應用程式密碼 | 任何帳號有應用程式密碼 |
| 設定 | `siteurl`、`home`、`admin_email`、`users_can_register`、`default_role`、佈景、啟用中的外掛有變 |
| 內容 | 出現禁止的內容類型（預設是 `post`）；某個類型一天多出 `daily_growth_alert` 筆以上 |
| 可疑內容 | 內文、自訂欄位或設定裡有隱藏樣式、賭場或代寫等垃圾關鍵字；一篇內容超過 40 個外部連結 |
| 程式檔 | `wp_path` 底下的 PHP、`.htaccess`、`.user.ini` 有新增、修改或刪除（不含 uploads、cache）；uploads 裡出現程式檔 |
| 登入 | 後台被沒見過的 IP 登入。讀的是主機 nginx log，所以看得到真實 IP |
| API 寫入 | 沒登入過後台的 IP 透過 REST API 寫入內容 |
| 前台 | sitemap 網址數暴增或出現可疑網址；首頁有可疑字；首頁打不開 |
| 主機 | 硬碟使用率達到 `disk_alert_pct` |

## 檔案

| 檔案 | 用途 |
|---|---|
| `monitor.py` | 主程式：比對基準、讀 nginx log、檢查前台、寄信 |
| `wp-check.php` | 執行時會被複製進 WordPress 容器，載入 WordPress 收集資料後輸出 JSON |
| `site.example.json` | 網站設定範本。複製成 `site.json` 使用 |
| `smtp.env.example` | 寄信帳號範本。複製成 `smtp.env` 使用（不進版控） |
| `sites/` | 已安裝站台的 `site.json` 備份，檔名用站台名稱 |

## 安裝到新的站台

前提：

- 主機的 nginx 已經記錄真實 IP，`/var/log/nginx/access.log*` 每天輪替。
- WordPress 跑在 Docker 容器裡，程式碼用 bind mount 掛到 `/var/www/html`。

步驟（在主機上用 root 執行）：

1. 把 `monitor.py`、`wp-check.php`、`smtp.env.example`、`site.example.json` 複製到主機的 `/root/es-monitor/`。

   ```bash
   chmod 700 /root/es-monitor
   ```

2. 建立網站設定，再依照站台修改內容：

   ```bash
   cp site.example.json site.json
   ```

   - `wp_container`：WordPress 容器名稱。
   - `wp_path`：主機上 WordPress 的路徑。
   - `login_path`：後台登入路徑，例如 wps-hide-login 改過的路徑。
   - `trusted_ips`：公司的固定 IP。
   - `forbidden_post_types`：網站沒用到的內容類型。

3. 建立寄信設定，填入 `SMTP_PASS` 和 `MAIL_TO`：

   ```bash
   cp smtp.env.example smtp.env && chmod 600 smtp.env
   ```

4. 先跑一次乾跑，確認報告正常。第一次執行只會建立基準：

   ```bash
   python3 /root/es-monitor/monitor.py --dry-run
   ```

5. 正式建立基準：

   ```bash
   python3 /root/es-monitor/monitor.py --accept
   ```

6. 寄測試信，確認收得到：

   ```bash
   python3 /root/es-monitor/monitor.py --test-mail
   ```

7. 設定排程。下面的時間是 UTC 01:00，也就是台北時間 09:00：

   ```bash
   echo '0 1 * * * root /usr/bin/python3 /root/es-monitor/monitor.py >> /var/log/es-monitor.log 2>&1' > /etc/cron.d/es-monitor
   ```

8. 把這個站的 `site.json` 複製一份到本 repo 的 `sites/<站台>.json`，然後 commit。

## 日常操作

- 自己更新了外掛或核心、新增了帳號之後，會收到「程式檔有變動」或「新帳號」的通知。確認變動沒問題後，執行 `monitor.py --accept`，把目前的狀態當成新的基準。不執行的話，每天都會繼續通知。
- 新的登入 IP 只會通知一次，之後就會記住。
- 如果一直沒收到每週一的回報信，代表腳本壞了。腳本執行失敗時也會寄信通知。
- 執行紀錄在 `/var/log/es-monitor.log`。

## 更新腳本

這個 repo 是腳本的正本。改完並 commit 之後，用 scp 把 `monitor.py` 和 `wp-check.php` 傳到各台主機，再跑一次 `--dry-run` 確認。

改 `wp-check.php` 的正規式時要注意：反斜線會在 MariaDB 解析 SQL 字串時被吃掉。SQL 裡要寫 `[(]`，不要寫 `\(`。

## 已安裝的站台

| 站台 | 主機 | 安裝日期 |
|---|---|---|
| 大武山牧場官網 | Vultr 64.176.47.210 | 2026-12-02 |
