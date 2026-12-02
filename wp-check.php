<?php
/**
 * ES 每日檢查：WordPress 端的資料收集（只讀，不改任何資料）。
 * 由 monitor.py 複製進 WordPress 容器執行，輸出 JSON；判斷是否異常由 monitor.py 負責。
 * 用法：php wp-check.php <網站主機名稱> [<上次檢查的 UTC 時間 Y-m-d H:i:s>]
 */
error_reporting(0);
ini_set('display_errors', '0');
$_SERVER['HTTP_HOST'] = $argv[1] ?? 'localhost';
$_SERVER['HTTPS'] = 'on';
$since = $argv[2] ?? gmdate('Y-m-d H:i:s', time() - 86400);
define('WP_USE_THEMES', false);
ob_start();
require '/var/www/html/wp-load.php';
ob_end_clean();
global $wpdb;

$out = ['since' => $since, 'errors' => []];
// 查詢出錯時要回報，不能當成「沒有發現」
function q($sql) {
    global $wpdb, $out;
    $r = $wpdb->get_results($sql);
    if ($wpdb->last_error) $out['errors'][] = mb_substr($wpdb->last_error, 0, 200);
    return (array) $r;
}

// 1. 帳號與角色
$out['users'] = [];
foreach (get_users(['fields' => 'all']) as $u) {
    $out['users'][(string) $u->ID] = [
        'login' => $u->user_login,
        'email' => $u->user_email,
        'roles' => array_values($u->roles),
        'registered' => $u->user_registered,
    ];
}
// 有哪些角色能管理帳號（自訂角色被加權限也抓得到）
$out['user_admin_roles'] = [];
foreach (wp_roles()->roles as $k => $r) {
    $c = $r['capabilities'] ?? [];
    if (!empty($c['create_users']) || !empty($c['edit_users']) || !empty($c['promote_users'])) $out['user_admin_roles'][] = $k;
}
sort($out['user_admin_roles']);

// 2. 應用程式密碼（就算已關閉，只要有人建了就要知道）
$out['app_passwords'] = [];
foreach (q("SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = '_application_passwords'") as $r) {
    $list = maybe_unserialize($r->meta_value);
    if (is_array($list) && $list) {
        foreach ($list as $p) $out['app_passwords'][] = ['user_id' => (int) $r->user_id, 'name' => $p['name'] ?? '', 'created' => isset($p['created']) ? gmdate('Y-m-d H:i', (int) $p['created']) : ''];
    }
}

// 3. 重要設定
$out['options'] = [];
foreach (['siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'template', 'stylesheet'] as $k) $out['options'][$k] = (string) get_option($k);
$ap = (array) get_option('active_plugins', []);
sort($ap);
$out['options']['active_plugins'] = implode(', ', $ap);

// 4. 各內容類型數量
$out['counts'] = [];
foreach (q("SELECT post_type, COUNT(*) n FROM {$wpdb->posts} WHERE post_status NOT IN ('auto-draft') GROUP BY post_type") as $r) $out['counts'][$r->post_type] = (int) $r->n;

// 5. 上次檢查之後新增或修改的內容（排除 ACF 設定與系統類型）
$skip = "'acf-field','acf-field-group','revision','oembed_cache','customize_changeset','llar_digest_day','postman_sent_mail','wp_global_styles'";
$out['changed'] = [];
foreach (q($wpdb->prepare(
    "SELECT p.ID, p.post_type, p.post_status, p.post_title, p.post_date_gmt, p.post_modified_gmt, u.user_login
     FROM {$wpdb->posts} p LEFT JOIN {$wpdb->users} u ON u.ID = p.post_author
     WHERE p.post_type NOT IN ($skip) AND p.post_status <> 'auto-draft' AND (p.post_date_gmt >= %s OR p.post_modified_gmt >= %s)
     ORDER BY p.post_modified_gmt DESC LIMIT 300", $since, $since)) as $r) {
    $out['changed'][] = [
        'id' => (int) $r->ID, 'type' => $r->post_type, 'status' => $r->post_status,
        'title' => mb_substr(wp_strip_all_tags($r->post_title), 0, 60),
        'new' => $r->post_date_gmt >= $since, 'author' => (string) $r->user_login,
        'time' => $r->post_modified_gmt,
    ];
}

// 6. 可疑內容：隱藏樣式、垃圾關鍵字、大量連結
$hidden = 'position:[[:space:]]*absolute;[[:space:]]*(width|height):[[:space:]]*1px|clip:[[:space:]]*rect[(]0|left:[[:space:]]*-[0-9]{4,}px|text-indent:[[:space:]]*-[0-9]{4,}';
$spam = 'casino|kasino|slot ?gacor|togel|judi online|sportsbook|betting site|online poker|viagra|cialis|replica watch|ghostwrit|hausarbeit|bachelorarbeit|masterarbeit|essay writing service|賭場|娛樂城|博彩|百家樂|代寫|威而鋼|成人影片';
$out['suspicious'] = [];
$add = function ($where, $id, $what, $text) use (&$out) {
    if (count($out['suspicious']) >= 50) return;
    $snip = '';
    if (preg_match('/.{0,40}(' . $what . ').{0,40}/isu', $text, $m)) $snip = preg_replace('/\s+/', ' ', wp_strip_all_tags($m[0]));
    $out['suspicious'][] = ['where' => $where, 'id' => $id, 'snippet' => mb_substr($snip, 0, 120)];
};
$hidden_php = 'position:\s*absolute;\s*(width|height):\s*1px|clip:\s*rect\(0|left:\s*-[0-9]{4,}px|text-indent:\s*-[0-9]{4,}';
$re_php = '(?:' . $hidden_php . ')|(?:' . $spam . ')';
foreach (q("SELECT ID, post_type, post_content, post_title FROM {$wpdb->posts}
    WHERE post_type NOT IN ('acf-field','acf-field-group') AND (post_content REGEXP '$hidden' OR post_content REGEXP '$spam' OR post_title REGEXP '$spam')
    LIMIT 50") as $r) {
    $add("{$r->post_type} 內文", (int) $r->ID, $re_php, $r->post_title . ' ' . $r->post_content);
}
foreach (q("SELECT post_id, meta_key, meta_value FROM {$wpdb->postmeta}
    WHERE meta_key NOT LIKE '\\_%' AND (meta_value REGEXP '$hidden' OR meta_value REGEXP '$spam') LIMIT 50") as $r) {
    $add("欄位 {$r->meta_key}", (int) $r->post_id, $re_php, $r->meta_value);
}
foreach (q("SELECT option_name, option_value FROM {$wpdb->options}
    WHERE option_name NOT LIKE '%transient%' AND option_name NOT LIKE '%cache%' AND (option_value REGEXP '$hidden' OR option_value REGEXP '$spam') LIMIT 20") as $r) {
    $add("設定 {$r->option_name}", 0, $re_php, $r->option_value);
}
// 一篇內容裡超過 40 個外部連結（首頁曾被整頁換成連結）
$host = parse_url(home_url(), PHP_URL_HOST);
foreach (q("SELECT ID, post_type, post_content FROM {$wpdb->posts}
    WHERE post_type NOT IN ('acf-field','acf-field-group') AND post_content LIKE '%<a %'
      AND (LENGTH(post_content) - LENGTH(REPLACE(post_content, '<a ', ''))) / 3 > 40 LIMIT 20") as $r) {
    preg_match_all('#<a\s[^>]*href=["\']https?://([^/"\']+)#i', $r->post_content, $m);
    $ext = array_filter($m[1], fn($h) => stripos($h, $host) === false && stripos($host, preg_replace('/^www\./', '', $h)) === false);
    if (count($ext) > 40) $out['suspicious'][] = ['where' => "{$r->post_type} 內文", 'id' => (int) $r->ID, 'snippet' => count($ext) . ' 個外部連結，例如 ' . implode(', ', array_slice(array_unique($ext), 0, 3))];
}

echo "\n===ES-MONITOR-JSON===\n", wp_json_encode($out, JSON_UNESCAPED_UNICODE), "\n";
