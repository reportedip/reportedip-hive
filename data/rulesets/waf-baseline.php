<?php
/**
 * Bundled WAF baseline ruleset (free floor).
 *
 * A deliberately narrow, false-positive-averse OWASP-Top-10 floor (CRS Paranoia
 * Level 1) so the free WAF blocks the obvious attacks and honours the
 * "protection is free" promise. The real depth and freshness, broader
 * signatures, PL2/PL3, obfuscation/bypass resistance, frequent updates, lives
 * in the PRO+ ruleset delivered by the reportedip.com API
 * ({@see ReportedIP_Hive_Rule_Sync}). The patterns here are anchored and
 * possessive/atomic where possible to stay ReDoS-safe.
 *
 * Each rule: id, group, pattern (PCRE without delimiters), paranoia, severity,
 * target (uri|body|ua|all).
 *
 * The `waf_xss_*` markup family covers injected HTML that carries no script and
 * no event handler, so the two classic XSS signatures never see it. A sanitiser
 * parser differential (`strip_tags()` accepts `< area`, KSES reads it as an
 * `<area>` element) lets such markup reach the page, where an `id`/`name`
 * attribute clobbers a JavaScript global and turns the site's own bundled
 * scripts into the payload, the CVE-2026-64638 chain. `waf_xss_login_markup`
 * closes the login surface by value range: `sanitize_user()` strips angle
 * brackets, so a `log`/`user_login` value containing one is never legitimate.
 * `waf_xss_tag_differential` detects the clobbering primitive itself and
 * therefore covers the bug class rather than one advisory. The two `_jsonp`
 * rules cover the Same-Origin-Method-Execution escalation, where the REST JSONP
 * callback carries property traversal instead of a plain function name.
 *
 * The three WordPress 7.1.5 rules (18 November 2026) cover the unauthenticated
 * fixes of that release. `waf_xss_shortcode_escape`: `shortcode_parse_atts()`
 * ran attribute values through `stripcslashes()`, so `\x3c` and `\074` became
 * `<` after every sanitiser had looked at the comment; the rule matches the
 * escape followed by a tag shape (name plus attribute, `/`, `>` or the matching
 * `\x3e`). `waf_rest_search_empty_subtype`: an empty `subtype` on
 * `/wp/v2/search` handed `WP_Term_Query` no taxonomy at all, which means every
 * taxonomy including private ones; an omitted `subtype` means `any`, so an
 * empty one is never legitimate. `waf_admin_rest_route`: WordPress evaluated
 * `rest_route` on admin screens, no admin screen takes that parameter.
 *
 * `waf_lfi_proc` covers the `/proc/self/environ` family that LFI scanners try
 * in the path and in every parameter. `waf_phpcgi_argv` covers the PHP-CGI
 * argument injection (CVE-2024-4577), where a soft hyphen or a plain `-d`
 * in the query sets `allow_url_include` and `auto_prepend_file`.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     2.1.2
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

return array(
	'key'     => 'waf',
	'version' => 0,
	'rules'   => array(
		array(
			'id'       => 'waf_sqli_union',
			'group'    => 'sql_injection',
			'pattern'  => '(?i)\bunion\b[\s\S]{0,80}?\bselect\b',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_sqli_bool',
			'group'    => 'sql_injection',
			'pattern'  => '(?i)(?:\bor\b|\band\b)\s+[\'"\d][\s\S]{0,20}?=\s*[\'"\d][\s\S]{0,8}?(?:--|#|/\*)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_sqli_errorbased',
			'group'    => 'sql_injection',
			'pattern'  => '(?i)\b(?:extractvalue|updatexml)\s*\(',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_xss_script',
			'group'    => 'xss',
			'pattern'  => '(?i)<script[\s>]',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_xss_handler',
			'group'    => 'xss',
			'pattern'  => '(?i)\bon(?:error|load|mouseover|focus|click)\s*=',
			'paranoia' => 1,
			'severity' => 'medium',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_xss_login_markup',
			'group'    => 'xss',
			'pattern'  => '(?i)(?:^|[\s&])(?:log|user_login)=(?:(?!\s[a-z_][\w-]*=)[^&\r\n]){0,160}?[<>]',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'body',
		),
		array(
			'id'       => 'waf_xss_tag_differential',
			'group'    => 'xss',
			'pattern'  => '(?i)<\s+[a-z][a-z0-9]{0,14}\s+(?:[a-z-]{1,20}\s*=[^>]{0,60}\s+)?(?:id|name)\s*=',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_xss_jsonp_some',
			'group'    => 'xss',
			'pattern'  => '(?i)[?&]_jsonp=[\w.]*(?:\b(?:opener|parent|top|frames|self|window|document|location)\b|\.(?:click|submit|focus|open|reload|assign|replace)\b)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_xss_jsonp_sink',
			'group'    => 'xss',
			'pattern'  => '(?i)[?&]_jsonp=(?:alert|prompt|confirm|eval)\b',
			'paranoia' => 1,
			'severity' => 'medium',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_traversal',
			'group'    => 'path_traversal',
			'pattern'  => '(?i)(?:\.\.(?:/|\x5c)|\.\.%(?:2f|5c)|%2e%2e(?:/|\x5c|%(?:2f|5c))|%252e%252e|%c0%ae%c0%ae)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_file_probe',
			'group'    => 'file_probe',
			'pattern'  => '(?i)(?:wp-config\.php(?:\.(?:bak|old|save|orig|txt))|/\.env(?:\.|$)|/\.git/config)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_phpunit_evalstdin',
			'group'    => 'file_probe',
			'pattern'  => '(?i)/phpunit/(?:[\s\S]{0,80}?eval-stdin\.php|phpunit/src/Util/PHP\b)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_wp_upgrade_staging',
			'group'    => 'file_probe',
			'pattern'  => '(?i)/wp-content/upgrade(?:-temp-backup)?/[^?#\s]*\.php',
			'paranoia' => 1,
			'severity' => 'critical',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_lfi_proc',
			'group'    => 'file_probe',
			'pattern'  => '(?i)/proc/(?:self|thread-self|\d{1,7})/(?:environ|cmdline|cgroup|maps|mounts|status|fd/)',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_phpcgi_argv',
			'group'    => 'php_injection',
			'pattern'  => '(?i)\bd[\s+]+(?:allow_url_include|auto_prepend_file|cgi\.force_redirect|cgi\.redirect_status_env)\b',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_cmd_inject',
			'group'    => 'cmd_injection',
			'pattern'  => '(?i)[;|`]\s*(?:cat|wget|curl|nc|bash|sh|powershell|whoami|id)\b',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
		array(
			'id'       => 'waf_scanner_ua',
			'group'    => 'scanner_ua',
			'pattern'  => '(?i)\b(?:sqlmap|nikto|nessus|acunetix|nuclei|wpscan|dirbuster|gobuster)\b',
			'paranoia' => 1,
			'severity' => 'medium',
			'target'   => 'ua',
		),
		array(
			'id'       => 'waf_ua_quoted',
			'group'    => 'scanner_ua',
			'pattern'  => '^\s*["\x27](?!DuckDuckBot)',
			'paranoia' => 1,
			'severity' => 'medium',
			'target'   => 'ua',
		),
		array(
			'id'       => 'waf_rest_batch_desync',
			'group'    => 'rest_abuse',
			'pattern'  => '(?i)"path"\s*:\s*"(?:/{2,}(?![a-z0-9])|[a-z][a-z0-9+.\-]*:/{2,}(?:[:/?#]|"))',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'body',
		),
		array(
			'id'       => 'waf_rest_batch_nested',
			'group'    => 'rest_abuse',
			'pattern'  => '(?i)"body"\s*:\s*\{[^{}]{0,120}?"requests"\s*:\s*\[',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'body',
		),
		array(
			'id'       => 'waf_xss_shortcode_escape',
			'group'    => 'xss',
			'pattern'  => '(?i)\\\\(?:x0?3c|0?74)(?:[a-z]{1,12}(?:[ \t]+[a-z-][^\n=]{0,60}=|/|>|\\\\(?:x0?3e|0?76))|[!/?])',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'body',
		),
		array(
			'id'       => 'waf_rest_search_empty_subtype',
			'group'    => 'rest_abuse',
			'pattern'  => '(?i)wp/v2/search[^#\s]*?[?&]subtype(?:\[\]|%5b%5d)?=(?:,|%2c)*(?:&|$)',
			'paranoia' => 1,
			'severity' => 'medium',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_admin_rest_route',
			'group'    => 'rest_abuse',
			'pattern'  => '(?i)/wp-admin/[^?#\s]*\?(?:[^#\s]*&)?rest_route=',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'uri',
		),
		array(
			'id'       => 'waf_sqli_trackback_2nd',
			'group'    => 'sql_injection',
			'pattern'  => '(?i)^[^\n]{0,1000}(?:/wp-trackback\.php|/trackback/)[^\n]{0,1000}\n[\s\S]{0,8000}?(?:\bselect\b[\s\S]{0,240}?\bfrom\b|\\\\[\'"])',
			'paranoia' => 1,
			'severity' => 'high',
			'target'   => 'all',
		),
	),
);
