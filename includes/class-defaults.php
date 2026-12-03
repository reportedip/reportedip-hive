<?php
/**
 * Centralised plugin defaults, single source of truth for every option
 * default, the protection-level presets and the safe-default seed.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     1.4.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Plugin-wide defaults registry, the single source of truth for every
 * `reportedip_hive_*` option default.
 *
 * Four accessors are exposed:
 *
 *  - `protection_presets()` returns the four protection levels (low, medium,
 *    high, paranoid), each a set of the four base threshold values. The
 *    medium level equals the corresponding `all_option_defaults()` entries.
 *  - `all_option_defaults()` (alias `safe_options()`) returns the canonical
 *    option-key => default map. This is the one place option defaults live;
 *    activation seeding, the wizard-skip seed, the settings-reset re-seed and
 *    `ReportedIP_Hive::get_default_options()` all read from it.
 *  - `seed_missing()` writes every default that is not yet present through
 *    `ReportedIP_Hive_Option_Routing`, so network-wide keys land in sitemeta
 *    on Multisite instead of a single blog's options table.
 *  - `recommended()` returns the tier-staged recommendation map the
 *    Quickstart and the tier-upgrade listener apply on top of the seed.
 *
 * @since 1.4.0
 */
final class ReportedIP_Hive_Defaults {

	/**
	 * Lowest allowed community-reputation block threshold (percent).
	 *
	 * A confidence score is community hearsay, not proof: legitimate
	 * visitors on rotating residential addresses were blocked when sites
	 * ran thresholds in the 50s. Anything below this floor blocks far
	 * more legitimate traffic than attackers, so the settings registry,
	 * the hardening-mode clamp and the runtime enforcement read all
	 * refuse to go lower. Raise the effective floor per site via the
	 * `reportedip_hive_reputation_threshold_floor` filter.
	 *
	 * @since 2.1.50
	 * @var int
	 */
	public const MIN_BLOCK_THRESHOLD = 25;

	/**
	 * Side-effect tokens that stand for the operator's explicit go-ahead.
	 * Seeding runs on activation, which is no such go-ahead, so a seeded
	 * default never owes them (wordpress.org rule 13 for `.htaccess`).
	 *
	 * @since 3.0.0
	 * @var string[]
	 */
	public const OPERATOR_EFFECTS = array( 'htaccess_consent' );

	/**
	 * Default community API endpoint. Every reader of
	 * `reportedip_hive_api_endpoint` falls back to it, so a lost or empty
	 * option (a stale `notoptions` entry in a persistent object cache was
	 * seen in the wild) never silently switches off a sync.
	 *
	 * @since 3.0.12
	 * @var string
	 */
	public const API_ENDPOINT = 'https://reportedip.com/wp-json/reportedip/v2/';

	/**
	 * True while {@see seed_missing()} writes defaults, so the option
	 * watchers of `ReportedIP_Hive_Settings_Effects` can drop the
	 * {@see OPERATOR_EFFECTS} a seeded write would otherwise queue.
	 *
	 * @var bool
	 */
	private static $seeding = false;

	/**
	 * Whether defaults are being seeded in this request right now.
	 *
	 * @return bool
	 * @since  3.0.0
	 */
	public static function is_seeding() {
		return self::$seeding;
	}

	/**
	 * Canonical option-key => default map. The single source of truth for
	 * every `reportedip_hive_*` default: activation seeding, the wizard-skip
	 * seed, the settings-reset re-seed and `ReportedIP_Hive::get_default_options()`
	 * all read from here. Values are typed (bool stays bool, int stays int) and
	 * persisted verbatim through `ReportedIP_Hive_Option_Routing::set()`.
	 *
	 * The three per-site override keys are deliberately absent, they are
	 * blog-scoped and resolved on demand by `ReportedIP_Hive_Option_Routing`.
	 *
	 * @var array<string, scalar>
	 */
	private const SAFE_OPTIONS = array(
		'reportedip_hive_operation_mode'                  => 'local',
		'reportedip_hive_api_key'                         => '',
		'reportedip_hive_api_endpoint'                    => self::API_ENDPOINT,
		'reportedip_hive_trusted_ip_header'               => '',
		'reportedip_hive_trusted_proxy_ranges'            => '',
		'reportedip_hive_max_api_calls_per_hour'          => 0,
		'reportedip_hive_report_cooldown_hours'           => 24,
		'reportedip_hive_report_only_mode'                => false,

		'reportedip_hive_rule_sync_enabled'               => true,
		'reportedip_hive_rule_sync_last_run'              => 0,
		'reportedip_hive_ruleset_waf'                     => '',
		'reportedip_hive_ruleset_bot_signatures'          => '',
		'reportedip_hive_ruleset_disposable_domains'      => '',
		'reportedip_hive_ruleset_scan_paths'              => '',

		'reportedip_hive_waf_enabled'                     => true,
		'reportedip_hive_waf_report_only'                 => false,
		'reportedip_hive_waf_paranoia'                    => 2,
		'reportedip_hive_waf_block_threshold'             => 3,
		'reportedip_hive_waf_dropin_enabled'              => false,
		'reportedip_hive_waf_dropin_skip_authenticated'   => true,

		'reportedip_hive_monitor_bot_verification'        => true,
		'reportedip_hive_bot_action'                      => 'flag',
		'reportedip_hive_disposable_email_action'         => 'monitor',
		'reportedip_hive_block_email_relays'              => false,
		'reportedip_hive_disposable_email_forms'          => 'block',
		'reportedip_hive_comment_honeypot_enabled'        => true,
		'reportedip_hive_comment_spam_action'             => 'spam',
		'reportedip_hive_form_proof_enabled'              => true,
		'reportedip_hive_form_proof_login_forms'          => true,
		'reportedip_hive_form_proof_cf7'                  => false,
		'reportedip_hive_form_adapters_since'             => 0,
		'reportedip_hive_reputation_on_forms'             => true,
		'reportedip_hive_form_proof_field'                => '',
		'reportedip_hive_form_proof_seen'                 => 0,

		'reportedip_hive_prohibited_usernames'            => '',
		'reportedip_hive_prohibited_usernames_baseline'   => true,
		'reportedip_hive_email_rule_mode'                 => 'off',
		'reportedip_hive_email_rules'                     => '',
		'reportedip_hive_registration_limit_enabled'      => true,
		'reportedip_hive_registration_limit_count'        => 3,
		'reportedip_hive_registration_limit_timeframe'    => 60,
		'reportedip_hive_block_unknown_username_login'    => false,

		'reportedip_hive_headers_enabled'                 => false,
		'reportedip_hive_header_xcto'                     => true,
		'reportedip_hive_header_xfo'                      => 'SAMEORIGIN',
		'reportedip_hive_header_referrer'                 => 'strict-origin-when-cross-origin',

		'reportedip_hive_monitor_failed_logins'           => true,
		'reportedip_hive_failed_login_threshold'          => 5,
		'reportedip_hive_failed_login_timeframe'          => 15,
		'reportedip_hive_password_spray_threshold'        => 5,
		'reportedip_hive_password_spray_timeframe'        => 10,

		'reportedip_hive_monitor_comments'                => true,
		'reportedip_hive_comment_spam_threshold'          => 3,
		'reportedip_hive_comment_spam_timeframe'          => 1440,
		'reportedip_hive_monitor_xmlrpc'                  => true,
		'reportedip_hive_xmlrpc_threshold'                => 10,
		'reportedip_hive_xmlrpc_timeframe'                => 60,
		'reportedip_hive_disable_xmlrpc_multicall'        => true,

		'reportedip_hive_monitor_app_passwords'           => true,
		'reportedip_hive_app_password_threshold'          => 5,
		'reportedip_hive_app_password_timeframe'          => 15,
		'reportedip_hive_app_password_require_2fa'        => true,

		'reportedip_hive_monitor_rest_api'                => true,
		'reportedip_hive_rest_threshold'                  => 240,
		'reportedip_hive_rest_timeframe'                  => 5,
		'reportedip_hive_rest_sensitive_threshold'        => 20,
		'reportedip_hive_rest_sensitive_timeframe'        => 5,

		'reportedip_hive_block_user_enumeration'          => true,
		'reportedip_hive_user_enum_threshold'             => 5,
		'reportedip_hive_user_enum_timeframe'             => 5,
		'reportedip_hive_allow_author_archives'           => false,

		'reportedip_hive_monitor_404_scans'               => true,
		'reportedip_hive_scan_404_threshold'              => 12,
		'reportedip_hive_scan_404_timeframe'              => 2,

		'reportedip_hive_monitor_geo_anomaly'             => true,
		'reportedip_hive_geo_window_days'                 => 90,
		'reportedip_hive_geo_revoke_trusted_devices'      => true,
		'reportedip_hive_geo_report_to_api'               => false,

		'reportedip_hive_monitor_woocommerce'             => true,
		'reportedip_hive_decoy_pathblock_enabled'         => true,
		'reportedip_hive_bot_allowlist_enabled'           => true,

		'reportedip_hive_auto_block'                      => true,
		'reportedip_hive_block_duration'                  => 24,
		'reportedip_hive_block_threshold'                 => 75,
		'reportedip_hive_block_escalation_enabled'        => true,
		'reportedip_hive_block_ladder_minutes'            => '5,15,30,1440,2880,10080',
		'reportedip_hive_block_ladder_reset_days'         => 30,
		'reportedip_hive_blocked_page_contact_url'        => '',

		'reportedip_hive_hardening_detect_window_minutes' => 10,
		'reportedip_hive_hardening_detect_min_ips'        => 10,
		'reportedip_hive_hardening_detect_min_attempts'   => 50,

		'reportedip_hive_hide_login_enabled'              => false,
		'reportedip_hive_hide_login_slug'                 => '',
		'reportedip_hive_hide_login_response_mode'        => 'block_page',
		'reportedip_hive_hide_login_token_in_urls'        => false,
		'reportedip_hive_monitor_hide_login_probe'        => true,
		'reportedip_hive_hide_login_probe_threshold'      => 5,
		'reportedip_hive_hide_login_probe_timeframe'      => 10,

		'reportedip_hive_rest_access_mode'                => 'open',
		'reportedip_hive_rest_allowed_namespaces'         => "oembed/1.0\nwp-site-health/v1\ncontact-form-7/v1\nwc/store\nelementor/v1\njetpack/v4\nborlabs-cookie/v1\ncomplianz/v1\ncookie-law-info/v1\nreal-cookie-banner/v1\nsliderrevolution",
		'reportedip_hive_rest_allowed_roles'              => '["administrator"]',
		'reportedip_hive_disable_xmlrpc'                  => false,
		'reportedip_hive_disable_feeds'                   => false,
		'reportedip_hive_block_admin_guests'              => false,
		'reportedip_hive_block_uploads_php'               => false,
		'reportedip_hive_hide_software_info'              => false,

		'reportedip_hive_password_policy_enabled'         => true,
		'reportedip_hive_password_min_length'             => 12,
		'reportedip_hive_password_min_classes'            => 3,
		'reportedip_hive_password_check_hibp'             => false,
		'reportedip_hive_password_policy_all_users'       => false,

		'reportedip_hive_2fa_enabled_global'              => false,
		'reportedip_hive_2fa_allowed_methods'             => '["totp","email","webauthn"]',
		'reportedip_hive_2fa_enforce_roles'               => '["administrator"]',
		'reportedip_hive_2fa_enforce_super_admins'        => true,
		'reportedip_hive_2fa_enforce_grace_days'          => 7,
		'reportedip_hive_2fa_max_skips'                   => 3,
		'reportedip_hive_2fa_enforce_action'              => 'enroll',
		'reportedip_hive_2fa_trusted_devices'             => true,
		'reportedip_hive_2fa_trusted_device_days'         => 30,
		'reportedip_hive_2fa_extended_remember'           => false,
		'reportedip_hive_2fa_ip_allowlist'                => '',
		'reportedip_hive_2fa_branded_login'               => false,
		'reportedip_hive_2fa_notify_new_device'           => true,
		'reportedip_hive_2fa_xmlrpc_app_password_only'    => false,

		'reportedip_hive_2fa_email_subject'               => '',

		'reportedip_hive_2fa_reminder_enabled'            => true,
		'reportedip_hive_2fa_reminder_hard_threshold'     => 5,
		'reportedip_hive_2fa_reminder_hard_roles'         => '["administrator","editor","shop_manager"]',

		'reportedip_hive_2fa_require_on_password_reset'   => true,
		'reportedip_hive_2fa_password_reset_excluded_methods' => '["email"]',
		'reportedip_hive_2fa_password_reset_block_email_only' => true,

		'reportedip_hive_notify_admin'                    => true,
		'reportedip_hive_notify_attacks'                  => 'digest',
		'reportedip_hive_notify_alerts'                   => true,
		'reportedip_hive_notify_recipients'               => '',
		'reportedip_hive_notify_from_name'                => '',
		'reportedip_hive_notify_from_email'               => '',
		'reportedip_hive_notify_sync_to_api'              => false,
		'reportedip_hive_notification_cooldown_minutes'   => 60,
		'reportedip_hive_notify_event_cap_minutes'        => 15,

		'reportedip_hive_log_level'                       => 'info',
		'reportedip_hive_detailed_logging'                => false,
		'reportedip_hive_log_user_agents'                 => false,
		'reportedip_hive_log_referer_domains'             => false,
		'reportedip_hive_minimal_logging'                 => true,
		'reportedip_hive_data_retention_days'             => 30,
		'reportedip_hive_auto_anonymize_days'             => 7,
		'reportedip_hive_delete_data_on_uninstall'        => false,

		'reportedip_hive_enable_caching'                  => true,
		'reportedip_hive_cache_duration'                  => 24,

		/*
		 * Cache generations. Seeded so the rows exist: both are read on the
		 * request path, and a missing row misses the primed option cache and
		 * costs a database query on every request until something bumps it.
		 */
		'reportedip_hive_access_cache_epoch'              => 0,
		'reportedip_hive_cache_epoch'                     => 0,

		'reportedip_hive_negative_cache_duration'         => 2,
		'reportedip_hive_queue_max_age_days'              => 7,
		'reportedip_hive_queue_warning_threshold'         => 50,
		'reportedip_hive_queue_critical_threshold'        => 200,
		'reportedip_hive_processing_timeout_minutes'      => 10,

		'reportedip_hive_auto_footer_enabled'             => false,
		'reportedip_hive_auto_footer_variant'             => 'badge',
		'reportedip_hive_auto_footer_align'               => 'center',
	);

	/**
	 * Resolve the active notification recipient list.
	 *
	 * Reads the comma-separated `reportedip_hive_notify_recipients` option and
	 * filters every entry through `is_email()`. Falls back to the WordPress
	 * `admin_email` when the option is empty or fully invalid so existing call
	 * sites keep working.
	 *
	 * @return string[] Validated recipient addresses, never empty.
	 * @since  1.5.3
	 */
	public static function notify_recipients(): array {
		$raw   = (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_notify_recipients', '' );
		$parts = array_filter( array_map( 'trim', explode( ',', $raw ) ) );
		$valid = array();
		foreach ( $parts as $candidate ) {
			$clean = sanitize_email( $candidate );
			if ( '' !== $clean && is_email( $clean ) ) {
				$valid[] = $clean;
			}
		}
		if ( empty( $valid ) ) {
			$fallback = (string) get_option( 'admin_email', '' );
			if ( '' !== $fallback && is_email( $fallback ) ) {
				$valid[] = $fallback;
			}
		}
		return array_values( array_unique( $valid ) );
	}

	/**
	 * Brand default for the From-Name when no custom value is configured.
	 *
	 * Used as a last-resort fallback only, the regular default is the site's
	 * own bloginfo('name'), which makes the From line read like the user's
	 * site (e.g. "example.com" instead of a generic "ReportedIP").
	 */
	public const NOTIFY_FROM_NAME_DEFAULT = 'ReportedIP';

	/**
	 * Computed default for the From-Name field, what the placeholder /
	 * settings UI should suggest when the user hasn't overridden the option.
	 *
	 * Uses the site's bloginfo('name') so plugin mails read like they came
	 * from the user's own site (e.g. "example.com"). Falls back to the brand
	 * default ("ReportedIP") only when the site has no name set.
	 *
	 * @return string
	 */
	public static function notify_from_name_default(): string {
		$site_name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$site_name = trim( $site_name );
		return '' !== $site_name ? $site_name : self::NOTIFY_FROM_NAME_DEFAULT;
	}

	/**
	 * Resolve the active From: header components for outgoing mails.
	 *
	 * Reads `reportedip_hive_notify_from_name` and
	 * `reportedip_hive_notify_from_email`. Defaults are picked to make the
	 * mail look like it originated from the user's own site:
	 *   - name  → `get_bloginfo('name')` (e.g. "example.com"), falls back to the
	 *             brand default if the site has no bloginfo name.
	 *   - email → WordPress `admin_email`. Note: when the relay is active,
	 *             the service overrides the envelope-from to noreply@reportedip.com
	 *             for SPF/DKIM alignment and only adopts the display name from
	 *             this header.
	 *
	 * @return array{name:string,email:string}
	 * @since  1.5.3
	 */
	public static function notify_from(): array {
		$name = trim( (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_notify_from_name', '' ) );
		if ( '' === $name ) {
			$name = self::notify_from_name_default();
		}

		$email = sanitize_email( (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_notify_from_email', '' ) );
		if ( '' === $email || ! is_email( $email ) ) {
			$email = (string) get_option( 'admin_email', '' );
		}

		return array(
			'name'  => $name,
			'email' => $email,
		);
	}

	/**
	 * Protection-level presets. Each level sets the four base threshold
	 * options in one move; the medium level is the plain option default and
	 * the recommendation uses `medium`.
	 *
	 * @return array<string, array<string, int>>
	 * @since  2.1.54
	 */
	public static function protection_presets(): array {
		return array(
			'low'      => array(
				'failed_login_threshold' => 10,
				'failed_login_timeframe' => 30,
				'block_duration'         => 1,
				'block_threshold'        => 90,
			),
			'medium'   => array(
				'failed_login_threshold' => 5,
				'failed_login_timeframe' => 15,
				'block_duration'         => 24,
				'block_threshold'        => 75,
			),
			'high'     => array(
				'failed_login_threshold' => 3,
				'failed_login_timeframe' => 15,
				'block_duration'         => 48,
				'block_threshold'        => 60,
			),
			'paranoid' => array(
				'failed_login_threshold' => 2,
				'failed_login_timeframe' => 10,
				'block_duration'         => 168,
				'block_threshold'        => 25,
			),
		);
	}

	/**
	 * Return the canonical option-key => default map.
	 *
	 * @return array<string, scalar>
	 * @since  2.0.2
	 */
	public static function all_option_defaults(): array {
		/**
		 * Extend the option defaults.
		 *
		 * Every key an add-on registers through `reportedip_hive_settings_spec`
		 * needs its default here, the activation seed, the reset and the JSON
		 * export read this map.
		 *
		 * @param array<string, scalar> $defaults Option key to default.
		 * @since 3.0.0
		 */
		return apply_filters( 'reportedip_hive_option_defaults', self::SAFE_OPTIONS );
	}

	/**
	 * Back-compat alias for {@see all_option_defaults()}.
	 *
	 * @return array<string, scalar>
	 * @since  1.4.0
	 */
	public static function safe_options(): array {
		return self::all_option_defaults();
	}

	/**
	 * Runtime marker: the plugin version this install was first seeded
	 * under by {@see ReportedIP_Hive::maybe_seed_on_upgrade()}. Not a
	 * setting, never exported.
	 *
	 * @since 3.0.0
	 */
	public const OPTION_FIRST_SEEDED = 'reportedip_hive_first_seeded_version';

	/**
	 * Record where this install started, once.
	 *
	 * Called by the upgrade seed with the version it seeded before (empty on
	 * a fresh install). An install updated from an earlier release keeps
	 * that release, a fresh one the running version. Sites from before
	 * 2.1.2, which knew no seed marker, count as fresh.
	 *
	 * @param string $previous Version of the previous seed, '' when none.
	 * @return void
	 * @since  3.0.0
	 */
	public static function note_first_seeded_version( $previous ) {
		if ( '' !== (string) ReportedIP_Hive_Option_Routing::get( self::OPTION_FIRST_SEEDED, '' ) ) {
			return;
		}
		$version = '' !== (string) $previous ? (string) $previous : REPORTEDIP_HIVE_VERSION;
		ReportedIP_Hive_Option_Routing::set( self::OPTION_FIRST_SEEDED, $version );
	}

	/**
	 * The version this install was first seeded under, '' while the
	 * install has not run a seed yet (a fresh install).
	 *
	 * Before the marker is written the previous seed version answers, so
	 * an add-on that reads this ahead of the upgrade seed in the same
	 * request still sees the release the site came from.
	 *
	 * @return string
	 * @since  3.0.0
	 */
	public static function first_seeded_version() {
		$first = (string) ReportedIP_Hive_Option_Routing::get( self::OPTION_FIRST_SEEDED, '' );
		return '' !== $first ? $first : (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_seeded_version', '' );
	}

	/**
	 * Seed every default that is not yet present, routed through
	 * `ReportedIP_Hive_Option_Routing` so network-wide keys land in sitemeta on
	 * Multisite instead of a single blog's options table. Existing values are
	 * never overwritten, this is the shared seeder for activation, the
	 * wizard-skip path and the settings-reset re-seed.
	 *
	 * @return void
	 * @since  2.0.2
	 */
	public static function seed_missing(): void {
		$sentinel = '__rip_hive_default_unset__';
		$seeded   = array();

		self::$seeding = true;
		try {
			foreach ( self::all_option_defaults() as $option_key => $default_value ) {
				if ( $sentinel !== ReportedIP_Hive_Option_Routing::get( $option_key, $sentinel ) ) {
					continue;
				}
				if ( is_bool( $default_value ) ) {
					$default_value = $default_value ? 1 : 0;
				}
				ReportedIP_Hive_Option_Routing::set( $option_key, $default_value );
				$seeded[] = $option_key;
			}
		} finally {
			self::$seeding = false;
		}

		self::run_seed_effects( $seeded );
	}

	/**
	 * Run the side effects of the settings that were just seeded.
	 *
	 * A seeded value has to behave exactly like a written one. The computation
	 * check is the case that forced this: its grace clock is stamped by the
	 * `stamp_form_proof_pow` effect, and a default nobody ever writes never
	 * stamps it. The check would then be handed out on every form and enforced
	 * on none, which looks like working protection and is none.
	 *
	 * @param string[] $seeded Option keys written by {@see seed_missing()}.
	 * @return void
	 * @since  2.1.59
	 */
	private static function run_seed_effects( array $seeded ) {
		$tokens = self::seed_effect_tokens( $seeded );

		if ( ! $tokens || ! class_exists( 'ReportedIP_Hive_Settings_Effects' ) ) {
			return;
		}

		foreach ( $tokens as $token ) {
			ReportedIP_Hive_Settings_Effects::queue( $token );
		}

		ReportedIP_Hive_Settings_Effects::run_queued();
	}

	/**
	 * The side-effect tokens a set of seeded settings owes.
	 *
	 * Pure, so the contract can be checked without the effect machinery and
	 * without WordPress: a seeded setting owes exactly the tokens its registry
	 * entry declares, each one once, minus the {@see OPERATOR_EFFECTS}.
	 *
	 * @param string[] $seeded Option keys.
	 * @return string[]
	 * @since  2.1.59
	 */
	public static function seed_effect_tokens( array $seeded ) {
		if ( ! $seeded || ! class_exists( 'ReportedIP_Hive_Settings_Registry' ) ) {
			return array();
		}

		$spec   = ReportedIP_Hive_Settings_Registry::spec();
		$tokens = array();

		foreach ( $seeded as $option_key ) {
			foreach ( (array) ( $spec[ $option_key ]['side_effects'] ?? array() ) as $token ) {
				if ( in_array( (string) $token, self::OPERATOR_EFFECTS, true ) ) {
					continue;
				}
				$tokens[ (string) $token ] = true;
			}
		}

		return array_keys( $tokens );
	}

	/**
	 * Recommendation rank per tier. Free and Contributor share one level,
	 * Business and Enterprise share another; the map only knows three.
	 *
	 * @var array<string, int>
	 */
	private const RECOMMENDATION_RANK = array(
		'free'         => 0,
		'contributor'  => 0,
		'professional' => 1,
		'business'     => 2,
		'enterprise'   => 2,
	);

	/**
	 * Recommendation rank of a tier; unknown slugs rank as `free`.
	 *
	 * The tier-upgrade listener compares ranks to decide whether a change
	 * unlocks anything the recommendation should switch on.
	 *
	 * @param string $tier Tier slug.
	 * @return int
	 * @since  2.1.54
	 */
	public static function recommendation_rank( string $tier ): int {
		return self::RECOMMENDATION_RANK[ $tier ] ?? 0;
	}

	/**
	 * The recommended configuration for a tier, as option key => value.
	 *
	 * Every key is a registry key so the map can be written through
	 * `ReportedIP_Hive_Settings_Apply::apply()`. Each rank contains the rank
	 * below it. Values that the Quickstart asks about explicitly (2FA for
	 * administrators, the footer badge, alert mails) are deliberately absent:
	 * a later tier upgrade must not flip them back against the admin's choice.
	 * The adaptive 2FA policies are absent as well: the registry filter strips
	 * `administrator` until an administrator has passed one challenge, so a
	 * recommendation would be a silent no-op on every fresh site.
	 * The comment spam counter is carried at its shipped value rather than a
	 * second number of its own: a site that runs the Quickstart again after
	 * years on the old five-an-hour pair should come out where a fresh
	 * install does.
	 * Professional switches on the storefront 2FA module: it only ever
	 * challenges WooCommerce customers who enrolled or are enforced, so it is
	 * inert without WooCommerce and safe to recommend.
	 *
	 * @param string $tier Tier slug; unknown slugs resolve to `free`.
	 * @param string $mode `community` or `local`. Local Shield has no
	 *                     reputation to confirm a bot verdict, so bots stay
	 *                     on `flag` there.
	 * @return array<string, mixed>
	 * @since  2.1.54
	 */
	public static function recommended( string $tier, string $mode = 'community' ): array {
		$rank = self::recommendation_rank( $tier );

		$values = array(
			'reportedip_hive_headers_enabled'         => 1,
			'reportedip_hive_bot_action'              => 'community' === $mode ? 'block' : 'flag',
			'reportedip_hive_disposable_email_action' => 'block',
			'reportedip_hive_disposable_email_forms'  => 'block',
			'reportedip_hive_comment_spam_threshold'  => self::SAFE_OPTIONS['reportedip_hive_comment_spam_threshold'],
			'reportedip_hive_comment_spam_timeframe'  => self::SAFE_OPTIONS['reportedip_hive_comment_spam_timeframe'],
		);

		if ( 'community' === $mode ) {
			$values['reportedip_hive_reputation_on_forms'] = 1;
		}
		foreach ( self::protection_presets()['medium'] as $suffix => $value ) {
			$values[ 'reportedip_hive_' . $suffix ] = $value;
		}

		$values['reportedip_hive_form_proof_cf7'] = 1;

		if ( $rank >= 1 ) {
			$values['reportedip_hive_data_retention_days'] = 90;
		}

		if ( $rank >= 2 ) {
			$values['reportedip_hive_data_retention_days'] = 365;
		}

		/**
		 * Extend the recommendation map.
		 *
		 * @param array<string, mixed> $values Option key to recommended value.
		 * @param string               $tier   Tier slug the recommendation is for.
		 * @param string               $mode   `community` or `local`.
		 * @since 3.0.0
		 */
		$values = apply_filters( 'reportedip_hive_recommended_values', $values, $tier, $mode );

		return self::without_absent_form_plugins( is_array( $values ) ? $values : array() );
	}

	/**
	 * Which of the new tier's recommended values may be written.
	 *
	 * A key is selected when the new recommendation differs from the old one
	 * and the stored value still equals either the seed default or the old
	 * recommendation. Anything the admin changed deliberately is left alone.
	 * Pure: no option reads, so the rule is unit-testable.
	 *
	 * @param array<string, mixed> $previous Recommendation of the previous tier.
	 * @param array<string, mixed> $next     Recommendation of the new tier.
	 * @param array<string, mixed> $seed     `Defaults::all_option_defaults()`.
	 * @param array<string, mixed> $current  Stored values, key => value; a missing key counts as untouched.
	 * @return array<string, mixed> Subset of `$next` to apply, sorted by key.
	 * @since  3.0.1
	 */
	public static function select_upgrade_values( array $previous, array $next, array $seed, array $current ) {
		$selected = array();
		foreach ( $next as $key => $value ) {
			if ( array_key_exists( $key, $previous ) && self::same_value( $key, $previous[ $key ], $value ) ) {
				continue;
			}
			if ( ! array_key_exists( $key, $current ) ) {
				$selected[ $key ] = $value;
				continue;
			}
			$stored    = $current[ $key ];
			$untouched = ( array_key_exists( $key, $seed ) && self::same_value( $key, $seed[ $key ], $stored ) )
				|| ( array_key_exists( $key, $previous ) && self::same_value( $key, $previous[ $key ], $stored ) );
			if ( $untouched ) {
				$selected[ $key ] = $value;
			}
		}
		ksort( $selected );
		return $selected;
	}

	/**
	 * Registry-normalised equality, so `true`, `1` and `'1'` compare equal.
	 *
	 * @param string $key Option key.
	 * @param mixed  $a   First value.
	 * @param mixed  $b   Second value.
	 * @return bool
	 */
	private static function same_value( $key, $a, $b ) {
		return ReportedIP_Hive_Settings_Registry::normalize_value( $key, $a )
			=== ReportedIP_Hive_Settings_Registry::normalize_value( $key, $b );
	}

	/**
	 * Apply the recommendation delta between two tiers through the settings
	 * registry. Returns the keys that were actually written.
	 *
	 * @param string $prev Previous tier slug.
	 * @param string $next New tier slug.
	 * @return string[] Applied option keys.
	 * @since  3.0.1
	 */
	public static function apply_recommended_diff( $prev, $next ) {
		$mode = (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_operation_mode', 'local' );
		$new  = self::recommended( (string) $next, $mode );

		$values = self::select_upgrade_values(
			self::recommended( (string) $prev, $mode ),
			$new,
			self::all_option_defaults(),
			ReportedIP_Hive_Settings_Registry::current_values( array_keys( $new ) )
		);
		if ( empty( $values ) ) {
			return array();
		}

		$result  = ReportedIP_Hive_Settings_Apply::apply( $values, 'tier_upgrade' );
		$applied = array();
		foreach ( $result['results'] as $key => $row ) {
			if ( ReportedIP_Hive_Settings_Apply::STATUS_APPLIED === $row['status'] ) {
				$applied[] = (string) $key;
			}
		}
		return $applied;
	}

	/**
	 * Listener on `reportedip_hive_tier_changed`: a rank increase applies the
	 * recommendation delta of the new plan to untouched settings. While an
	 * add-on runs, the add-on's own listener does this together with its
	 * banner, so the free plugin stays out and nothing is written twice.
	 *
	 * @param string $prev Previous tier slug.
	 * @param string $next New tier slug.
	 * @return void
	 * @since  3.0.1
	 */
	public static function on_tier_changed( $prev, $next ) {
		if ( ReportedIP_Hive_Addon_Notice::addon_running() ) {
			return;
		}
		if ( self::recommendation_rank( (string) $next ) > self::recommendation_rank( (string) $prev ) ) {
			self::apply_recommended_diff( (string) $prev, (string) $next );
		}
	}

	/**
	 * Drop the adapter switches of form plugins that are not installed.
	 *
	 * A switch for a form plugin the site does not run protects nothing,
	 * and turning it on in a plan change or the quickstart wrote a row per
	 * plugin into the audit trail for nothing. Detection is the same one the
	 * protection page uses.
	 *
	 * @param array<string, mixed> $values Recommendation.
	 * @return array<string, mixed>
	 * @since  3.0.1
	 */
	public static function without_absent_form_plugins( array $values ) {
		if ( ! class_exists( 'ReportedIP_Hive_Form_Adapters' ) ) {
			return $values;
		}
		$adapters = ReportedIP_Hive_Form_Adapters::get_instance();
		foreach ( ReportedIP_Hive_Form_Adapters::adapters() as $slug => $adapter ) {
			if ( isset( $adapter['option'] ) && array_key_exists( $adapter['option'], $values ) && ! $adapters->detected( (string) $slug ) ) {
				unset( $values[ $adapter['option'] ] );
			}
		}
		return $values;
	}
}
