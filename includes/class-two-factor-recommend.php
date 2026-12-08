<?php
/**
 * Login-time 2FA reminder for users without an active method.
 *
 * Counts how many times a user has logged in without configuring 2FA, renders
 * a soft banner on every admin page until they set it up, and, once a
 * site-configurable threshold is reached, flips a transient that the existing
 * onboarding wizard ({@see ReportedIP_Hive_Two_Factor_Onboarding}) picks up to
 * hard-block privileged roles. Customer / Subscriber / Author roles only ever
 * see the soft banner so a missing phone never locks anyone out of WooCommerce.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     1.6.1
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Hooks the login-reminder lifecycle. Public API is fully static, the class
 * has no per-request state. Counter and last-seen timestamp live in user-meta;
 * the dismiss flag is a short-lived transient that re-arms on the next login.
 *
 * @since 1.6.1
 */
class ReportedIP_Hive_Two_Factor_Recommend {

	/**
	 * User-meta key for the per-user reminder counter.
	 */
	const META_COUNT = 'reportedip_hive_2fa_reminder_count';

	/**
	 * User-meta key for the last `wp_login` timestamp that incremented the counter.
	 */
	const META_LAST_SEEN = 'reportedip_hive_2fa_reminder_last_seen';

	/**
	 * Minimum seconds between two counter increments. Protects against
	 * a logout/login loop inflating the count to the hard threshold.
	 */
	const SPAM_GUARD_SECS = 60;

	/**
	 * Hardcap so the counter never overflows or grows unbounded.
	 */
	const HARD_CAP = 99;

	/**
	 * Transient prefix used by the "Remind me later" button to suppress the
	 * banner for the configured cooldown window.
	 */
	const DISMISS_TRANSIENT_PREFIX = 'rip_hive_2fa_dismiss_';

	/**
	 * TTL for the dismiss transient. 14 days, enough that the reminder does
	 * not become daily friction, short enough that a user who lost interest
	 * in 2FA still gets nudged on a slow cadence.
	 */
	const DISMISS_TTL = 1209600;

	/**
	 * User-meta flag for the permanent opt-out link ("Don't show this again").
	 * Hard-block for privileged roles still kicks in once the counter reaches
	 * the threshold, the opt-out only silences the SOFT banner.
	 */
	const META_OPTOUT = 'reportedip_hive_2fa_reminder_optout';

	/**
	 * Site-wide options.
	 */
	const OPT_ENABLED        = 'reportedip_hive_2fa_reminder_enabled';
	const OPT_HARD_THRESHOLD = 'reportedip_hive_2fa_reminder_hard_threshold';
	const OPT_HARD_ROLES     = 'reportedip_hive_2fa_reminder_hard_roles';

	/**
	 * Defaults if the options were never written.
	 */
	const DEFAULT_THRESHOLD  = 5;
	const DEFAULT_HARD_ROLES = array( 'administrator', 'editor', 'shop_manager' );

	/**
	 * Wire the WordPress hooks. Idempotent, calling twice is safe.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 30, 2 );
		add_action( 'reportedip_hive_2fa_method_enabled', array( __CLASS__, 'reset' ), 10, 2 );
		add_action( 'admin_notices', array( __CLASS__, 'maybe_render_soft_banner' ) );
		add_action( 'admin_post_reportedip_hive_2fa_remind_later', array( __CLASS__, 'handle_remind_later' ) );
		add_action( 'admin_post_reportedip_hive_2fa_remind_never', array( __CLASS__, 'handle_remind_never' ) );
	}

	/**
	 * Whether the reminder feature is enabled site-wide. It needs two-factor
	 * itself switched on: without it the setup page is not registered and
	 * the login asks for no second factor, so the banner would link to a
	 * page that does not exist and the hard block could never follow.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		if ( ! class_exists( 'ReportedIP_Hive_Two_Factor' ) || ! ReportedIP_Hive_Two_Factor::is_globally_enabled() ) {
			return false;
		}
		return (bool) ReportedIP_Hive_Option_Routing::get( self::OPT_ENABLED, true );
	}

	/**
	 * `wp_login` callback, increment the counter and, if the threshold is
	 * crossed for a privileged role, set the onboarding-wizard transient so
	 * the existing redirect logic kicks the user into the hard-block flow.
	 *
	 * @param string  $user_login Login name (unused).
	 * @param mixed   $user       WP_User on success, anything else is a no-op.
	 * @return void
	 */
	public static function on_login( $user_login, $user ) {
		unset( $user_login );
		if ( ! ( $user instanceof \WP_User ) ) {
			return;
		}
		if ( ! self::is_enabled() ) {
			return;
		}
		if ( ! self::is_site_method_available() ) {
			return;
		}
		if ( self::has_any_2fa( $user->ID ) ) {
			self::reset( $user->ID, '' );
			return;
		}

		$last_seen = (int) get_user_meta( $user->ID, self::META_LAST_SEEN, true );
		if ( $last_seen > 0 && ( time() - $last_seen ) < self::SPAM_GUARD_SECS ) {
			return;
		}

		$count = (int) get_user_meta( $user->ID, self::META_COUNT, true );
		$count = min( self::HARD_CAP, $count + 1 );
		update_user_meta( $user->ID, self::META_COUNT, $count );
		update_user_meta( $user->ID, self::META_LAST_SEEN, time() );

		if ( self::should_hard_block( $user ) && class_exists( 'ReportedIP_Hive_Two_Factor_Onboarding' ) ) {
			if ( ReportedIP_Hive_Two_Factor_Onboarding::is_skip_snoozed( $user->ID ) ) {
				return;
			}
			$ttl = defined( 'ReportedIP_Hive_Two_Factor_Onboarding::TRANSIENT_TTL' )
				? ReportedIP_Hive_Two_Factor_Onboarding::TRANSIENT_TTL
				: 30 * MINUTE_IN_SECONDS;
			set_transient(
				ReportedIP_Hive_Two_Factor_Onboarding::TRANSIENT_PREFIX . $user->ID,
				1,
				$ttl
			);
		}
	}

	/**
	 * Reset the counter, fired by `reportedip_hive_2fa_method_enabled` when
	 * the user activates any method. The signature matches the action so we
	 * can hook it directly.
	 *
	 * @param int    $user_id User whose 2FA just went live.
	 * @param string $method  Method id (unused; reset is method-agnostic).
	 * @return void
	 */
	public static function reset( $user_id, $method = '' ) {
		unset( $method );
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return;
		}
		delete_user_meta( $user_id, self::META_COUNT );
		delete_user_meta( $user_id, self::META_LAST_SEEN );
		delete_user_meta( $user_id, self::META_OPTOUT );
	}

	/**
	 * Whether the user has at least one active 2FA method.
	 *
	 * @param int $user_id
	 * @return bool
	 */
	public static function has_any_2fa( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return false;
		}
		if ( ! class_exists( 'ReportedIP_Hive_Two_Factor' ) ) {
			return false;
		}
		$methods = ReportedIP_Hive_Two_Factor::get_user_enabled_methods( $user_id );
		return ! empty( $methods );
	}

	/**
	 * Whether at least one 2FA method is enabled for the whole site.
	 * If the operator has nothing in the allow list there is nothing for the
	 * end-user to activate, so the reminder stays silent.
	 *
	 * @return bool
	 */
	public static function is_site_method_available() {
		if ( ! class_exists( 'ReportedIP_Hive_Two_Factor' ) ) {
			return false;
		}
		$allowed = ReportedIP_Hive_Two_Factor::get_allowed_methods();
		return ! empty( $allowed );
	}

	/**
	 * Whether this user should be hard-blocked at the next admin page render.
	 *
	 * @param int|\WP_User $user
	 * @return bool
	 */
	public static function should_hard_block( $user ) {
		$user_obj = ( $user instanceof \WP_User ) ? $user : get_userdata( (int) $user );
		if ( ! ( $user_obj instanceof \WP_User ) ) {
			return false;
		}
		if ( ! self::is_enabled() ) {
			return false;
		}
		if ( self::has_any_2fa( $user_obj->ID ) ) {
			return false;
		}

		$threshold = (int) ReportedIP_Hive_Option_Routing::get( self::OPT_HARD_THRESHOLD, self::DEFAULT_THRESHOLD );
		if ( $threshold <= 0 ) {
			return false;
		}
		$count = (int) get_user_meta( $user_obj->ID, self::META_COUNT, true );
		if ( $count < $threshold ) {
			return false;
		}

		return self::user_in_hard_roles( $user_obj );
	}

	/**
	 * Whether the soft banner should render for the given user.
	 *
	 * @param int $user_id
	 * @return bool
	 */
	public static function should_show_soft( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return false;
		}
		if ( ! self::is_enabled() ) {
			return false;
		}
		if ( (bool) get_user_meta( $user_id, self::META_OPTOUT, true ) ) {
			return false;
		}
		if ( self::has_any_2fa( $user_id ) ) {
			return false;
		}

		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User && self::should_hard_block( $user ) ) {
			return false;
		}

		$count = (int) get_user_meta( $user_id, self::META_COUNT, true );
		if ( $count <= 0 ) {
			return false;
		}

		if ( get_transient( self::DISMISS_TRANSIENT_PREFIX . $user_id ) ) {
			return false;
		}
		return true;
	}

	/**
	 * `admin_notices` callback, render the soft reminder banner.
	 *
	 * @return void
	 */
	public static function maybe_render_soft_banner() {
		$user_id = get_current_user_id();
		if ( ! $user_id || ! self::should_show_soft( $user_id ) ) {
			return;
		}
		$notice_id = 'twofa_recommend';
		if ( ReportedIP_Hive_Admin_Notice::is_dismissed( $notice_id, $user_id ) ) {
			return;
		}

		$user         = get_userdata( $user_id );
		$count        = (int) get_user_meta( $user_id, self::META_COUNT, true );
		$threshold    = (int) ReportedIP_Hive_Option_Routing::get( self::OPT_HARD_THRESHOLD, self::DEFAULT_THRESHOLD );
		$is_hard_role = self::user_in_hard_roles( $user );

		$setup_url        = class_exists( 'ReportedIP_Hive_Two_Factor_Onboarding' )
			? ReportedIP_Hive_Two_Factor_Onboarding::get_onboarding_url()
			: admin_url( 'profile.php#reportedip-hive-2fa' );
		$remind_never_url = wp_nonce_url(
			admin_url( 'admin-post.php?action=reportedip_hive_2fa_remind_never' ),
			'reportedip_hive_2fa_remind_never'
		);

		if ( $is_hard_role && $threshold > 0 ) {
			$body = sprintf(
				/* translators: 1: current reminder count, 2: hard-block threshold */
				__( 'A second factor (authenticator app, email or passkey) keeps your login safe even if your password leaks. Reminder %1$d of %2$d, after that you will need to set 2FA up before continuing.', 'reportedip-hive' ),
				(int) $count,
				(int) $threshold
			);
		} else {
			$body = __( 'A second factor (authenticator app, email or passkey) keeps your login safe even if your password leaks.', 'reportedip-hive' );
		}

		ReportedIP_Hive_Admin_Notice::render(
			array(
				'variant'           => 'warning',
				'dismissible'       => true,
				'data_notice_id'    => $notice_id,
				'extra_classes'     => 'rip-2fa-recommend',
				'title'             => __( 'Two-factor authentication is recommended for your account', 'reportedip-hive' ),
				'body'              => $body,
				'primary_action'    => array(
					'label' => __( 'Set up now', 'reportedip-hive' ),
					'url'   => $setup_url,
				),
				'secondary_actions' => array(
					array(
						'type'        => 'form',
						'label'       => __( 'Remind me later', 'reportedip-hive' ),
						'form_action' => 'reportedip_hive_2fa_remind_later',
						'nonce'       => 'reportedip_hive_2fa_remind_later',
					),
				),
				'muted_link'        => array(
					'label' => __( "Don't show this again", 'reportedip-hive' ),
					'url'   => $remind_never_url,
				),
			)
		);
	}

	/**
	 * `admin-post.php?action=reportedip_hive_2fa_remind_later` handler.
	 *
	 * @return void
	 */
	public static function handle_remind_later() {
		$user_id = get_current_user_id();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'Permission denied.', 'reportedip-hive' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'reportedip_hive_2fa_remind_later' );

		set_transient( self::DISMISS_TRANSIENT_PREFIX . $user_id, 1, self::DISMISS_TTL );

		$redirect = wp_get_referer();
		if ( ! $redirect ) {
			$redirect = admin_url();
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * `admin-post.php?action=reportedip_hive_2fa_remind_never` handler.
	 *
	 * Sets the permanent per-user opt-out. The hard-block onboarding path
	 * for privileged roles is not affected, that path is driven by the
	 * login-counter transient set in {@see on_login()}, not by this banner.
	 *
	 * @return void
	 * @since  2.0.16
	 */
	public static function handle_remind_never() {
		$user_id = get_current_user_id();
		if ( ! $user_id ) {
			wp_die( esc_html__( 'Permission denied.', 'reportedip-hive' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'reportedip_hive_2fa_remind_never' );

		update_user_meta( $user_id, self::META_OPTOUT, 1 );

		$redirect = wp_get_referer();
		if ( ! $redirect ) {
			$redirect = admin_url();
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Resolve the configured hard-block roles, sanitising the option value
	 * (which may be a JSON string or a plain array depending on saved state).
	 *
	 * @return string[]
	 */
	private static function get_hard_roles() {
		$raw = ReportedIP_Hive_Option_Routing::get( self::OPT_HARD_ROLES, self::DEFAULT_HARD_ROLES );
		if ( is_string( $raw ) ) {
			$decoded = json_decode( $raw, true );
			$raw     = is_array( $decoded ) ? $decoded : self::DEFAULT_HARD_ROLES;
		}
		if ( ! is_array( $raw ) || empty( $raw ) ) {
			return self::DEFAULT_HARD_ROLES;
		}
		$clean = array_values(
			array_filter(
				array_map( 'sanitize_key', $raw ),
				static function ( $role ) {
					return '' !== (string) $role;
				}
			)
		);
		return ! empty( $clean ) ? $clean : self::DEFAULT_HARD_ROLES;
	}

	/**
	 * Whether the user has any role configured for hard-block.
	 *
	 * @param mixed $user
	 * @return bool
	 */
	private static function user_in_hard_roles( $user ) {
		if ( ! ( $user instanceof \WP_User ) ) {
			return false;
		}
		$user_roles = $user->roles;
		$hard_roles = self::get_hard_roles();
		return ! empty( array_intersect( $user_roles, $hard_roles ) );
	}
}
