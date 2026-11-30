<?php
/**
 * Offer of the Community Network on the plugin pages when a key is stored
 * but the site runs in Local Shield.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     3.0.12
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One card with what the Community Network does, the data it sends (the
 * wording of the quickstart), a consent box and one button. The mode never
 * changes without the ticked box; the switch is the one of the quickstart
 * and the mode AJAX, {@see ReportedIP_Hive_Mode_Manager::set_mode()}. The
 * card prints through {@see ReportedIP_Hive_Admin_Settings::render_inline_notices()},
 * so it shows on the plugin pages only, and each user can hide it.
 *
 * @since 3.0.12
 */
final class ReportedIP_Hive_Community_Offer {

	/**
	 * admin-post action and nonce action of the card.
	 *
	 * @var string
	 */
	const ACTION = 'reportedip_hive_community_offer';

	/**
	 * Notice id of the per-user dismissal ({@see ReportedIP_Hive_Admin_Notice::is_dismissed()}).
	 *
	 * @var string
	 */
	const NOTICE_ID = 'community_offer';

	/**
	 * Transient prefix carrying the result of a switch back to the page.
	 *
	 * @var string
	 */
	const RESULT_TRANSIENT = 'reportedip_hive_community_offer_result_';

	/**
	 * Option with the consent given on the card, routed like the mode:
	 * `time` (UNIX time, UTC), `user_id` and `version` of the consent text.
	 * Kept after the audit log has rotated, so the consent stays provable.
	 *
	 * @var string
	 */
	const CONSENT_OPTION = 'reportedip_hive_community_consent';

	/**
	 * Version of the consent text the card shows. Raise it with every change
	 * of the list of data or of the consent sentence.
	 *
	 * @var int
	 */
	const CONSENT_VERSION = 1;

	/**
	 * Wire the admin-post handler.
	 *
	 * @return void
	 */
	public static function register() {
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
	}

	/**
	 * Whether the current user should see the card: allowed to change the
	 * settings, a key is stored, the site runs in Local Shield and the user
	 * did not hide the card.
	 *
	 * @return bool
	 */
	public static function is_due() {
		return ReportedIP_Hive_Option_Routing::current_user_can_manage()
			&& '' !== (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' )
			&& ReportedIP_Hive_Mode_Manager::get_instance()->is_local_mode()
			&& ! ReportedIP_Hive_Admin_Notice::is_dismissed( self::NOTICE_ID );
	}

	/**
	 * Print the result of the last switch, then the card if due.
	 *
	 * @return void
	 */
	public static function render() {
		$result = get_transient( self::RESULT_TRANSIENT . get_current_user_id() );
		if ( is_array( $result ) ) {
			delete_transient( self::RESULT_TRANSIENT . get_current_user_id() );
			?>
			<div class="rip-alert <?php echo ! empty( $result['ok'] ) ? 'rip-alert--success' : 'rip-alert--error'; ?>" role="status"><?php echo esc_html( (string) ( $result['message'] ?? '' ) ); ?></div>
			<?php
		}
		if ( ! self::is_due() ) {
			return;
		}
		$origin = ReportedIP_Hive_Key_Origin::sentence();
		?>
		<form class="rip-card rip-community-offer" id="rip-community-offer" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTION ); ?>" />
			<?php wp_nonce_field( self::ACTION, '_rip_offer_nonce' ); ?>
			<div class="rip-card__header">
				<h2 class="rip-card__title">
					<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2c3 3.6 4.7 7.4 4.7 10s-1.7 6.4-4.7 10c-3-3.6-4.7-7.4-4.7-10s1.7-6.4 4.7-10z"/></svg>
					<?php esc_html_e( 'Join the community network', 'reportedip-hive' ); ?>
				</h2>
				<button type="submit" name="dismiss" value="1" formnovalidate class="rip-button rip-button--ghost rip-button--sm"><?php esc_html_e( 'Hide this card', 'reportedip-hive' ); ?></button>
			</div>
			<div class="rip-card__body">
				<?php if ( '' !== $origin ) : ?>
					<p class="rip-community-offer__origin"><strong><?php echo esc_html( $origin ); ?></strong></p>
				<?php endif; ?>
				<p><?php esc_html_e( 'This site runs in Local Shield and blocks only what it sees itself. In the Community Network it also refuses addresses the network already knows and reports the attacks it blocks, so every member is warned.', 'reportedip-hive' ); ?></p>
				<p class="rip-mb-2"><strong><?php esc_html_e( 'What the site sends to reportedip.com in Community mode:', 'reportedip-hive' ); ?></strong></p>
				<ul class="rip-mode-card__features rip-community-offer__data">
					<li><?php esc_html_e( 'Reports of the attacks it blocks: IP address, type of attack, number of attempts and the name and address of this site.', 'reportedip-hive' ); ?></li>
					<li><?php esc_html_e( 'Reputation lookups: the IP address of every sign-in attempt and of every submission of a public form.', 'reportedip-hive' ); ?></li>
					<li><?php esc_html_e( 'Addresses you add to the whitelist, as feedback to the network.', 'reportedip-hive' ); ?></li>
					<li><?php esc_html_e( 'With every request, including the key check and the rule download every six hours: the Community Access Key, the address of this site and the versions of Hive and WordPress.', 'reportedip-hive' ); ?></li>
				</ul>
				<p class="rip-help-text">
					<?php esc_html_e( 'Never user names, passwords, the content of comments or forms, or full user agents.', 'reportedip-hive' ); ?>
					<a href="<?php echo esc_url( 'https://reportedip.com/datenschutzerklaerung/' ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy policy of reportedip.com', 'reportedip-hive' ); ?></a>
				</p>
				<label class="rip-choice rip-mt-3">
					<input type="checkbox" name="consent" value="1" required />
					<span><?php esc_html_e( 'I agree that this site sends this data to reportedip.com.', 'reportedip-hive' ); ?></span>
				</label>
				<div class="rip-form-actions">
					<button type="submit" class="rip-button rip-button--primary"><?php esc_html_e( 'Switch to Community', 'reportedip-hive' ); ?></button>
				</div>
			</div>
		</form>
		<?php
	}

	/**
	 * admin-post handler: hide the card for this user, or switch to the
	 * Community Network with consent. Same rule as every admin action of the
	 * plugin: {@see ReportedIP_Hive_Option_Routing::current_user_can_manage()},
	 * on a network the network admin.
	 *
	 * @return void
	 */
	public static function handle() {
		if ( ! ReportedIP_Hive_Option_Routing::current_user_can_manage() ) {
			wp_die( esc_html__( 'Permission denied.', 'reportedip-hive' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::ACTION, '_rip_offer_nonce' );
		if ( ! empty( $_POST['dismiss'] ) ) {
			update_user_meta( get_current_user_id(), ReportedIP_Hive_Admin_Notice::DISMISS_META_PREFIX . self::NOTICE_ID, time() );
		} else {
			set_transient( self::RESULT_TRANSIENT . get_current_user_id(), self::switch_mode( ! empty( $_POST['consent'] ) ), 60 );
		}
		wp_safe_redirect( ReportedIP_Hive_Admin_Settings::back_url( 'admin.php?page=reportedip-hive' ) );
		exit;
	}

	/**
	 * Switch to the Community Network, only with consent and a stored key.
	 * Records the consent ({@see CONSENT_OPTION}) and asks reportedip.com for
	 * the plan of the key right away, so the next page shows it; when that
	 * check fails, the background check of a key change takes over.
	 *
	 * @param bool $consent Whether the operator ticked the consent box.
	 * @return array{ok: bool, message: string}
	 */
	public static function switch_mode( $consent ) {
		$mode_manager = ReportedIP_Hive_Mode_Manager::get_instance();
		if ( ! $consent ) {
			return array(
				'ok'      => false,
				'message' => __( 'Tick the box to agree before switching. The mode stays Local Shield.', 'reportedip-hive' ),
			);
		}
		$key = (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' );
		if ( '' === $key || ! $mode_manager->set_mode( ReportedIP_Hive_Mode_Manager::MODE_COMMUNITY ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'Failed to change mode. Please try again.', 'reportedip-hive' ),
			);
		}
		ReportedIP_Hive_Option_Routing::set(
			self::CONSENT_OPTION,
			array(
				'time'    => time(),
				'user_id' => get_current_user_id(),
				'version' => self::CONSENT_VERSION,
			)
		);
		$api = ReportedIP_Hive_API::get_instance();
		$api->set_api_key( $key );
		if ( false === $api->refresh_api_quota() ) {
			ReportedIP_Hive::on_api_key_change();
		}
		return array(
			'ok'      => true,
			/* translators: %s: mode label */
			'message' => sprintf( __( 'Mode changed to %s', 'reportedip-hive' ), $mode_manager->get_mode_info()['label'] ),
		);
	}
}
