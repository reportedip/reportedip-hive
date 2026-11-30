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
				<ul class="rip-mode-card__features">
					<li><?php esc_html_e( 'Real-time threat data', 'reportedip-hive' ); ?></li>
					<li><?php esc_html_e( 'Community blocklists', 'reportedip-hive' ); ?></li>
					<li><?php esc_html_e( 'GDPR compliant', 'reportedip-hive' ); ?></li>
				</ul>
				<p class="rip-help-text"><?php esc_html_e( 'In Community mode every request identifies this installation by its address and plugin version. Visitor data stays limited to the IP address and event type of detected threats.', 'reportedip-hive' ); ?></p>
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
	 * Asks for the plan of the key right after, as a key change does.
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
		if ( '' === (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' ) || ! $mode_manager->set_mode( ReportedIP_Hive_Mode_Manager::MODE_COMMUNITY ) ) {
			return array(
				'ok'      => false,
				'message' => __( 'Failed to change mode. Please try again.', 'reportedip-hive' ),
			);
		}
		ReportedIP_Hive::on_api_key_change();
		return array(
			'ok'      => true,
			/* translators: %s: mode label */
			'message' => sprintf( __( 'Mode changed to %s', 'reportedip-hive' ), $mode_manager->get_mode_info()['label'] ),
		);
	}
}
