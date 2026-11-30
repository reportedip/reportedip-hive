<?php
/**
 * Multisite tests for the key origin and the Community Network offer.
 *
 * The origin marker is a network option like the key, so every site of the
 * network reads the same origin. The offer switches the mode only for the
 * network admin, only with a valid nonce and only with the ticked consent
 * box. These tests run against a real WordPress network.
 *
 * @package    ReportedIP_Hive
 * @subpackage Tests\Multisite
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/reportedip-hive
 * @since      3.0.12
 */

/**
 * @group ms-required
 */
class ReportedIP_Hive_Community_Offer_Multisite_Test extends WP_UnitTestCase {

	/**
	 * Key the scanner handed over.
	 */
	const KEY = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';

	/**
	 * Network with a stored key in Local Shield, admin classes loaded, and a
	 * redirect that ends the handler instead of the request.
	 */
	public function set_up() {
		parent::set_up();
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Multisite required.' );
		}
		ReportedIP_Hive_Schema::ensure_tables();
		foreach ( array( 'admin/class-admin-settings.php', 'includes/class-key-origin.php', 'admin/class-community-offer.php' ) as $file ) {
			require_once dirname( __DIR__, 2 ) . '/' . $file;
		}
		ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', self::KEY );
		ReportedIP_Hive_Mode_Manager::get_instance()->set_mode( ReportedIP_Hive_Mode_Manager::MODE_LOCAL );
		wp_clear_scheduled_hook( 'reportedip_hive_refresh_tier_after_key_change' );
		add_filter( 'wp_redirect', array( $this, 'stop_redirect' ), 1 );
	}

	/**
	 * Remove the stored state and the request fields.
	 */
	public function tear_down() {
		remove_filter( 'wp_redirect', array( $this, 'stop_redirect' ), 1 );
		remove_all_filters( 'pre_http_request' );
		wp_clear_scheduled_hook( 'reportedip_hive_refresh_tier_after_key_change' );
		delete_transient( 'reportedip_hive_api_status' );
		foreach ( array( 'reportedip_hive_api_key', ReportedIP_Hive_Key_Origin::OPTION, 'reportedip_hive_operation_mode', ReportedIP_Hive_Community_Offer::CONSENT_OPTION, 'reportedip_hive_known_tier' ) as $option ) {
			delete_site_option( $option );
		}
		$_POST    = array();
		$_REQUEST = array();
		parent::tear_down();
	}

	/**
	 * Ends the handler at its redirect.
	 *
	 * @throws \RuntimeException Always.
	 */
	public function stop_redirect() {
		throw new \RuntimeException( 'rip-test-redirect' );
	}

	/**
	 * A network admin.
	 *
	 * @return int User id.
	 */
	private function super_admin() {
		$user_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		grant_super_admin( $user_id );
		wp_set_current_user( $user_id );
		return $user_id;
	}

	/**
	 * Post the card as the current user and run the handler.
	 *
	 * @param array<string, string> $fields Posted fields besides the nonce.
	 * @param string                $nonce  Nonce, empty for a valid one.
	 * @return string `redirect` or `died`.
	 */
	private function post( array $fields, $nonce = '' ) {
		$_POST                     = $fields;
		$_POST['_rip_offer_nonce'] = '' === $nonce ? wp_create_nonce( ReportedIP_Hive_Community_Offer::ACTION ) : $nonce;
		$_REQUEST                  = $_POST;
		try {
			ReportedIP_Hive_Community_Offer::handle();
		} catch ( WPDieException $e ) {
			return 'died';
		} catch ( \RuntimeException $e ) {
			return 'redirect';
		}
		return 'returned';
	}

	/**
	 * Answer the key check of reportedip.com with a Business key, or with a
	 * transport error.
	 *
	 * @param bool $reachable Whether reportedip.com answers.
	 * @return void
	 */
	private function stub_key_check( $reachable ) {
		add_filter(
			'pre_http_request',
			static function ( $pre, $args, $url ) use ( $reachable ) {
				unset( $args );
				if ( false === strpos( (string) $url, 'verify-key' ) ) {
					return $pre;
				}
				if ( ! $reachable ) {
					return new WP_Error( 'http_request_failed', 'timeout' );
				}
				return array(
					'headers'  => array(),
					'body'     => wp_json_encode(
						array(
							'data' => array(
								'valid'    => true,
								'keyName'  => 'test',
								'userRole' => 'reportedip_business',
								'limits'   => array(
									'remainingApiCalls' => 100,
									'dailyApiLimit'     => 100,
								),
							),
						)
					),
					'response' => array(
						'code'    => 200,
						'message' => 'OK',
					),
					'cookies'  => array(),
					'filename' => null,
				);
			},
			10,
			3
		);
	}

	/**
	 * The stored mode, read from the network option.
	 *
	 * @return string
	 */
	private function stored_mode() {
		return (string) get_site_option( 'reportedip_hive_operation_mode', '' );
	}

	public function test_the_marker_routes_like_the_key_and_every_site_reads_the_origin() {
		$marker = array(
			'source'      => 'reportedip-malware-scanner',
			'fingerprint' => hash( 'sha256', self::KEY ),
			'tier'        => 'business',
		);
		ReportedIP_Hive_Option_Routing::set( ReportedIP_Hive_Key_Origin::OPTION, $marker );

		$this->assertSame( $marker, get_site_option( ReportedIP_Hive_Key_Origin::OPTION ) );
		$this->assertFalse( get_option( ReportedIP_Hive_Key_Origin::OPTION ), 'no per-site copy' );
		$this->assertSame( 'ReportedIP Malware Scanner', ReportedIP_Hive_Key_Origin::source_name() );

		$blog_id = self::factory()->blog->create();
		switch_to_blog( $blog_id );
		$this->assertSame( 'ReportedIP Malware Scanner', ReportedIP_Hive_Key_Origin::source_name(), 'a sub-site reads the network origin' );
		restore_current_blog();

		ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', 'z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4' );
		$this->assertSame( '', ReportedIP_Hive_Key_Origin::source_name(), 'a key changed in Hive drops the origin' );
	}

	public function test_a_site_administrator_cannot_switch_the_network() {
		$user_id = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $user_id );

		$this->assertFalse( ReportedIP_Hive_Community_Offer::is_due(), 'no card for a site administrator' );
		$this->assertSame( 'died', $this->post( array( 'consent' => '1' ) ) );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_LOCAL, $this->stored_mode() );
	}

	public function test_a_bad_nonce_stops_the_switch() {
		$this->super_admin();

		$this->assertSame( 'died', $this->post( array( 'consent' => '1' ), 'not-a-nonce' ) );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_LOCAL, $this->stored_mode() );
	}

	public function test_without_consent_the_mode_stays_local() {
		$user_id = $this->super_admin();

		$this->assertTrue( ReportedIP_Hive_Community_Offer::is_due() );
		$this->assertSame( 'redirect', $this->post( array() ) );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_LOCAL, $this->stored_mode() );
		$result = get_transient( ReportedIP_Hive_Community_Offer::RESULT_TRANSIENT . $user_id );
		$this->assertFalse( $result['ok'] );
		$this->assertFalse( get_site_option( ReportedIP_Hive_Community_Offer::CONSENT_OPTION ), 'no consent, no record' );
	}

	public function test_with_consent_the_network_switches_records_the_consent_and_knows_the_plan() {
		$user_id = $this->super_admin();
		$this->stub_key_check( true );
		$before = time();

		$this->assertSame( 'redirect', $this->post( array( 'consent' => '1' ) ) );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_COMMUNITY, $this->stored_mode() );
		$this->assertFalse( get_option( 'reportedip_hive_operation_mode' ), 'the mode is a network option' );
		$result = get_transient( ReportedIP_Hive_Community_Offer::RESULT_TRANSIENT . $user_id );
		$this->assertTrue( $result['ok'] );

		$consent = get_site_option( ReportedIP_Hive_Community_Offer::CONSENT_OPTION );
		$this->assertSame( array( 'time', 'user_id', 'version' ), array_keys( $consent ) );
		$this->assertGreaterThanOrEqual( $before, $consent['time'] );
		$this->assertSame( $user_id, $consent['user_id'] );
		$this->assertSame( ReportedIP_Hive_Community_Offer::CONSENT_VERSION, $consent['version'] );
		$this->assertFalse( get_option( ReportedIP_Hive_Community_Offer::CONSENT_OPTION ), 'routed like the mode, no per-site copy' );

		$this->assertSame( 'business', get_site_option( 'reportedip_hive_known_tier' ), 'the plan is known before the redirect' );
		$this->assertFalse( wp_next_scheduled( 'reportedip_hive_refresh_tier_after_key_change' ), 'no background check needed' );
		$this->assertFalse( ReportedIP_Hive_Community_Offer::is_due(), 'no card in Community mode' );
	}

	public function test_an_unreachable_key_check_leaves_the_plan_to_the_background_check() {
		$this->super_admin();
		$this->stub_key_check( false );

		$this->assertSame( 'redirect', $this->post( array( 'consent' => '1' ) ) );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_COMMUNITY, $this->stored_mode() );
		$this->assertNotFalse( wp_next_scheduled( 'reportedip_hive_refresh_tier_after_key_change' ) );
	}

	public function test_hiding_the_card_holds_for_this_user_only_and_keeps_the_mode() {
		$this->super_admin();

		$this->assertSame( 'redirect', $this->post( array( 'dismiss' => '1', 'consent' => '1' ) ) );
		$this->assertFalse( ReportedIP_Hive_Community_Offer::is_due() );
		$this->assertSame( ReportedIP_Hive_Mode_Manager::MODE_LOCAL, $this->stored_mode() );
		$this->assertFalse( get_site_option( ReportedIP_Hive_Community_Offer::CONSENT_OPTION ), 'hiding records no consent' );

		$this->super_admin();
		$this->assertTrue( ReportedIP_Hive_Community_Offer::is_due(), 'another network admin still sees it' );
	}
}
