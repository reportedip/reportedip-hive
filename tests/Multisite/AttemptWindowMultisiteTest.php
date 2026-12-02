<?php
/**
 * Multisite tests for the fixed counting window of the generic sensors.
 *
 * Before this fix the attempt counter of `track_generic_attempt()` only
 * restarted after an idle hour. A monitoring service that called the REST
 * API every 15 minutes therefore summed up over days, crossed the burst
 * threshold and was reported as "240 requests in 5 minutes" with every
 * further call. The refused report (`ip_whitelisted`) was not remembered
 * either, so the same report went out again with every detection.
 *
 * @package    ReportedIP_Hive
 * @subpackage Tests\Multisite
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/reportedip-hive
 * @since      2.1.74
 */

/**
 * @group ms-required
 */
class ReportedIP_Hive_Attempt_Window_Multisite_Test extends WP_UnitTestCase {

	/**
	 * Test address from the documentation range.
	 *
	 * @var string
	 */
	private $ip = '198.51.100.77';

	/**
	 * Skip on single-site runs, ensure tables, start from a clean counter.
	 */
	public function set_up() {
		parent::set_up();
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'Multisite required.' );
		}
		ReportedIP_Hive_Schema::ensure_tables();
		$this->clear();
	}

	/**
	 * Remove the rows and filters the cases wrote.
	 */
	public function tear_down() {
		$this->clear();
		remove_all_filters( 'pre_http_request' );
		parent::tear_down();
	}

	/**
	 * Delete the counter rows and the cached reputation of the test address.
	 */
	private function clear() {
		global $wpdb;
		$wpdb->delete( $wpdb->base_prefix . 'reportedip_hive_attempts', array( 'ip_address' => $this->ip ) );
		ReportedIP_Hive_Cache::get_instance()->clear_ip_cache( $this->ip );
	}

	/**
	 * Seed a counter row with its first and last attempt in the past.
	 *
	 * @param int $count     Stored count.
	 * @param int $first_ago Minutes since the first attempt.
	 * @param int $last_ago  Minutes since the last attempt.
	 */
	private function seed( $count, $first_ago, $last_ago ) {
		global $wpdb;
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$wpdb->base_prefix}reportedip_hive_attempts
					(ip_address, attempt_type, attempt_count, first_attempt, last_attempt)
				 VALUES (%s, 'rest_abuse', %d, DATE_SUB(UTC_TIMESTAMP(), INTERVAL %d MINUTE), DATE_SUB(UTC_TIMESTAMP(), INTERVAL %d MINUTE))",
				$this->ip,
				$count,
				$first_ago,
				$last_ago
			)
		);
	}

	/**
	 * A trickle that never idled for an hour restarts once the window is over.
	 */
	public function test_a_counter_older_than_the_window_restarts_instead_of_summing_up() {
		$this->seed( 265, 3000, 3 );

		$db = new ReportedIP_Hive_Database();
		$db->track_attempt( $this->ip, 'rest_abuse', null, null, 1, 5, 5 );

		$this->assertSame( 1, $db->get_attempt_count( $this->ip, 'rest_abuse', 5 ) );
	}

	/**
	 * Attempts inside the window still add up, a real burst is still caught.
	 */
	public function test_attempts_inside_the_window_still_add_up() {
		$this->seed( 10, 2, 0 );

		$db = new ReportedIP_Hive_Database();
		$db->track_attempt( $this->ip, 'rest_abuse', null, null, 1, 5, 5 );

		$this->assertSame( 11, $db->get_attempt_count( $this->ip, 'rest_abuse', 5 ) );
	}

	/**
	 * Without a window the login counter keeps its idle-only behaviour.
	 */
	public function test_without_a_window_the_idle_rule_is_unchanged() {
		$this->seed( 4, 3000, 15 );

		$db = new ReportedIP_Hive_Database();
		$db->track_attempt( $this->ip, 'rest_abuse' );

		$this->assertSame( 5, $db->get_attempt_count( $this->ip, 'rest_abuse', 60 ) );
	}

	/**
	 * The generic tracker hands its timeframe in as the window, so one more
	 * call from a slow monitor no longer fires the burst threshold.
	 */
	public function test_the_generic_tracker_does_not_fire_on_a_slow_trickle() {
		$this->seed( 265, 3000, 3 );

		$monitor = new ReportedIP_Hive_Security_Monitor();
		$fired   = $monitor->track_generic_attempt( $this->ip, 'rest_abuse', 'rest_abuse', 240, 5 );

		$this->assertFalse( $fired );
		$this->assertSame( 1, ( new ReportedIP_Hive_Database() )->get_attempt_count( $this->ip, 'rest_abuse', 5 ) );
	}

	/**
	 * A report the network refuses as whitelisted is cached as
	 * infrastructure, so the next detection spares the address.
	 */
	public function test_a_whitelisted_refusal_is_cached_as_infrastructure() {
		ReportedIP_Hive_Option_Routing::set( ReportedIP_Hive_Mode_Manager::OPTION_MODE, ReportedIP_Hive_Mode_Manager::MODE_COMMUNITY );
		ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_api_key', 'test0123456789abcdef0123456789abcd' );
		$mode = new ReflectionProperty( 'ReportedIP_Hive_Mode_Manager', 'cached_mode' );
		$mode->setValue( ReportedIP_Hive_Mode_Manager::get_instance(), null );

		add_filter(
			'pre_http_request',
			static function () {
				return array(
					'headers'  => array(),
					'body'     => wp_json_encode(
						array(
							'code'    => 'ip_whitelisted',
							'message' => 'This IP address is whitelisted',
						)
					),
					'response' => array(
						'code'    => 400,
						'message' => 'Bad Request',
					),
					'cookies'  => array(),
				);
			}
		);

		try {
			$result = ( new ReportedIP_Hive_API() )->report_ip( $this->ip, array( 34 ), 'test' );
		} finally {
			ReportedIP_Hive_Option_Routing::delete( ReportedIP_Hive_Mode_Manager::OPTION_MODE );
			ReportedIP_Hive_Option_Routing::delete( 'reportedip_hive_api_key' );
			$mode->setValue( ReportedIP_Hive_Mode_Manager::get_instance(), null );
		}

		$this->assertTrue( $result['whitelisted'] );
		$envelope = ReportedIP_Hive_Cache::get_instance()->get_reputation( $this->ip );
		$this->assertIsArray( $envelope );
		$this->assertTrue( $envelope['data']['isWhitelisted'] );
	}

	/**
	 * Count the detections the generic tracker fires for the test address
	 * across a series of calls above the threshold.
	 *
	 * @param int $calls Number of tracker calls.
	 * @return int Fired `reportedip_hive_threshold_exceeded` actions.
	 */
	private function detections_over( $calls ) {
		$fired   = 0;
		$counter = static function () use ( &$fired ) {
			++$fired;
		};
		add_action( 'reportedip_hive_threshold_exceeded', $counter );

		$monitor = new ReportedIP_Hive_Security_Monitor();
		for ( $i = 0; $i < $calls; $i++ ) {
			$this->assertTrue( $monitor->track_generic_attempt( $this->ip, 'rest_abuse', 'rest_abuse', 240, 5 ) );
		}

		remove_action( 'reportedip_hive_threshold_exceeded', $counter );
		return $fired;
	}

	/**
	 * Remove the block row and the detection gate of the test address.
	 */
	private function clear_block_state() {
		global $wpdb;
		$wpdb->delete( $wpdb->base_prefix . 'reportedip_hive_blocked', array( 'ip_address' => $this->ip ) );
		ReportedIP_Hive_Database::flush_ip_state_caches();
		delete_site_transient( 'reportedip_hive_thr_' . md5( $this->ip . '|rest_abuse' ) );
		ReportedIP_Hive_Option_Routing::delete( 'reportedip_hive_auto_block' );
	}

	/**
	 * An address above the threshold that stays unblocked fires one
	 * detection per window, not one per request.
	 */
	public function test_an_unblocked_address_fires_once_per_window() {
		$this->clear_block_state();
		ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_auto_block', 0 );
		$this->seed( 250, 2, 0 );

		try {
			$this->assertSame( 1, $this->detections_over( 3 ), 'Further hits inside the window must not fire again.' );

			delete_site_transient( 'reportedip_hive_thr_' . md5( $this->ip . '|rest_abuse' ) );
			$this->assertSame( 1, $this->detections_over( 1 ), 'A new window fires again.' );
		} finally {
			$this->clear_block_state();
		}
	}

	/**
	 * A blocked address never sets the gate, so the escalation ladder re-arms
	 * as soon as the block runs out.
	 */
	public function test_a_blocked_address_leaves_the_gate_open() {
		$this->clear_block_state();
		ReportedIP_Hive_Option_Routing::set( 'reportedip_hive_auto_block', 1 );
		$this->seed( 250, 2, 0 );

		try {
			$this->assertSame( 1, $this->detections_over( 1 ) );
			$this->assertTrue( ( new ReportedIP_Hive_Database() )->is_blocked( $this->ip ) );
			$this->assertFalse( get_site_transient( 'reportedip_hive_thr_' . md5( $this->ip . '|rest_abuse' ) ) );
		} finally {
			$this->clear_block_state();
		}
	}
}
