<?php
/**
 * Guards the success listener against an empty WP_User(0) sign-in.
 *
 * A brute-force lockout in another plugin returns `new WP_User( 0 )` from the
 * `authenticate` filter; core treats that as success and fires `wp_login`.
 * Hive must neither log `successful_login` nor reset the failed-login counter
 * of the attacking IP for it.
 *
 * @package    ReportedIP_Hive
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/reportedip-hive
 * @since      3.0.12
 */

namespace ReportedIP\Hive\Tests\Unit;

use ReportedIP\Hive\Tests\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class EmptyUserLoginTest extends TestCase {

	public function test_empty_user_returns_before_counter_reset_and_log(): void {
		$source = (string) file_get_contents( dirname( __DIR__, 2 ) . '/reportedip-hive.php' );
		$start  = strpos( $source, 'public function handle_successful_login(' );
		$this->assertNotFalse( $start, 'handle_successful_login() must exist.' );

		$body  = substr( $source, $start, 1200 );
		$guard = strpos( $body, '! $user instanceof WP_User || ! $user->exists()' );
		$reset = strpos( $body, 'reset_failed_login_counter' );
		$log   = strpos( $body, "'successful_login'" );

		$this->assertNotFalse( $guard, 'The listener must skip a wp_login without a real account.' );
		$this->assertNotFalse( $reset );
		$this->assertNotFalse( $log );
		$this->assertLessThan( $reset, $guard, 'The guard must run before the failed-login counter reset.' );
		$this->assertLessThan( $log, $guard, 'The guard must run before successful_login is logged.' );
	}
}
