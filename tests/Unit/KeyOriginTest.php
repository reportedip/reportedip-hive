<?php
/**
 * Where the stored key came from: shown while the marker's fingerprint
 * matches the key, gone after a key change and without a marker.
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

require_once dirname( __DIR__, 2 ) . '/includes/class-mode-manager.php';
require_once dirname( __DIR__, 2 ) . '/includes/class-key-origin.php';

/**
 * @covers \ReportedIP_Hive_Key_Origin
 */
class KeyOriginTest extends TestCase {

	/**
	 * Key the scanner handed over.
	 */
	private const KEY = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';

	/**
	 * The marker as the scanner writes it.
	 *
	 * @param string $key    Key the fingerprint is taken from.
	 * @param string $source Source slug.
	 * @param string $tier   Plan the scanner saw confirmed.
	 * @return array<string, string>
	 */
	private function marker( string $key, string $source = 'reportedip-malware-scanner', string $tier = 'business' ): array {
		return array(
			'source'      => $source,
			'fingerprint' => hash( 'sha256', $key ),
			'tier'        => $tier,
		);
	}

	public function test_the_origin_shows_while_the_fingerprint_matches_the_key(): void {
		$this->set_mocked_option( 'reportedip_hive_api_key', self::KEY );
		$this->set_mocked_option( \ReportedIP_Hive_Key_Origin::OPTION, $this->marker( self::KEY ) );

		$this->assertSame( 'reportedip_hive_api_key_origin', \ReportedIP_Hive_Key_Origin::OPTION );
		$this->assertSame( 'ReportedIP Malware Scanner', \ReportedIP_Hive_Key_Origin::source_name() );
		$this->assertSame( 'Key taken over from ReportedIP Malware Scanner, ending in c5d6. reportedip.com confirmed the Business plan for this key; Hive applies it in Community mode.', \ReportedIP_Hive_Key_Origin::sentence() );
		$this->assertStringNotContainsString( self::KEY, \ReportedIP_Hive_Key_Origin::sentence(), 'only the last four characters' );
	}

	public function test_a_changed_or_cleared_key_hides_the_origin(): void {
		$this->set_mocked_option( \ReportedIP_Hive_Key_Origin::OPTION, $this->marker( self::KEY ) );

		$this->set_mocked_option( 'reportedip_hive_api_key', 'z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4' );
		$this->assertSame( '', \ReportedIP_Hive_Key_Origin::source_name(), 'the customer entered another key in Hive' );
		$this->assertSame( '', \ReportedIP_Hive_Key_Origin::sentence() );

		$this->set_mocked_option( 'reportedip_hive_api_key', '' );
		$this->assertSame( '', \ReportedIP_Hive_Key_Origin::source_name(), 'the key was removed' );
	}

	public function test_without_the_scanner_there_is_no_origin(): void {
		$this->set_mocked_option( 'reportedip_hive_api_key', self::KEY );
		$this->assertSame( '', \ReportedIP_Hive_Key_Origin::sentence(), 'no marker: the key was entered in Hive' );

		foreach ( array(
			'a string'           => 'reportedip-malware-scanner',
			'unknown source'     => $this->marker( self::KEY, 'another-plugin' ),
			'no fingerprint'     => array( 'source' => 'reportedip-malware-scanner' ),
			'array, not string'  => array(
				'source'      => array( 'reportedip-malware-scanner' ),
				'fingerprint' => hash( 'sha256', self::KEY ),
			),
		) as $label => $marker ) {
			$this->set_mocked_option( \ReportedIP_Hive_Key_Origin::OPTION, $marker );
			$this->assertSame( '', \ReportedIP_Hive_Key_Origin::source_name(), $label );
		}
	}

	public function test_the_plan_hive_checked_itself_wins_over_the_plan_of_the_marker(): void {
		$this->set_mocked_option( 'reportedip_hive_api_key', self::KEY );
		$this->set_mocked_option( \ReportedIP_Hive_Key_Origin::OPTION, $this->marker( self::KEY ) );
		$this->set_mocked_option( 'reportedip_hive_known_tier', 'professional' );

		$this->assertSame( 'Key taken over from ReportedIP Malware Scanner, ending in c5d6. reportedip.com confirmed the Pro plan for this key; Hive applies it in Community mode.', \ReportedIP_Hive_Key_Origin::sentence() );
	}
}
