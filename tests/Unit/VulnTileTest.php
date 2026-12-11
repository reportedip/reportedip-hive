<?php
/**
 * The vulnerability tile of the dashboard: counts per level from the Malware Scanner, nothing while they are off, and
 * the key Hive offers to the scanner.
 *
 * @package    ReportedIP_Hive
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/reportedip-hive
 * @since      3.0.16
 */

declare(strict_types=1);

namespace {
	require_once dirname( __DIR__, 2 ) . '/includes/class-option-routing.php';
	require_once dirname( __DIR__, 2 ) . '/admin/class-vuln-tile.php';

	if ( ! function_exists( 'human_time_diff' ) ) {
		function human_time_diff( $from, $to = 0 ) {
			return ( $to - $from ) . ' seconds';
		}
	}
}

namespace ReportedIP\Hive\Tests\Unit {

	use ReportedIP\Hive\Tests\TestCase;
	use ReportedIP_Hive_Vuln_Tile;

	/**
	 * @covers ReportedIP_Hive_Vuln_Tile
	 */
	final class VulnTileTest extends TestCase {

		/**
		 * Filters before the test.
		 *
		 * @var array<string, mixed>
		 */
		private array $filters_before = array();

		protected function set_up() {
			parent::set_up();
			$this->filters_before = $GLOBALS['wp_filters'] ?? array();
			unset( $GLOBALS['wp_filters']['reportedip_scanner_vuln_counts'], $GLOBALS['wp_filters']['reportedip_scanner_vuln_key_suggestion'] );
		}

		protected function tear_down() {
			$GLOBALS['wp_filters'] = $this->filters_before;
			parent::tear_down();
		}

		/**
		 * Answer of the scanner: counts while on, null while off.
		 *
		 * @param array<string, int>|null $answer Answer.
		 * @return void
		 */
		private function scanner_answers( ?array $answer ): void {
			add_filter( 'reportedip_scanner_vuln_counts', static fn() => $answer );
		}

		/**
		 * The scanner is off, or not installed: no tile.
		 */
		public function test_no_tile_while_off_or_without_the_scanner(): void {
			$this->assertNull( ReportedIP_Hive_Vuln_Tile::counts(), 'no scanner' );
			$this->assertSame( '', ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), 'https://example.test/vulns' ) );

			$this->scanner_answers( null );
			$this->assertNull( ReportedIP_Hive_Vuln_Tile::counts(), 'alerts off' );
			$this->assertSame( '', ReportedIP_Hive_Vuln_Tile::markup( null, 'https://example.test/vulns' ) );
		}

		/**
		 * Something else than a list of numbers is not a count.
		 */
		public function test_a_broken_answer_shows_nothing(): void {
			add_filter( 'reportedip_scanner_vuln_counts', static fn() => 'broken' );

			$this->assertNull( ReportedIP_Hive_Vuln_Tile::counts() );
		}

		/**
		 * Counts per level in words, heaviest first, empty levels left out, link to the scanner page.
		 */
		public function test_counts_per_level_and_link(): void {
			$this->scanner_answers(
				array(
					'total'     => 4,
					'emergency' => 0,
					'critical'  => 1,
					'high'      => 2,
					'medium'    => 0,
					'low'       => 0,
					'unrated'   => 1,
					'exploited' => 1,
				)
			);
			$html = ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), 'https://example.test/wp-admin/admin.php?page=reportedip-malware-scanner-vulns' );

			$this->assertStringContainsString( 'rip-card', $html );
			$this->assertStringContainsString( 'Known vulnerabilities', $html );
			$this->assertStringContainsString( '4 known vulnerabilities', $html );
			$this->assertMatchesRegularExpression( '/Critical.*?1.*?High.*?2.*?Unrated.*?1/s', $html );
			$this->assertStringNotContainsString( 'Emergency', $html );
			$this->assertStringNotContainsString( 'Medium', $html );
			$this->assertStringContainsString( '1 known to be exploited', $html );
			$this->assertStringContainsString( 'href="https://example.test/wp-admin/admin.php?page=reportedip-malware-scanner-vulns"', $html );
			$this->assertStringNotContainsString( 'border-left', $html );
		}

		/**
		 * Zero findings is not "safe": the tile says what was checked, and only that.
		 */
		public function test_zero_findings_do_not_claim_safety(): void {
			$this->scanner_answers( array( 'total' => 0 ) );
			$html = ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), 'https://example.test/v' );

			$this->assertStringContainsString( 'No known vulnerabilities in the software the register could check.', $html );
			$this->assertStringNotContainsString( 'safe', strtolower( $html ) );
		}

		/**
		 * Every state of the check that is no good answer has its own sentence and never reads as "nothing found".
		 *
		 * @dataProvider check_states
		 * @param array<string, mixed> $state    State the scanner adds to the counts.
		 * @param string[]             $expected Sentences on the tile.
		 */
		public function test_a_check_without_a_good_answer_is_named( array $state, array $expected ): void {
			$this->scanner_answers( array( 'total' => 0 ) + $state );
			$html = ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), '' );

			foreach ( $expected as $text ) {
				$this->assertStringContainsString( $text, $html );
			}
			$this->assertStringNotContainsString( 'No known vulnerabilities', $html );

			$this->scanner_answers(
				array(
					'total' => 2,
					'high'  => 2,
				) + $state
			);
			$html = ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), '' );
			$this->assertStringContainsString( '2 known vulnerabilities', $html );
			$this->assertStringContainsString( $expected[0], $html );
		}

		/**
		 * States of the last check.
		 *
		 * @return array<string, array{0: array<string, mixed>, 1: string[]}>
		 */
		public static function check_states(): array {
			$state = static fn( int $checked, string $error, bool $stale ): array => array(
				'checked_at' => $checked,
				'error'      => $error,
				'stale'      => $stale,
			);

			return array(
				'never checked'         => array( $state( 0, '', true ), array( 'Not checked yet.' ) ),
				'failed, never checked' => array( $state( 0, 'invalid_key', true ), array( 'The last check failed.' ) ),
				'failed'                => array( $state( time() - 3600, 'invalid_key', false ), array( 'The last check failed.', 'The last successful check was' ) ),
				'old'                   => array( $state( time() - 259200, '', true ), array( 'The last successful check was' ) ),
			);
		}

		/**
		 * A fresh check without a finding says so; software without a known source is named next to it.
		 */
		public function test_a_fresh_check_and_unknown_software(): void {
			$this->scanner_answers(
				array(
					'total'      => 0,
					'checked_at' => time() - 60,
					'error'      => '',
					'stale'      => false,
					'none'       => 3,
				)
			);
			$html = ReportedIP_Hive_Vuln_Tile::markup( ReportedIP_Hive_Vuln_Tile::counts(), '' );

			$this->assertStringContainsString( 'No known vulnerabilities in the software the register could check.', $html );
			$this->assertStringContainsString( '3 plugins or themes have no known source. That does not mean they are safe.', $html );
			$this->assertStringNotContainsString( 'The last', $html );
		}

		/**
		 * The link needs the right to open the scanner page, and a scanner that can say where the page is.
		 */
		public function test_link_only_for_users_who_can_open_the_page(): void {
			$scanner = new class() {
				public static function page_url( string $slug ): string {
					return 'https://example.test/?page=' . $slug;
				}
			};

			$this->assertSame( 'https://example.test/?page=reportedip-malware-scanner-vulns', ReportedIP_Hive_Vuln_Tile::page_link( get_class( $scanner ) ) );
			$this->assertSame( '', ReportedIP_Hive_Vuln_Tile::page_link( 'stdClass' ), 'a scanner without page_url()' );
			$this->assertSame( '', ReportedIP_Hive_Vuln_Tile::page_link( 'No_Such_Class' ) );

			$GLOBALS['wp_current_user_can'] = false;
			$link                           = ReportedIP_Hive_Vuln_Tile::page_link( get_class( $scanner ) );
			unset( $GLOBALS['wp_current_user_can'] );
			$this->assertSame( '', $link );
		}

		/**
		 * Without a scanner page there is no link.
		 */
		public function test_no_link_without_a_url(): void {
			$html = ReportedIP_Hive_Vuln_Tile::markup( array( 'total' => 1, 'high' => 1 ), '' );

			$this->assertStringNotContainsString( '<a ', $html );
		}

		/**
		 * Hive hands its key to the scanner as a suggestion; the scanner uses it after a click only.
		 */
		public function test_the_key_is_offered_as_a_suggestion(): void {
			ReportedIP_Hive_Vuln_Tile::register();
			$this->assertNotFalse( has_filter( 'reportedip_scanner_vuln_key_suggestion' ) );

			$this->assertSame( '', apply_filters( 'reportedip_scanner_vuln_key_suggestion', '' ) );

			$this->set_mocked_option( 'reportedip_hive_api_key', 'KEY-ABC' );
			$this->assertSame( 'KEY-ABC', apply_filters( 'reportedip_scanner_vuln_key_suggestion', '' ) );
		}
	}
}
