<?php
/**
 * Dashboard tile with the vulnerability counts of the ReportedIP Malware Scanner, and the key Hive offers it.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     3.0.16
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Hive stores nothing and asks nobody here: it shows what the scanner answers on `reportedip_scanner_vuln_counts` and
 * answers `reportedip_scanner_vuln_key_suggestion` with its own Community Access Key.
 *
 * @since 3.0.16
 */
class ReportedIP_Hive_Vuln_Tile {

	/**
	 * Slug of the vulnerability page of the scanner.
	 *
	 * @var string
	 */
	const SCANNER_PAGE = 'reportedip-malware-scanner-vulns';

	/**
	 * Levels, heaviest first.
	 *
	 * @return array<string, string>
	 */
	private static function levels() {
		return array(
			'emergency' => __( 'Emergency', 'reportedip-hive' ),
			'critical'  => __( 'Critical', 'reportedip-hive' ),
			'high'      => __( 'High', 'reportedip-hive' ),
			'medium'    => __( 'Medium', 'reportedip-hive' ),
			'low'       => __( 'Low', 'reportedip-hive' ),
			'unrated'   => __( 'Unrated', 'reportedip-hive' ),
		);
	}

	/**
	 * Hooks the key suggestion. The scanner uses it only after a click and the consent of the site owner.
	 *
	 * @return void
	 */
	public static function register() {
		add_filter( 'reportedip_scanner_vuln_key_suggestion', array( __CLASS__, 'suggest_key' ) );
	}

	/**
	 * Filter reportedip_scanner_vuln_key_suggestion: the key of this site, the value so far without one.
	 *
	 * @param mixed $value Value so far.
	 * @return string
	 */
	public static function suggest_key( $value = '' ) {
		$key = ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' );

		return is_string( $key ) && '' !== $key ? $key : ( is_string( $value ) ? $value : '' );
	}

	/**
	 * Counts of the scanner, null while its alerts are off, the scanner is missing or the answer is not a list.
	 *
	 * @return array<string, int>|null
	 */
	public static function counts() {
		$counts = apply_filters( 'reportedip_scanner_vuln_counts', null );
		if ( ! is_array( $counts ) ) {
			return null;
		}

		$clean = array( 'total' => 0 );
		foreach ( array_merge( array_keys( self::levels() ), array( 'total', 'exploited' ) ) as $name ) {
			$clean[ $name ] = isset( $counts[ $name ] ) && is_numeric( $counts[ $name ] ) ? max( 0, (int) $counts[ $name ] ) : 0;
		}

		return $clean;
	}

	/**
	 * Prints the tile, or nothing while the scanner reports nothing.
	 *
	 * @return void
	 */
	public static function render() {
		$url = class_exists( 'ReportedIP_Scanner_Admin' ) ? ReportedIP_Scanner_Admin::page_url( self::SCANNER_PAGE ) : '';

		echo self::markup( self::counts(), $url ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- markup() escapes.
	}

	/**
	 * The tile. Empty for null. No finding is not "safe": the sentence says what was checked.
	 *
	 * @param array<string, int>|null $counts Counts.
	 * @param string                  $url    Address of the scanner page, empty for none.
	 * @return string HTML.
	 */
	public static function markup( $counts, $url ) {
		if ( ! is_array( $counts ) ) {
			return '';
		}

		$total = (int) ( $counts['total'] ?? 0 );
		$html  = '<div class="rip-card rip-vuln-tile" id="rip-vuln-tile"><h3 class="rip-vuln-tile__title">' . esc_html__( 'Known vulnerabilities', 'reportedip-hive' ) . '</h3>';

		if ( 0 === $total ) {
			$html .= '<p class="rip-vuln-tile__summary">' . esc_html__( 'No known vulnerabilities in the software the register could check.', 'reportedip-hive' ) . '</p>';
		} else {
			/* translators: %s: number of known vulnerabilities */
			$html .= '<p class="rip-vuln-tile__summary">' . esc_html( sprintf( _n( '%s known vulnerability', '%s known vulnerabilities', $total, 'reportedip-hive' ), number_format_i18n( $total ) ) ) . '</p><ul class="rip-vuln-tile__levels">';
			foreach ( self::levels() as $level => $label ) {
				if ( ! empty( $counts[ $level ] ) ) {
					$html .= '<li class="rip-vuln-tile__level rip-vuln-tile__level--' . esc_attr( $level ) . '"><span class="rip-vuln-tile__label">' . esc_html( $label ) . '</span> <strong>' . esc_html( number_format_i18n( (int) $counts[ $level ] ) ) . '</strong></li>';
				}
			}
			$html .= '</ul>';
			if ( ! empty( $counts['exploited'] ) ) {
				/* translators: %s: number of vulnerabilities that attackers already use */
				$html .= '<p class="rip-vuln-tile__exploited">' . esc_html( sprintf( __( '%s known to be exploited', 'reportedip-hive' ), number_format_i18n( (int) $counts['exploited'] ) ) ) . '</p>';
			}
		}

		if ( '' !== $url ) {
			$html .= '<p><a class="rip-button rip-button--secondary rip-button--sm" href="' . esc_url( $url ) . '">' . esc_html__( 'Open vulnerability alerts', 'reportedip-hive' ) . '</a></p>';
		}

		return $html . '</div>';
	}
}
