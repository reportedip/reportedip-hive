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
	 * The state of the last check is in the list only when the scanner sends it, older ones do not.
	 *
	 * @return array<string, int|string|bool>|null
	 */
	public static function counts() {
		$counts = apply_filters( 'reportedip_scanner_vuln_counts', null );
		if ( ! is_array( $counts ) ) {
			return null;
		}

		$clean = array( 'total' => 0 );
		foreach ( array_merge( array_keys( self::levels() ), array( 'total', 'exploited', 'none' ) ) as $name ) {
			$clean[ $name ] = isset( $counts[ $name ] ) && is_numeric( $counts[ $name ] ) ? max( 0, (int) $counts[ $name ] ) : 0;
		}

		if ( isset( $counts['checked_at'] ) && is_numeric( $counts['checked_at'] ) ) {
			$clean['checked_at'] = max( 0, (int) $counts['checked_at'] );
			$clean['error']      = ! empty( $counts['error'] );
			$clean['stale']      = ! empty( $counts['stale'] );
		}

		return $clean;
	}

	/**
	 * Prints the tile, or nothing while the scanner reports nothing.
	 *
	 * @return void
	 */
	public static function render() {
		echo self::markup( self::counts(), self::page_link() ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- markup() escapes.
	}

	/**
	 * Address of the scanner page for a user who may open it: an administrator, on a network a network administrator.
	 *
	 * @param string $scanner Class of the scanner that knows its pages.
	 * @return string Empty without the right or without a scanner that answers.
	 */
	public static function page_link( $scanner = 'ReportedIP_Scanner_Admin' ) {
		if ( ! ReportedIP_Hive_Option_Routing::current_user_can_manage() || ! method_exists( $scanner, 'page_url' ) ) {
			return '';
		}

		return (string) call_user_func( array( $scanner, 'page_url' ), self::SCANNER_PAGE );
	}

	/**
	 * What is wrong with the last check: it failed, there was none, or it is older than a day. Empty after a good one, and
	 * for a scanner that does not say.
	 *
	 * @param array<string, int|string|bool> $counts Counts.
	 * @return string
	 */
	private static function check_text( $counts ) {
		if ( ! isset( $counts['checked_at'] ) ) {
			return '';
		}

		$checked = (int) $counts['checked_at'];
		$text    = array();
		if ( ! empty( $counts['error'] ) ) {
			$text[] = __( 'The last check failed.', 'reportedip-hive' );
		} elseif ( 0 === $checked ) {
			$text[] = __( 'Not checked yet.', 'reportedip-hive' );
		}
		if ( $checked > 0 && ( ! empty( $counts['error'] ) || ! empty( $counts['stale'] ) ) ) {
			/* translators: %s: time span, for example 3 days */
			$text[] = sprintf( __( 'The last successful check was %s ago.', 'reportedip-hive' ), human_time_diff( $checked, time() ) );
		}

		return implode( ' ', $text );
	}

	/**
	 * The tile. Empty for null. No finding is not "safe": the sentence says what was checked, or that the last check gave
	 * no answer.
	 *
	 * @param array<string, int|string|bool>|null $counts Counts.
	 * @param string                              $url    Address of the scanner page, empty for none.
	 * @return string HTML.
	 */
	public static function markup( $counts, $url ) {
		if ( ! is_array( $counts ) ) {
			return '';
		}

		$total = (int) ( $counts['total'] ?? 0 );
		$check = self::check_text( $counts );
		$none  = (int) ( $counts['none'] ?? 0 );
		$html  = '<div class="rip-card rip-vuln-tile rip-mb-6" id="rip-vuln-tile"><div class="rip-card__body"><h3 class="rip-card__title rip-vuln-tile__title">' . esc_html__( 'Known vulnerabilities', 'reportedip-hive' ) . '</h3>';

		if ( '' !== $check ) {
			$html .= '<p class="rip-vuln-tile__check">' . esc_html( $check ) . '</p>';
		}
		if ( 0 === $total && '' === $check ) {
			$html .= '<p class="rip-vuln-tile__summary">' . esc_html__( 'No known vulnerabilities in the software the register could check.', 'reportedip-hive' ) . '</p>';
		} elseif ( $total > 0 ) {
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

		if ( $none > 0 ) {
			/* translators: %s: number of plugins or themes */
			$html .= '<p class="rip-vuln-tile__unknown">' . esc_html( sprintf( _n( '%s plugin or theme has no known source. That does not mean it is safe.', '%s plugins or themes have no known source. That does not mean they are safe.', $none, 'reportedip-hive' ), number_format_i18n( $none ) ) ) . '</p>';
		}

		if ( '' !== $url ) {
			$html .= '<p><a class="rip-button rip-button--secondary rip-button--sm" href="' . esc_url( $url ) . '">' . esc_html__( 'Open vulnerability alerts', 'reportedip-hive' ) . '</a></p>';
		}

		return $html . '</div></div>';
	}
}
