<?php
/**
 * Where the stored Community Access Key came from.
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
 * Reads the origin marker another ReportedIP plugin writes next to the key
 * it hands over. The marker is an option of this plugin, written through
 * {@see ReportedIP_Hive_Option_Routing}: `source` (slug of the plugin),
 * `fingerprint` (SHA-256 of the key, never the key) and `tier` (the plan
 * reportedip.com confirmed to that plugin). It counts only while the
 * fingerprint matches the stored key, so a key the operator changes in
 * Hive loses the origin by itself. Hive loads no class of the other plugin.
 *
 * @since 3.0.12
 */
final class ReportedIP_Hive_Key_Origin {

	/**
	 * Option with the marker.
	 *
	 * @var string
	 */
	const OPTION = 'reportedip_hive_api_key_origin';

	/**
	 * Source slugs Hive names, slug => product name.
	 *
	 * @var array<string, string>
	 */
	const SOURCES = array(
		'reportedip-malware-scanner' => 'ReportedIP Malware Scanner',
	);

	/**
	 * Product name of the plugin the stored key came from, empty when the key
	 * was entered in Hive, was changed since, or no known plugin wrote it.
	 *
	 * @return string
	 */
	public static function source_name() {
		$key    = (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' );
		$marker = ReportedIP_Hive_Option_Routing::get( self::OPTION, array() );
		if ( '' === $key || ! is_array( $marker ) || ! is_string( $marker['source'] ?? null ) || ! is_string( $marker['fingerprint'] ?? null ) ) {
			return '';
		}
		if ( ! isset( self::SOURCES[ $marker['source'] ] ) || ! hash_equals( $marker['fingerprint'], hash( 'sha256', $key ) ) ) {
			return '';
		}
		return self::SOURCES[ $marker['source'] ];
	}

	/**
	 * Two sentences naming the origin, the last four characters of the key and
	 * the plan reportedip.com confirmed for that key, or empty without an
	 * origin. The sentence names the plan as one of the key, not as Hive's
	 * state: Hive applies it only in Community mode. The plan Hive checked
	 * itself wins; in Local Shield Hive never asks, so the plan of the marker
	 * stands in. Never feeds the plan gate.
	 *
	 * @return string Plain text.
	 */
	public static function sentence() {
		$name = self::source_name();
		if ( '' === $name ) {
			return '';
		}
		$marker = (array) ReportedIP_Hive_Option_Routing::get( self::OPTION, array() );
		$tier   = (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_known_tier', '' );
		if ( '' === $tier && is_string( $marker['tier'] ?? null ) ) {
			$tier = $marker['tier'];
		}
		return sprintf(
			/* translators: 1: plugin name, 2: last four characters of the key, 3: plan name */
			__( 'Key taken over from %1$s, ending in %2$s. reportedip.com confirmed the %3$s plan for this key; Hive applies it in Community mode.', 'reportedip-hive' ),
			$name,
			substr( (string) ReportedIP_Hive_Option_Routing::get( 'reportedip_hive_api_key', '' ), -4 ),
			ReportedIP_Hive_Mode_Manager::get_instance()->get_tier_info( '' === $tier ? null : $tier )['label']
		);
	}
}
