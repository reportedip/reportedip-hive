<?php
/**
 * WordPress Function Stubs for Unit Testing
 *
 * These stubs allow unit tests to run without loading WordPress.
 * They provide minimal implementations of common WordPress functions.
 *
 * @package ReportedIP_Hive
 * @subpackage Tests\Stubs
 */

// Prevent direct execution
if ( ! defined( 'REPORTEDIP_HIVE_TESTING' ) ) {
	exit;
}

// Storage arrays for mocked data
global $wp_options, $wp_transients, $wp_actions, $wp_filters, $wp_current_user_id;
$wp_options         = array();
$wp_transients      = array();
$wp_actions         = array();
$wp_filters         = array();
$wp_current_user_id = 1;

// =============================================================================
// Option Functions
// =============================================================================

if ( ! function_exists( 'get_option' ) ) {
	/**
	 * Retrieves an option value based on an option name.
	 *
	 * @param string $option  Name of the option to retrieve.
	 * @param mixed  $default Default value to return if the option does not exist.
	 * @return mixed
	 */
	function get_option( $option, $default = false ) {
		global $wp_options;
		return isset( $wp_options[ $option ] ) ? $wp_options[ $option ] : $default;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	/**
	 * Updates the value of an option.
	 *
	 * @param string $option   Name of the option to update.
	 * @param mixed  $value    Option value.
	 * @param bool   $autoload Whether to load the option when WordPress starts up.
	 * @return bool
	 */
	function update_option( $option, $value, $autoload = null ) {
		global $wp_options;
		$wp_options[ $option ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_option' ) ) {
	/**
	 * Removes an option by name.
	 *
	 * @param string $option Name of the option to delete.
	 * @return bool
	 */
	function delete_option( $option ) {
		global $wp_options;
		if ( isset( $wp_options[ $option ] ) ) {
			unset( $wp_options[ $option ] );
			return true;
		}
		return false;
	}
}

if ( ! function_exists( 'get_site_option' ) ) {
	/**
	 * Retrieves a network option. On single-site WordPress this falls
	 * through to {@see get_option()}; the unit-test stubs mirror that
	 * behaviour by writing into the same in-memory bucket.
	 *
	 * @param string $option  Name of the option to retrieve.
	 * @param mixed  $default Default value to return if the option does not exist.
	 * @return mixed
	 */
	function get_site_option( $option, $default = false ) {
		return get_option( $option, $default );
	}
}

if ( ! function_exists( 'update_site_option' ) ) {
	/**
	 * Updates a network option. Stub falls through to update_option().
	 *
	 * @param string $option Name of the option to update.
	 * @param mixed  $value  Option value.
	 * @return bool
	 */
	function update_site_option( $option, $value ) {
		return update_option( $option, $value );
	}
}

if ( ! function_exists( 'delete_site_option' ) ) {
	/**
	 * Deletes a network option. Stub falls through to delete_option().
	 *
	 * @param string $option Name of the option to delete.
	 * @return bool
	 */
	function delete_site_option( $option ) {
		return delete_option( $option );
	}
}

if ( ! function_exists( 'add_site_option' ) ) {
	/**
	 * Adds a network option only if it does not already exist. Stub uses
	 * the same in-memory bucket as get_option/update_option so atomicity
	 * (used by Migration_Manager's lock acquisition) can be exercised.
	 *
	 * @param string $option Name of the option to add.
	 * @param mixed  $value  Option value.
	 * @return bool True if the option was added, false if it already existed.
	 */
	function add_site_option( $option, $value ) {
		global $wp_options;
		if ( isset( $wp_options[ $option ] ) ) {
			return false;
		}
		$wp_options[ $option ] = $value;
		return true;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	/**
	 * Whether WordPress is running in Multisite mode. Stub default: false.
	 *
	 * Tests that need to flip this should override via a higher-priority
	 * declaration in their own bootstrap or use runkit/uopz in CI.
	 *
	 * @return bool
	 */
	function is_multisite() {
		return false;
	}
}

if ( ! function_exists( 'get_current_blog_id' ) ) {
	/**
	 * Returns the current site ID. On single-site this is always 1.
	 * Used by INSERTs that carry a `blog_id` column on Multisite, the
	 * stub returns the same canonical value the production code defaults
	 * to so no asserted SQL parameter changes between environments.
	 *
	 * @return int
	 */
	function get_current_blog_id() {
		return 1;
	}
}

if ( ! function_exists( 'is_main_site' ) ) {
	/**
	 * Whether the current site is the main site of its network. Stub
	 * default: true (single-site behaviour).
	 *
	 * @return bool
	 */
	function is_main_site() {
		return true;
	}
}

// =============================================================================
// Transient Functions
// =============================================================================

if ( ! function_exists( 'get_transient' ) ) {
	/**
	 * Retrieves the value of a transient.
	 *
	 * @param string $transient Transient name.
	 * @return mixed
	 */
	function get_transient( $transient ) {
		global $wp_transients;
		if ( ! isset( $wp_transients[ $transient ] ) ) {
			return false;
		}
		$data = $wp_transients[ $transient ];
		if ( $data['expires'] > 0 && $data['expires'] < time() ) {
			unset( $wp_transients[ $transient ] );
			return false;
		}
		return $data['value'];
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	/**
	 * Sets/updates the value of a transient.
	 *
	 * @param string $transient  Transient name.
	 * @param mixed  $value      Transient value.
	 * @param int    $expiration Time until expiration in seconds.
	 * @return bool
	 */
	function set_transient( $transient, $value, $expiration = 0 ) {
		global $wp_transients;
		$wp_transients[ $transient ] = array(
			'value'   => $value,
			'expires' => $expiration > 0 ? time() + $expiration : 0,
		);
		return true;
	}
}

if ( ! function_exists( 'delete_transient' ) ) {
	/**
	 * Deletes a transient.
	 *
	 * @param string $transient Transient name.
	 * @return bool
	 */
	function delete_transient( $transient ) {
		global $wp_transients;
		if ( isset( $wp_transients[ $transient ] ) ) {
			unset( $wp_transients[ $transient ] );
			return true;
		}
		return false;
	}
}

if ( ! function_exists( 'get_site_transient' ) ) {
	/**
	 * Network transient. Stub falls through to the per-site bucket.
	 *
	 * @param string $transient Transient name.
	 * @return mixed
	 */
	function get_site_transient( $transient ) {
		return get_transient( $transient );
	}
}

if ( ! function_exists( 'set_site_transient' ) ) {
	/**
	 * Set a network transient. Stub falls through to set_transient().
	 *
	 * @param string $transient  Transient name.
	 * @param mixed  $value      Transient value.
	 * @param int    $expiration TTL in seconds.
	 * @return bool
	 */
	function set_site_transient( $transient, $value, $expiration = 0 ) {
		return set_transient( $transient, $value, $expiration );
	}
}

if ( ! function_exists( 'delete_site_transient' ) ) {
	/**
	 * Delete a network transient. Stub falls through to delete_transient().
	 *
	 * @param string $transient Transient name.
	 * @return bool
	 */
	function delete_site_transient( $transient ) {
		return delete_transient( $transient );
	}
}

// =============================================================================
// Hook Functions
// =============================================================================

if ( ! function_exists( 'add_action' ) ) {
	/**
	 * Adds a callback function to an action hook.
	 *
	 * @param string   $hook_name     The name of the action to add the callback to.
	 * @param callable $callback      The callback to be run when the action is called.
	 * @param int      $priority      The priority of the callback.
	 * @param int      $accepted_args The number of arguments the callback accepts.
	 * @return true
	 */
	function add_action( $hook_name, $callback, $priority = 10, $accepted_args = 1 ) {
		global $wp_actions;
		if ( ! isset( $wp_actions[ $hook_name ] ) ) {
			$wp_actions[ $hook_name ] = array();
		}
		$wp_actions[ $hook_name ][] = array(
			'callback'      => $callback,
			'priority'      => $priority,
			'accepted_args' => $accepted_args,
		);
		return true;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	/**
	 * Adds a callback function to a filter hook.
	 *
	 * @param string   $hook_name     The name of the filter to add the callback to.
	 * @param callable $callback      The callback to be run when the filter is applied.
	 * @param int      $priority      The priority of the callback.
	 * @param int      $accepted_args The number of arguments the callback accepts.
	 * @return true
	 */
	function add_filter( $hook_name, $callback, $priority = 10, $accepted_args = 1 ) {
		global $wp_filters;
		if ( ! isset( $wp_filters[ $hook_name ] ) ) {
			$wp_filters[ $hook_name ] = array();
		}
		$wp_filters[ $hook_name ][] = array(
			'callback'      => $callback,
			'priority'      => $priority,
			'accepted_args' => $accepted_args,
		);
		return true;
	}
}

if ( ! function_exists( 'do_action' ) ) {
	/**
	 * Calls the callback functions that have been added to an action hook.
	 *
	 * @param string $hook_name The name of the action to be executed.
	 * @param mixed  ...$args   Additional arguments which are passed to the functions hooked to the action.
	 */
	function do_action( $hook_name, ...$args ) {
		// Core unwraps a lone argument that is an array holding exactly one
		// object (back-compat for do_action( 'x', array( &$this ) )). A list
		// with a single row therefore reaches listeners as the bare object.
		if ( isset( $args[0] ) && is_array( $args[0] ) && 1 === count( $args[0] ) && isset( $args[0][0] ) && is_object( $args[0][0] ) ) {
			$args[0] = $args[0][0];
		}
		do_action_ref_array( $hook_name, $args );
	}
}

if ( ! function_exists( 'do_action_ref_array' ) ) {
	/**
	 * Calls the callback functions of an action hook, arguments passed as an array.
	 *
	 * @param string $hook_name The name of the action to be executed.
	 * @param array  $args      Arguments passed to the functions hooked to the action.
	 */
	function do_action_ref_array( $hook_name, $args ) {
		global $wp_actions;
		if ( ! isset( $wp_actions[ $hook_name ] ) ) {
			return;
		}
		foreach ( $wp_actions[ $hook_name ] as $action ) {
			call_user_func_array( $action['callback'], array_slice( $args, 0, $action['accepted_args'] ) );
		}
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	/**
	 * Calls the callback functions that have been added to a filter hook.
	 *
	 * @param string $hook_name The name of the filter hook.
	 * @param mixed  $value     The value to filter.
	 * @param mixed  ...$args   Additional arguments passed to the filter functions.
	 * @return mixed
	 */
	function apply_filters( $hook_name, $value, ...$args ) {
		global $wp_filters;
		if ( ! isset( $wp_filters[ $hook_name ] ) ) {
			return $value;
		}
		foreach ( $wp_filters[ $hook_name ] as $filter ) {
			$filter_args   = array_merge( array( $value ), $args );
			$value         = call_user_func_array( $filter['callback'], array_slice( $filter_args, 0, $filter['accepted_args'] ) );
		}
		return $value;
	}
}

if ( ! function_exists( 'has_filter' ) ) {
	/**
	 * Whether a filter hook has a callback, or the priority of one callback.
	 *
	 * @param string        $hook_name The name of the filter hook.
	 * @param callable|bool $callback  Callback to look for, false for any.
	 * @return bool|int
	 */
	function has_filter( $hook_name, $callback = false ) {
		global $wp_filters;
		if ( empty( $wp_filters[ $hook_name ] ) ) {
			return false;
		}
		if ( false === $callback ) {
			return true;
		}
		foreach ( $wp_filters[ $hook_name ] as $filter ) {
			if ( $filter['callback'] === $callback ) {
				return $filter['priority'];
			}
		}
		return false;
	}
}

if ( ! function_exists( 'register_shutdown_function' ) ) {
	// This is a PHP function, but we stub it to prevent issues in tests
}

// =============================================================================
// User Functions
// =============================================================================

if ( ! function_exists( 'get_current_user_id' ) ) {
	/**
	 * Gets the current user's ID.
	 *
	 * @return int
	 */
	function get_current_user_id() {
		global $wp_current_user_id;
		return $wp_current_user_id;
	}
}

if ( ! function_exists( 'get_user_by' ) ) {
	/**
	 * Retrieves user info by a given field.
	 *
	 * @param string     $field The field to retrieve the user with.
	 * @param int|string $value A value for $field.
	 * @return object|false
	 */
	function get_user_by( $field, $value ) {
		// Return a basic mock user object
		return (object) array(
			'ID'         => 1,
			'user_login' => 'admin',
			'user_email' => 'admin@example.org',
		);
	}
}

// User-meta in-memory bucket, nested as `$wp_user_meta[$user_id][$key] = $value`.
// Matches the format the per-test inline stubs (e.g. TwoFactorRecommendTest) use,
// so the same `$GLOBALS['wp_user_meta'] = array()` reset works for every suite.
global $wp_user_meta;
if ( ! isset( $wp_user_meta ) ) {
	$wp_user_meta = array();
}

if ( ! function_exists( 'get_user_meta' ) ) {
	/**
	 * Single-value flavour (the third arg defaults to true here for unit-test
	 * ergonomics, production code in this plugin always calls with `true`).
	 * Without a key it returns every key of the user, each value wrapped in
	 * a list as WordPress does.
	 *
	 * @param int    $user_id User id.
	 * @param string $key     Meta key.
	 * @param bool   $single  Whether to return a single value.
	 * @return mixed
	 */
	function get_user_meta( $user_id, $key = '', $single = true ) {
		global $wp_user_meta;
		$user_id = (int) $user_id;
		if ( '' === $key ) {
			return array_map(
				static function ( $value ) {
					return array( $value );
				},
				(array) ( $wp_user_meta[ $user_id ] ?? array() )
			);
		}
		if ( ! isset( $wp_user_meta[ $user_id ][ $key ] ) ) {
			return $single ? '' : array();
		}
		$value = $wp_user_meta[ $user_id ][ $key ];
		return $single ? $value : array( $value );
	}
}

if ( ! function_exists( 'update_user_meta' ) ) {
	/**
	 * @param int    $user_id
	 * @param string $key
	 * @param mixed  $value
	 * @return bool
	 */
	function update_user_meta( $user_id, $key, $value ) {
		global $wp_user_meta;
		$wp_user_meta[ (int) $user_id ][ $key ] = $value;
		return true;
	}
}

if ( ! function_exists( 'delete_user_meta' ) ) {
	/**
	 * @param int    $user_id
	 * @param string $key
	 * @return bool
	 */
	function delete_user_meta( $user_id, $key ) {
		global $wp_user_meta;
		$user_id = (int) $user_id;
		if ( isset( $wp_user_meta[ $user_id ][ $key ] ) ) {
			unset( $wp_user_meta[ $user_id ][ $key ] );
			return true;
		}
		return false;
	}
}

if ( ! function_exists( 'get_users' ) ) {
	/**
	 * Minimal stub: returns an empty list. Tests that need a populated user
	 * list should set `$GLOBALS['wp_users']` and override with a more
	 * specific stub via class redefinition.
	 *
	 * @param array $args
	 * @return array
	 */
	function get_users( $args = array() ) {
		global $wp_users;
		return is_array( $wp_users ?? null ) ? $wp_users : array();
	}
}

if ( ! function_exists( 'user_can' ) ) {
	/**
	 * Minimal stub: every user has every capability unless `$GLOBALS['wp_user_caps']`
	 * provides a specific override (keyed `user_id|capability`).
	 *
	 * @param int|object $user
	 * @param string     $capability
	 * @return bool
	 */
	function user_can( $user, $capability ) {
		global $wp_user_caps;
		$user_id = is_object( $user ) ? (int) ( $user->ID ?? 0 ) : (int) $user;
		$bucket  = $user_id . '|' . (string) $capability;
		if ( is_array( $wp_user_caps ?? null ) && array_key_exists( $bucket, $wp_user_caps ) ) {
			return (bool) $wp_user_caps[ $bucket ];
		}
		return true;
	}
}

// =============================================================================
// Date/Time Functions
// =============================================================================

if ( ! function_exists( 'current_time' ) ) {
	/**
	 * Retrieves the current time based on specified type.
	 *
	 * @param string $type   Type of time to retrieve.
	 * @param bool   $gmt    Whether to use GMT timezone.
	 * @return int|string
	 */
	function current_time( $type, $gmt = false ) {
		$timezone = $gmt ? new DateTimeZone( 'UTC' ) : new DateTimeZone( date_default_timezone_get() );
		$datetime = new DateTime( 'now', $timezone );

		switch ( $type ) {
			case 'mysql':
				return $datetime->format( 'Y-m-d H:i:s' );
			case 'timestamp':
			case 'U':
				return $datetime->getTimestamp();
			default:
				return $datetime->format( $type );
		}
	}
}

if ( ! function_exists( 'wp_date' ) ) {
	/**
	 * Format a UNIX timestamp. The stub always renders in UTC, timezone
	 * resolution is WordPress runtime behaviour the unit suite must not
	 * depend on.
	 *
	 * @param string   $format    PHP date format.
	 * @param int|null $timestamp UNIX timestamp (defaults to now).
	 * @return string
	 */
	function wp_date( $format, $timestamp = null ) {
		return gmdate( $format, null === $timestamp ? time() : (int) $timestamp );
	}
}

if ( ! function_exists( 'get_gmt_from_date' ) ) {
	/**
	 * Convert a site-local datetime string to UTC. The stub is an identity
	 * passthrough (site timezone = UTC) so tests can assert the exact value
	 * that production hands to $wpdb->prepare() without depending on the
	 * WordPress timezone option.
	 *
	 * @param string $date_string Datetime string in site-local time.
	 * @param string $format      Output format.
	 * @return string
	 */
	function get_gmt_from_date( $date_string, $format = 'Y-m-d H:i:s' ) {
		$timestamp = strtotime( (string) $date_string );
		if ( false === $timestamp ) {
			return gmdate( $format );
		}
		return gmdate( $format, $timestamp );
	}
}

// =============================================================================
// Sanitization Functions
// =============================================================================

if ( ! function_exists( 'sanitize_text_field' ) ) {
	/**
	 * Sanitizes a string from user input or from the database.
	 *
	 * @param string $str String to sanitize.
	 * @return string
	 */
	function sanitize_text_field( $str ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- Stub mirrors WordPress core sanitize_text_field() in unit-test runs without WP loaded.
		return htmlspecialchars( strip_tags( trim( $str ) ), ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'sanitize_key' ) ) {
	/**
	 * Sanitizes a string key: lowercase alphanumerics, dashes and underscores.
	 *
	 * @param string $key Key to sanitize.
	 * @return string
	 */
	function sanitize_key( $key ) {
		return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	/**
	 * Parses a URL, mirroring WordPress's wrapper around PHP's parse_url().
	 *
	 * @param string $url       URL to parse.
	 * @param int    $component Component to return, or -1 for the full array.
	 * @return mixed Parsed component, array, or false on failure.
	 */
	function wp_parse_url( $url, $component = -1 ) {
		return parse_url( $url, $component );
	}
}

if ( ! function_exists( 'rest_get_url_prefix' ) ) {
	/**
	 * Returns the REST API URL prefix.
	 *
	 * @return string
	 */
	function rest_get_url_prefix() {
		return 'wp-json';
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	/**
	 * Removes slashes from a string or recursively from an array of strings.
	 *
	 * @param string|array $value Value to unslash.
	 * @return string|array
	 */
	function wp_unslash( $value ) {
		if ( is_array( $value ) ) {
			return array_map( 'wp_unslash', $value );
		}
		return is_string( $value ) ? stripslashes( $value ) : $value;
	}
}

if ( ! function_exists( 'wp_kses_post' ) ) {
	/**
	 * Sanitizes content for allowed HTML tags for post content.
	 *
	 * @param string $data Post content to filter.
	 * @return string
	 */
	function wp_kses_post( $data ) {
		return strip_tags( $data, '<a><b><strong><i><em><ul><ol><li><p><br><span><div>' );
	}
}

if ( ! function_exists( 'sanitize_email' ) ) {
	/**
	 * Stub: trim + filter against a permissive email pattern.
	 *
	 * @param string $email Address.
	 * @return string Empty when invalid, sanitized otherwise.
	 */
	function sanitize_email( $email ) {
		$email = trim( (string) $email );
		return preg_match( '/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/', $email ) ? $email : '';
	}
}

if ( ! function_exists( 'is_email' ) ) {
	/**
	 * Stub: same permissive check as sanitize_email().
	 *
	 * @param string $email Candidate.
	 * @return bool
	 */
	function is_email( $email ) {
		return (bool) preg_match( '/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$/', (string) $email );
	}
}

if ( ! function_exists( 'absint' ) ) {
	/**
	 * Converts a value to non-negative integer.
	 *
	 * @param mixed $maybeint Data you wish to have converted to a non-negative integer.
	 * @return int
	 */
	function absint( $maybeint ) {
		return abs( (int) $maybeint );
	}
}

// =============================================================================
// Escaping Functions
// =============================================================================

if ( ! function_exists( 'esc_textarea' ) ) {
	function esc_textarea( $text ) {
		return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === (int) $number ? $single : $plural;
	}
}

if ( ! function_exists( 'esc_html' ) ) {
	/**
	 * Escaping for HTML blocks.
	 *
	 * @param string $text Text to escape.
	 * @return string
	 */
	function esc_html( $text ) {
		return htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_attr' ) ) {
	/**
	 * Escaping for HTML attributes.
	 *
	 * @param string $text Text to escape.
	 * @return string
	 */
	function esc_attr( $text ) {
		return htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
	}
}

if ( ! function_exists( 'esc_url' ) ) {
	/**
	 * Checks and cleans a URL.
	 *
	 * @param string $url The URL to be cleaned.
	 * @return string
	 */
	function esc_url( $url ) {
		return filter_var( $url, FILTER_SANITIZE_URL );
	}
}

if ( ! function_exists( 'esc_sql' ) ) {
	/**
	 * Escapes data for use in a MySQL query.
	 *
	 * @param string|array $data Unescaped data.
	 * @return string|array
	 */
	function esc_sql( $data ) {
		if ( is_array( $data ) ) {
			return array_map( 'esc_sql', $data );
		}
		return addslashes( $data );
	}
}

// =============================================================================
// i18n Functions
// =============================================================================

if ( ! function_exists( '__' ) ) {
	/**
	 * Retrieves the translation of $text.
	 *
	 * @param string $text   Text to translate.
	 * @param string $domain Optional. Text domain.
	 * @return string
	 */
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( '_x' ) ) {
	/**
	 * Retrieves the translation of $text in a given context.
	 *
	 * @param string $text    Text to translate.
	 * @param string $context Disambiguating context.
	 * @param string $domain  Optional. Text domain.
	 * @return string
	 */
	function _x( $text, $context, $domain = 'default' ) {
		return $text;
	}
}

if ( ! function_exists( '_e' ) ) {
	/**
	 * Displays the translation of $text.
	 *
	 * @param string $text   Text to translate.
	 * @param string $domain Optional. Text domain.
	 */
	function _e( $text, $domain = 'default' ) {
		echo $text; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Stub mirrors WordPress core _e(); escaping is the caller's responsibility.
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	/**
	 * Retrieves the translation of $text and escapes it for safe use in HTML output.
	 *
	 * @param string $text   Text to translate.
	 * @param string $domain Optional. Text domain.
	 * @return string
	 */
	function esc_html__( $text, $domain = 'default' ) {
		return esc_html( $text );
	}
}

if ( ! function_exists( 'esc_attr__' ) ) {
	/**
	 * Retrieves the translation of $text and escapes it for safe use in an attribute.
	 *
	 * @param string $text   Text to translate.
	 * @param string $domain Optional. Text domain.
	 * @return string
	 */
	function esc_attr__( $text, $domain = 'default' ) {
		return esc_attr( $text );
	}
}

// =============================================================================
// Path/URL Functions
// =============================================================================

if ( ! function_exists( 'plugin_dir_path' ) ) {
	/**
	 * Get the filesystem directory path for a plugin.
	 *
	 * @param string $file A path within a plugin.
	 * @return string
	 */
	function plugin_dir_path( $file ) {
		return trailingslashit( dirname( $file ) );
	}
}

if ( ! function_exists( 'plugin_dir_url' ) ) {
	/**
	 * Get the URL directory path for a plugin.
	 *
	 * @param string $file A path within a plugin.
	 * @return string
	 */
	function plugin_dir_url( $file ) {
		return 'http://example.org/wp-content/plugins/' . basename( dirname( $file ) ) . '/';
	}
}

if ( ! function_exists( 'plugin_basename' ) ) {
	/**
	 * Gets the basename of a plugin.
	 *
	 * @param string $file The filename of the plugin.
	 * @return string
	 */
	function plugin_basename( $file ) {
		return basename( dirname( $file ) ) . '/' . basename( $file );
	}
}

if ( ! function_exists( 'trailingslashit' ) ) {
	/**
	 * Appends a trailing slash.
	 *
	 * @param string $string What to add the trailing slash to.
	 * @return string
	 */
	function trailingslashit( $string ) {
		return rtrim( $string, '/\\' ) . '/';
	}
}

// =============================================================================
// Misc Functions
// =============================================================================

if ( ! function_exists( 'wp_json_encode' ) ) {
	/**
	 * Encodes a variable into JSON.
	 *
	 * @param mixed $data    Variable to encode as JSON.
	 * @param int   $options Optional. Options to be passed to json_encode().
	 * @param int   $depth   Optional. Maximum depth to walk through $data.
	 * @return string|false
	 */
	function wp_json_encode( $data, $options = 0, $depth = 512 ) {
		return json_encode( $data, $options, $depth );
	}
}

if ( ! function_exists( 'wp_parse_args' ) ) {
	/**
	 * Merges user defined arguments into defaults array.
	 *
	 * @param string|array|object $args     Value to merge with $defaults.
	 * @param array               $defaults Optional. Array that serves as the defaults.
	 * @return array
	 */
	function wp_parse_args( $args, $defaults = array() ) {
		if ( is_object( $args ) ) {
			$parsed_args = get_object_vars( $args );
		} elseif ( is_array( $args ) ) {
			$parsed_args = $args;
		} else {
			parse_str( $args, $parsed_args );
		}
		return array_merge( $defaults, $parsed_args );
	}
}

if ( ! function_exists( 'is_wp_error' ) ) {
	/**
	 * Checks whether the given variable is a WordPress Error.
	 *
	 * @param mixed $thing Variable to check.
	 * @return bool
	 */
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}

// =============================================================================
// Mailer-related stubs (used by MailerTemplateTest)
// =============================================================================

if ( ! function_exists( 'esc_html_e' ) ) {
	function esc_html_e( $text, $domain = 'default' ) { // phpcs:ignore
		echo esc_html( $text );
	}
}

if ( ! function_exists( 'wp_strip_all_tags' ) ) {
	function wp_strip_all_tags( $string, $remove_breaks = false ) { // phpcs:ignore
		$string = preg_replace( '/<script[^>]*?>.*?<\/script>/si', '', (string) $string );
		$string = preg_replace( '/<style[^>]*?>.*?<\/style>/si', '', (string) $string );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- This stub IS wp_strip_all_tags() for unit-test runs; it has to call PHP's strip_tags().
		$string = strip_tags( (string) $string );
		return $remove_breaks ? preg_replace( '/[\r\n\t ]+/', ' ', $string ) : trim( $string );
	}
}

if ( ! function_exists( 'get_locale' ) ) {
	/**
	 * Site locale. The mail template reads it for the lang attribute.
	 *
	 * @return string
	 */
	function get_locale() {
		return 'en_US';
	}
}

if ( ! function_exists( 'get_bloginfo' ) ) {
	function get_bloginfo( $show = '' ) { // phpcs:ignore
		return 'Example Site';
	}
}

if ( ! function_exists( 'home_url' ) ) {
	function home_url( $path = '' ) { // phpcs:ignore
		return 'https://example.org' . $path;
	}
}

if ( ! function_exists( 'site_url' ) ) {
	function site_url( $path = '' ) { // phpcs:ignore
		return 'https://example.org' . $path;
	}
}

if ( ! function_exists( 'network_home_url' ) ) {
	function network_home_url( $path = '' ) { // phpcs:ignore
		return 'https://network.example.org' . $path;
	}
}

if ( ! function_exists( 'untrailingslashit' ) ) {
	function untrailingslashit( $value ) { // phpcs:ignore
		return rtrim( (string) $value, '/' );
	}
}

if ( ! function_exists( 'wp_specialchars_decode' ) ) {
	function wp_specialchars_decode( $string, $quote_style = ENT_NOQUOTES ) { // phpcs:ignore
		return htmlspecialchars_decode( (string) $string, (int) $quote_style );
	}
}

if ( ! function_exists( 'wp_validate_redirect' ) ) {
	/**
	 * Same-host check as in core: a relative target passes, an absolute one
	 * only on the home host or a host from `allowed_redirect_hosts`.
	 *
	 * @param string $location     Target.
	 * @param string $fallback_url Answer for a refused target.
	 * @return string
	 */
	function wp_validate_redirect( $location, $fallback_url = '' ) { // phpcs:ignore
		$location = trim( (string) $location );
		if ( '' === $location ) {
			return $fallback_url;
		}
		if ( 0 === strpos( $location, '//' ) ) {
			$location = 'http:' . $location;
		}
		$parts = parse_url( $location ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Stub of core code for unit-test runs without WP loaded.
		if ( false === $parts ) {
			return $fallback_url;
		}
		if ( isset( $parts['scheme'] ) && ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) ) {
			return $fallback_url;
		}
		if ( ! isset( $parts['host'] ) ) {
			return $location;
		}
		$home    = (string) parse_url( home_url(), PHP_URL_HOST ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Stub of core code for unit-test runs without WP loaded.
		$allowed = array_map( 'strtolower', (array) apply_filters( 'allowed_redirect_hosts', array( $home ), $parts['host'] ) );
		return in_array( strtolower( $parts['host'] ), $allowed, true ) ? $location : $fallback_url;
	}
}

if ( ! function_exists( 'wp_mail' ) ) {
	function wp_mail( $to, $subject, $message, $headers = array(), $attachments = array() ) { // phpcs:ignore
		$GLOBALS['rip_test_wp_mail_calls'][] = compact( 'to', 'subject', 'message', 'headers', 'attachments' );
		return true;
	}
}

if ( ! function_exists( 'remove_action' ) ) {
	function remove_action( $hook_name, $callback, $priority = 10 ) { // phpcs:ignore
		global $wp_actions;
		if ( ! isset( $wp_actions[ $hook_name ] ) ) {
			return false;
		}
		foreach ( $wp_actions[ $hook_name ] as $i => $action ) {
			if ( $action['callback'] === $callback && (int) $action['priority'] === (int) $priority ) {
				unset( $wp_actions[ $hook_name ][ $i ] );
			}
		}
		return true;
	}
}

// =============================================================================
// WP_Error Class
// =============================================================================

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * WordPress Error class.
	 */
	class WP_Error {
		/**
		 * Stores the list of errors.
		 *
		 * @var array
		 */
		public $errors = array();

		/**
		 * Stores the most recently added data for each error code.
		 *
		 * @var array
		 */
		public $error_data = array();

		/**
		 * Initializes the error.
		 *
		 * @param string|int $code    Error code.
		 * @param string     $message Error message.
		 * @param mixed      $data    Optional. Error data.
		 */
		public function __construct( $code = '', $message = '', $data = '' ) {
			if ( empty( $code ) ) {
				return;
			}

			$this->add( $code, $message, $data );
		}

		/**
		 * Adds an error or appends an additional message to an existing error.
		 *
		 * @param string|int $code    Error code.
		 * @param string     $message Error message.
		 * @param mixed      $data    Optional. Error data.
		 */
		public function add( $code, $message, $data = '' ) {
			$this->errors[ $code ][] = $message;
			if ( ! empty( $data ) ) {
				$this->error_data[ $code ] = $data;
			}
		}

		/**
		 * Retrieves all error codes.
		 *
		 * @return array
		 */
		public function get_error_codes() {
			if ( empty( $this->errors ) ) {
				return array();
			}
			return array_keys( $this->errors );
		}

		/**
		 * Retrieves the first error code available.
		 *
		 * @return string|int
		 */
		public function get_error_code() {
			$codes = $this->get_error_codes();
			if ( empty( $codes ) ) {
				return '';
			}
			return $codes[0];
		}

		/**
		 * Retrieves all error messages.
		 *
		 * @param string|int $code Error code.
		 * @return array
		 */
		public function get_error_messages( $code = '' ) {
			if ( empty( $code ) ) {
				$all_messages = array();
				foreach ( (array) $this->errors as $code => $messages ) {
					$all_messages = array_merge( $all_messages, $messages );
				}
				return $all_messages;
			}

			if ( isset( $this->errors[ $code ] ) ) {
				return $this->errors[ $code ];
			}
			return array();
		}

		/**
		 * Gets a single error message.
		 *
		 * @param string|int $code Error code.
		 * @return string
		 */
		public function get_error_message( $code = '' ) {
			if ( empty( $code ) ) {
				$code = $this->get_error_code();
			}
			$messages = $this->get_error_messages( $code );
			if ( empty( $messages ) ) {
				return '';
			}
			return $messages[0];
		}

		/**
		 * Retrieves the error data.
		 *
		 * @param string|int $code Error code.
		 * @return mixed
		 */
		public function get_error_data( $code = '' ) {
			if ( empty( $code ) ) {
				$code = $this->get_error_code();
			}

			if ( isset( $this->error_data[ $code ] ) ) {
				return $this->error_data[ $code ];
			}
			return null;
		}

		/**
		 * Verifies if the instance contains errors.
		 *
		 * @return bool
		 */
		public function has_errors() {
			return ! empty( $this->errors );
		}
	}
}

if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}
if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 3600 );
}

if ( ! function_exists( 'wp_upload_dir' ) ) {
	/**
	 * Uploads directory pointing at a throwaway temp path.
	 *
	 * @param string|null $time       Unused.
	 * @param bool        $create_dir Unused.
	 * @return array<string, mixed>
	 */
	function wp_upload_dir( $time = null, $create_dir = true ) {
		$base = sys_get_temp_dir() . '/rip-uploads';
		return array(
			'basedir' => $base,
			'baseurl' => 'http://example.org/wp-content/uploads',
			'path'    => $base,
			'url'     => 'http://example.org/wp-content/uploads',
			'subdir'  => '',
			'error'   => false,
		);
	}
}

if ( ! function_exists( 'wp_mkdir_p' ) ) {
	/**
	 * Recursively create a directory.
	 *
	 * @param string $target Directory path.
	 * @return bool
	 */
	function wp_mkdir_p( $target ) {
		return is_dir( $target ) || mkdir( $target, 0777, true );
	}
}

if ( ! function_exists( 'wp_delete_file' ) ) {
	/**
	 * Delete a file.
	 *
	 * @param string $file File path.
	 * @return void
	 */
	function wp_delete_file( $file ) {
		if ( file_exists( $file ) ) {
			unlink( $file );
		}
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	/**
	 * Deterministic salt so generated queue tokens stay stable across a run.
	 *
	 * @param string $scheme Salt scheme.
	 * @return string
	 */
	function wp_salt( $scheme = 'auth' ) {
		return 'reportedip-hive-test-salt-' . $scheme;
	}
}

if ( ! function_exists( 'wp_doing_ajax' ) ) {
	/**
	 * Whether the current request is an AJAX request.
	 *
	 * @return bool
	 */
	function wp_doing_ajax() {
		return isset( $GLOBALS['rip_test_doing_ajax'] ) ? (bool) $GLOBALS['rip_test_doing_ajax'] : false;
	}
}

if ( ! function_exists( 'wp_doing_cron' ) ) {
	/**
	 * Whether the current request is a cron request.
	 *
	 * @return bool
	 */
	function wp_doing_cron() {
		return isset( $GLOBALS['rip_test_doing_cron'] ) ? (bool) $GLOBALS['rip_test_doing_cron'] : false;
	}
}

if ( ! function_exists( 'rest_sanitize_boolean' ) ) {
	/**
	 * Mirror of core's REST boolean coercion.
	 *
	 * @param mixed $value Raw value.
	 * @return bool
	 */
	function rest_sanitize_boolean( $value ) {
		if ( is_string( $value ) ) {
			$value = strtolower( $value );
			if ( in_array( $value, array( 'false', '0' ), true ) ) {
				$value = false;
			}
		}
		return (bool) $value;
	}
}

if ( ! function_exists( 'wp_check_invalid_utf8' ) ) {
	/**
	 * Rejects a string that is not valid UTF-8, mirroring WordPress core.
	 *
	 * @param mixed $text  Raw value.
	 * @param bool  $strip Whether to strip the invalid bytes instead of rejecting.
	 * @return string
	 */
	function wp_check_invalid_utf8( $text, $strip = false ) {
		$text = (string) $text;
		if ( '' === $text || ! function_exists( 'mb_check_encoding' ) || mb_check_encoding( $text, 'UTF-8' ) ) {
			return $text;
		}
		if ( $strip && function_exists( 'iconv' ) ) {
			return (string) iconv( 'utf-8', 'utf-8//ignore', $text );
		}
		return '';
	}
}

if ( ! function_exists( 'sanitize_textarea_field' ) ) {
	/**
	 * Simplified multi-line sanitizer.
	 *
	 * @param mixed $str Raw value.
	 * @return string
	 */
	function sanitize_textarea_field( $str ) {
		return trim( (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', (string) $str ) );
	}
}

if ( ! function_exists( 'esc_url_raw' ) ) {
	/**
	 * Simplified URL sanitizer for DB use.
	 *
	 * @param string $url Raw URL.
	 * @return string
	 */
	function esc_url_raw( $url ) {
		$url = trim( (string) $url );
		if ( '' === $url ) {
			return '';
		}
		return (string) filter_var( $url, FILTER_SANITIZE_URL );
	}
}

if ( ! function_exists( 'sanitize_title' ) ) {
	/**
	 * Simplified slug sanitizer.
	 *
	 * @param string $title Raw title.
	 * @return string
	 */
	function sanitize_title( $title ) {
		$title = strtolower( trim( (string) $title ) );
		$title = (string) preg_replace( '/[^a-z0-9 _-]/', '', $title );
		return (string) preg_replace( '/[\s]+/', '-', $title );
	}
}

if ( ! function_exists( 'wp_roles' ) ) {
	/**
	 * Stub role provider with the two roles every site has.
	 *
	 * @return object
	 */
	function wp_roles() {
		return new class() {
			/**
			 * Role slug => display name map.
			 *
			 * @return array<string, string>
			 */
			public function get_names() {
				return array(
					'administrator' => 'Administrator',
					'editor'        => 'Editor',
				);
			}
		};
	}
}

if ( ! function_exists( 'self_admin_url' ) ) {
	/**
	 * Admin URL of the current screen, a fixed wp-admin base in the unit suite.
	 *
	 * @param string $path Path below wp-admin.
	 * @return string
	 */
	function self_admin_url( $path = '' ) {
		return 'https://example.org/wp-admin/' . ltrim( (string) $path, '/' );
	}
}
