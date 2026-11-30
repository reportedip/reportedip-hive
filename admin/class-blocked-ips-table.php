<?php
/**
 * Blocked IPs List Table for ReportedIP Hive.
 *
 * Implements WP_List_Table for blocked IPs with pagination,
 * sorting, searching, and bulk actions.
 *
 * @package   ReportedIP_Hive
 * @author    Patrick Schlesinger <1@reportedip.com>
 * @copyright 2025-2026 Patrick Schlesinger
 * @license   GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link      https://github.com/reportedip/reportedip-hive
 * @since     1.0.0
 *
 * @phpcs:disable WordPress.Security.NonceVerification.Recommended -- WP_List_Table handles nonces via _wpnonce
 * @phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery
 * @phpcs:disable WordPress.DB.DirectDatabaseQuery.NoCaching
 * @phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table names are safe
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

class ReportedIP_Hive_Blocked_IPs_Table extends WP_List_Table {

	private $ip_manager;

	public function __construct() {
		parent::__construct(
			array(
				'singular' => __( 'Blocked IP', 'reportedip-hive' ),
				'plural'   => __( 'Blocked IPs', 'reportedip-hive' ),
				'ajax'     => false,
			)
		);

		$this->ip_manager = ReportedIP_Hive_IP_Manager::get_instance();
	}

	/**
	 * Get table columns
	 */
	public function get_columns() {
		return array(
			'cb'            => '<input type="checkbox" />',
			'ip_address'    => __( 'IP Address', 'reportedip-hive' ),
			'reason'        => __( 'Reason', 'reportedip-hive' ),
			'block_type'    => __( 'Block Type', 'reportedip-hive' ),
			'blocked_until' => __( 'Blocked Until', 'reportedip-hive' ),
			'created_at'    => __( 'Blocked On', 'reportedip-hive' ),
			'actions'       => __( 'Actions', 'reportedip-hive' ),
		);
	}

	/**
	 * Sortable columns
	 */
	protected function get_sortable_columns() {
		return array(
			'ip_address'    => array( 'ip_address', false ),
			'block_type'    => array( 'block_type', false ),
			'blocked_until' => array( 'blocked_until', false ),
			'created_at'    => array( 'created_at', true ),
		);
	}

	/**
	 * Bulk actions
	 */
	protected function get_bulk_actions() {
		return array(
			'unblock'   => __( 'Unblock', 'reportedip-hive' ),
			'whitelist' => __( 'Move to Whitelist', 'reportedip-hive' ),
		);
	}

	/**
	 * Checkbox column
	 *
	 * @param \stdClass $item Blocked IP row from database.
	 * @return string
	 */
	protected function column_cb( $item ) {
		return sprintf(
			'<input type="checkbox" name="ip_addresses[]" value="%1$s" aria-label="%2$s" />',
			esc_attr( $item->ip_address ),
			/* translators: %s: identifier of the table row (an IP address or a number) */
			esc_attr( sprintf( __( 'Select %s', 'reportedip-hive' ), $item->ip_address ) )
		);
	}

	/**
	 * Default column rendering
	 *
	 * @param \stdClass $item        Blocked IP row from database.
	 * @param string    $column_name Column name.
	 * @return string
	 */
	protected function column_default( $item, $column_name ) {
		switch ( $column_name ) {
			case 'ip_address':
				return ReportedIP_Hive_IP_Cell::render( $item->ip_address, array( 'strong' => true ) );

			case 'reason':
				return esc_html( $item->reason ?? '' );

			case 'block_type':
				$block_type = $item->block_type ?? 'automatic';
				if ( $block_type === 'manual' ) {
					$label = __( 'Manually Blocked', 'reportedip-hive' );
					$class = 'manual';
				} elseif ( $block_type === 'reputation' ) {
					$label = __( 'Community Reputation', 'reportedip-hive' );
					$class = 'reputation';
				} else {
					$label = __( 'Auto-Blocked', 'reportedip-hive' );
					$class = 'auto';
				}
				$badge = sprintf( '<span class="block-type-badge %s">%s</span>', esc_attr( $class ), esc_html( $label ) );

				/**
				 * Markup of the block type cell in the blocked list. Free
				 * labels `manual`, `reputation` and everything else as an
				 * automatic block; an add-on that writes a type of its own
				 * labels it here. The result is printed as it is.
				 *
				 * @param string    $badge Badge markup, `span.block-type-badge`.
				 * @param string    $type  Stored block type.
				 * @param \stdClass $item  Blocked row.
				 * @since 3.0.0
				 */
				return (string) apply_filters( 'reportedip_hive_block_type_badge', $badge, (string) $block_type, $item );

			case 'blocked_until':
				if ( empty( $item->blocked_until ) ) {
					return '<span class="status-warning">' . __( 'Permanent', 'reportedip-hive' ) . '</span>';
				}
				return esc_html( ReportedIP_Hive::format_local_datetime( $item->blocked_until ) );

			case 'created_at':
				return esc_html( ReportedIP_Hive::format_local_datetime( $item->created_at ) );

			case 'actions':
				$actions  = '<div class="action-buttons-inline">';
				$actions .= sprintf(
					'<button class="button button-small unblock-ip button-primary" data-ip="%s" title="%s"><span class="dashicons dashicons-undo"></span> %s</button>',
					esc_attr( $item->ip_address ),
					esc_attr__( 'Unblock this IP', 'reportedip-hive' ),
					__( 'Unblock', 'reportedip-hive' )
				);
				$actions .= sprintf(
					'<button class="button button-small whitelist-ip button-success" data-ip="%s" title="%s"><span class="dashicons dashicons-yes-alt"></span></button>',
					esc_attr( $item->ip_address ),
					esc_attr__( 'Whitelist this IP', 'reportedip-hive' )
				);
				$actions .= '</div>';
				return $actions;

			default:
				return '';
		}
	}

	/**
	 * Get blocked IPs data
	 */
	private function get_blocked_ips_data( $per_page, $current_page ) {
		global $wpdb;

		$table_name = ReportedIP_Hive_Schema::table( 'reportedip_hive_blocked' );
		$orderby    = isset( $_REQUEST['orderby'] ) ? sanitize_sql_orderby( wp_unslash( $_REQUEST['orderby'] ) ) : 'created_at';
		$order_raw  = isset( $_REQUEST['order'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) : 'DESC';
		$order      = in_array( strtoupper( $order_raw ), array( 'ASC', 'DESC' ), true ) ? strtoupper( $order_raw ) : 'DESC';

		$allowed_columns = array( 'ip_address', 'block_type', 'blocked_until', 'created_at' );
		if ( ! in_array( $orderby, $allowed_columns, true ) ) {
			$orderby = 'created_at';
		}

		$where = array( 'is_active = 1 AND (blocked_until IS NULL OR blocked_until > UTC_TIMESTAMP())' );

		if ( ! empty( $_REQUEST['block_type'] ) ) {
			$block_type = sanitize_text_field( wp_unslash( $_REQUEST['block_type'] ) );
			$where[]    = $wpdb->prepare( 'block_type = %s', $block_type );
		}

		if ( ! empty( $_REQUEST['s'] ) ) {
			$search  = '%' . $wpdb->esc_like( sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) ) . '%';
			$where[] = $wpdb->prepare( '(ip_address LIKE %s OR reason LIKE %s)', $search, $search );
		}

		$where_clause = implode( ' AND ', $where );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name composed from Schema::table() with a hardcoded suffix; WHERE clause built from $wpdb->prepare() fragments.
		$total = $wpdb->get_var( "SELECT COUNT(*) FROM {$table_name} WHERE {$where_clause}" );

		$offset = ( $current_page - 1 ) * $per_page;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- Table name composed from Schema::table() with a hardcoded suffix; ORDER BY column from allowlist, integer values cast.
		$results = $wpdb->get_results(
			"SELECT * FROM {$table_name} WHERE {$where_clause} ORDER BY {$orderby} {$order} LIMIT {$per_page} OFFSET {$offset}"
		);

		return array(
			'items' => $results,
			'total' => (int) $total,
		);
	}

	/**
	 * Prepare items for display
	 */
	public function prepare_items() {
		$per_page     = $this->get_items_per_page( 'blocked_ips_per_page', 25 );
		$current_page = $this->get_pagenum();

		$data = $this->get_blocked_ips_data( $per_page, $current_page );

		$this->items = $data['items'];

		$this->set_pagination_args(
			array(
				'total_items' => (int) $data['total'],
				'per_page'    => (int) $per_page,
				'total_pages' => $per_page > 0 ? (int) ceil( $data['total'] / $per_page ) : 1,
			)
		);

		$columns  = $this->get_columns();
		$hidden   = array();
		$sortable = $this->get_sortable_columns();

		$this->_column_headers = array( $columns, $hidden, $sortable );
	}

	/**
	 * Process bulk actions
	 */
	public function process_bulk_action() {
		if ( ! isset( $_POST['ip_addresses'] ) || ! is_array( $_POST['ip_addresses'] ) ) {
			return;
		}

		$nonce = isset( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'bulk-' . $this->_args['plural'] ) ) {
			return;
		}

		$ip_addresses = array_map( 'sanitize_text_field', wp_unslash( $_POST['ip_addresses'] ) );
		$action       = $this->current_action();

		foreach ( $ip_addresses as $ip ) {
			if ( $action === 'unblock' ) {
				$this->ip_manager->unblock_ip( $ip );
			} elseif ( $action === 'whitelist' ) {
				$this->ip_manager->unblock_ip( $ip );
				$this->ip_manager->add_to_whitelist( $ip, __( 'Moved from blocked list via bulk action', 'reportedip-hive' ) );
			}
		}
	}

	/**
	 * Display extra filter controls
	 */
	/**
	 * The filter bar above the table: search and block type, as a GET form of its own.
	 *
	 * @return void
	 * @since  2.1.57
	 */
	public function render_filters() {
		$search     = isset( $_REQUEST['s'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) : '';
		$block_type = isset( $_REQUEST['block_type'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['block_type'] ) ) : '';

		ReportedIP_Hive_Filter_Bar::open(
			array(
				'page' => 'reportedip-hive-security',
				'tab'  => 'ip_lists',
				'sub'  => 'blocked',
			)
		);
		ReportedIP_Hive_Filter_Bar::field(
			'rip-blocked-search',
			__( 'Search', 'reportedip-hive' ),
			sprintf(
				'<input type="search" id="rip-blocked-search" name="s" class="rip-input" value="%s" placeholder="%s" />',
				esc_attr( $search ),
				esc_attr__( 'IP address or reason', 'reportedip-hive' )
			)
		);
		?>
		<div class="rip-filter-bar__field">
			<label class="rip-filter-bar__label" for="rip-block-type"><?php esc_html_e( 'Block type', 'reportedip-hive' ); ?></label>
			<select name="block_type" id="rip-block-type" class="rip-select">
				<option value=""><?php esc_html_e( 'All Block Types', 'reportedip-hive' ); ?></option>
				<?php foreach ( self::block_type_options() as $value => $label ) : ?>
				<option value="<?php echo esc_attr( (string) $value ); ?>" <?php selected( $block_type, (string) $value ); ?>><?php echo esc_html( (string) $label ); ?></option>
				<?php endforeach; ?>
			</select>
		</div>
		<?php
		ReportedIP_Hive_Filter_Bar::close( array( 's', 'block_type' ) );
	}

	/**
	 * Block types offered by the filter, value to label.
	 *
	 * @return array<string,string>
	 * @since  3.0.0
	 */
	public static function block_type_options() {
		$options = array(
			'manual'     => __( 'Manually Blocked', 'reportedip-hive' ),
			'automatic'  => __( 'Auto-Blocked', 'reportedip-hive' ),
			'reputation' => __( 'Community Reputation', 'reportedip-hive' ),
		);

		/**
		 * Block types offered by the filter of the blocked list, value to
		 * label, after the free ones. A result that is not an array leaves
		 * the free list.
		 *
		 * @param array<string,string> $options Value to label.
		 * @since 3.0.0
		 */
		$filtered = apply_filters( 'reportedip_hive_block_type_options', $options );
		return is_array( $filtered ) ? $filtered : $options;
	}

	/**
	 * Message when no items found
	 */
	public function no_items() {
		esc_html_e( 'No blocked IPs found.', 'reportedip-hive' );
	}
}
