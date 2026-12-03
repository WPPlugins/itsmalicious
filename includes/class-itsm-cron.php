<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ITSM_Cron {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		add_filter( 'cron_schedules', array( $this, 'schedules' ) );
		add_action( 'itsm_hourly', array( $this, 'hourly' ) );
		add_action( 'itsm_daily', array( $this, 'daily' ) );
		add_action( 'itsm_scheduled_scan', array( $this, 'scheduled_scan' ) );
		add_action( 'itsm_scan_step', array( $this, 'scan_step' ) );
		add_action( 'itsm_activity_report', array( $this, 'activity_report' ) );
		add_action( 'itsm_content_guard_sweep', array( $this, 'content_guard_sweep' ) );
	}

	public function schedules( $s ) {
		$s['itsm_5min']  = array( 'interval' => 300, 'display' => 'Every 5 minutes (itsMalicious)' );
		$s['weekly']     = isset( $s['weekly'] ) ? $s['weekly'] : array( 'interval' => WEEK_IN_SECONDS, 'display' => 'Once Weekly' );
		return $s;
	}

	public function schedule_all() {
		if ( ! wp_next_scheduled( 'itsm_hourly' ) ) {
			wp_schedule_event( time() + 300, 'hourly', 'itsm_hourly' );
		}
		if ( ! wp_next_scheduled( 'itsm_daily' ) ) {
			wp_schedule_event( time() + 600, 'daily', 'itsm_daily' );
		}
		$this->reschedule_sweep();
		$this->reschedule_scan();
		$this->reschedule_report();
	}

	/**
	 * The hourly Content Guard sweep exists only while the administrator has switched on both Content Guard and
	 * its "sweep every hour" option (both off by default): nothing is scheduled on activation.
	 */
	public function reschedule_sweep() {
		$cg   = ITSM_Content_Guard::instance();
		$want = $cg->enabled() && $cg->opt( 'cg_auto_sweep' );
		if ( ! $want ) {
			wp_clear_scheduled_hook( 'itsm_content_guard_sweep' );
		} elseif ( ! wp_next_scheduled( 'itsm_content_guard_sweep' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'itsm_content_guard_sweep' );
		}
	}

	public function unschedule_all() {
		foreach ( array( 'itsm_hourly', 'itsm_daily', 'itsm_scheduled_scan', 'itsm_scan_step', 'itsm_activity_report', 'itsm_content_guard_sweep', 'itsm_central_report', 'itsm_feeds' ) as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
	}

	/* ------------------------------------------------------------------ Scan schedule */

	/** Schedule choices: value => label. */
	public static function schedule_choices() {
		$choices = array(
			'auto'        => __( 'Daily (automatic, off-peak)', 'itsmalicious' ),
			'manual'      => __( 'Only when I start it', 'itsmalicious' ),
			'off'         => __( 'Off', 'itsmalicious' ),
			'daily'       => __( 'Every day at a chosen hour', 'itsmalicious' ),
			'twice_daily' => __( 'Twice a day', 'itsmalicious' ),
			'hourly'      => __( 'Every hour', 'itsmalicious' ),
			'custom'      => __( 'Custom: chosen days and hour', 'itsmalicious' ),
		);
		$choices = apply_filters( 'itsm_scan_schedule_choices', $choices );
		return is_array( $choices ) && $choices ? $choices : array( 'auto' => __( 'Daily (automatic, off-peak)', 'itsmalicious' ), 'manual' => __( 'Only when I start it', 'itsmalicious' ), 'off' => __( 'Off', 'itsmalicious' ) );
	}

	/** The mode that is really in effect (an unknown stored value falls back to automatic). */
	public static function effective_schedule() {
		$mode    = (string) ITSM_Options::get( 'scan_schedule', 'auto' );
		$choices = self::schedule_choices();
		return isset( $choices[ $mode ] ) ? $mode : 'auto';
	}

	/** Are automatic scans scheduled at all? */
	public static function scan_is_scheduled() {
		return ! in_array( self::effective_schedule(), array( 'manual', 'off' ), true );
	}

	/** Next run at the configured hour (site time), today if still ahead, otherwise tomorrow. */
	private function next_at_hour() {
		$hour = max( 0, min( 23, (int) ITSM_Options::get( 'scan_schedule_hour', 2 ) ) );
		$ts   = strtotime( 'today ' . $hour . ':00' );
		if ( $ts < time() ) {
			$ts += DAY_IN_SECONDS;
		}
		return $ts;
	}

	public function reschedule_scan() {
		wp_clear_scheduled_hook( 'itsm_scheduled_scan' );
		$mode    = self::effective_schedule();
		$choices = self::schedule_choices();
		switch ( $mode ) {
			case 'off':
			case 'manual':
				return;
			case 'auto':
				// Daily, off-peak, a random minute so many sites do not start together.
				$first = strtotime( 'tomorrow 02:' . wp_rand( 10, 59 ) . ':00' );
				wp_schedule_event( $first, 'daily', 'itsm_scheduled_scan' );
				return;
			case 'daily':
			case 'custom':
				wp_schedule_event( $this->next_at_hour(), 'daily', 'itsm_scheduled_scan' );
				return;
			case 'twice_daily':
				wp_schedule_event( $this->next_at_hour(), 'twicedaily', 'itsm_scheduled_scan' );
				return;
			case 'hourly':
				wp_schedule_event( strtotime( gmdate( 'Y-m-d H:00:00', time() + HOUR_IN_SECONDS ) . ' UTC' ), 'hourly', 'itsm_scheduled_scan' );
				return;
		}
		wp_schedule_event( strtotime( 'tomorrow 02:' . wp_rand( 10, 59 ) . ':00' ), 'daily', 'itsm_scheduled_scan' );
	}

	public function reschedule_report() {
		wp_clear_scheduled_hook( 'itsm_activity_report' );
		if ( ! ITSM_Options::get( 'activity_report_enabled' ) ) {
			return;
		}
		$int = ITSM_Options::get( 'activity_report_interval', 'weekly' );
		wp_schedule_event( time() + DAY_IN_SECONDS, 'daily' === $int ? 'daily' : 'weekly', 'itsm_activity_report' );
	}

	/* ------------------------------------------------------------------ Handlers */

	public function hourly() {
		$until = (int) ITSM_Options::get( 'waf_learning_until', 0 );
		if ( 'learning' === ITSM_Options::get( 'waf_status' ) && $until && time() > $until ) {
			ITSM_Options::set( 'waf_status', 'enabled' ); // the seven-day learning period the administrator started has ended
		}
		ITSM_Blocking::purge_expired();
		ITSM_Traffic::cleanup();
	}

	public function daily() {
		ITSM_Vulnerabilities::refresh_cache();
		ITSM_Reference::prune();
		ITSM_Utils::prune_audit_log();
	}

	public function scheduled_scan() {
		$mode = self::effective_schedule();
		if ( in_array( $mode, array( 'manual', 'off' ), true ) ) {
			return;
		}
		if ( 'custom' === $mode ) {
			$days = (array) ITSM_Options::get( 'scan_schedule_days', array() );
			if ( ! in_array( (int) current_time( 'w' ), array_map( 'intval', $days ), true ) ) {
				return;
			}
		}
		ITSM_Scanner::start( 'scheduled' );
	}

	public function scan_step() {
		ITSM_Scanner::run_step( true );
	}

	public function activity_report() {
		ITSM_Notify::activity_report();
	}

	public function content_guard_sweep() {
		ITSM_Content_Guard::instance()->sweep();
	}
}
