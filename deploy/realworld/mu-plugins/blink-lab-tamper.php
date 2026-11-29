<?php
/**
 * Plugin Name: Blink lab tamper scenarios
 * Description: Inert tamper fixtures for Blink's real-world validation stack, switched with WP-CLI (`wp option update blink_lab_scenario NAME`). Loopback lab only.
 * Version: 1.0.0
 * License: MIT
 *
 * Safety (Blink CLAUDE.md, BUILD_PLAN_2X.md section 4): none of these is a functional skimmer.
 * - Nothing here reads a form field. The only script that transmits (beacon.js, on the
 *   attacker origin) sends a constant: the test card number the harness stored with WP-CLI,
 *   validated below (16 digits, 411111 test range, Luhn-valid).
 * - Every origin is a loopback http:// URL set at provisioning time.
 * - The overlay form has no action and a type="button" button; nothing reads or posts it.
 *
 * Scenarios:
 *   clean                   the known-good store: an approved third-party analytics script
 *                           and a CSP
 *   new_third_party_script  an unapproved script from a new origin on the checkout (the CSP is
 *                           widened to allow it, as a compromised site would)
 *   csp_weakened            script-src becomes `* 'unsafe-inline' 'unsafe-eval'`
 *   form_overlay            a fake "verify your card" form drawn over the checkout
 *   canary_beacon           a script from a new origin beacons the harness's constant test card
 *                           number, base64-encoded, to a loopback sink
 */

defined( 'ABSPATH' ) || exit;

// The lab never sends e-mail (order notifications, admin notices).
add_filter( 'pre_wp_mail', '__return_false' );

const BLINK_LAB_SCENARIOS = array( 'clean', 'new_third_party_script', 'csp_weakened', 'form_overlay', 'canary_beacon' );

function blink_lab_scenario() {
	$scenario = get_option( 'blink_lab_scenario', 'clean' );
	return in_array( $scenario, BLINK_LAB_SCENARIOS, true ) ? $scenario : 'clean';
}

/** A loopback http:// origin from an option, or '' when it is missing or not loopback. */
function blink_lab_origin( $option ) {
	$value = (string) get_option( $option, '' );
	$parts = wp_parse_url( $value );
	if ( ! $parts || ( $parts['scheme'] ?? '' ) !== 'http' ) {
		return '';
	}
	if ( ! in_array( $parts['host'] ?? '', array( '127.0.0.1', 'localhost' ), true ) ) {
		return '';
	}
	return 'http://' . $parts['host'] . ( isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '' );
}

/** The harness's test card number, or '' unless it is a Luhn-valid 411111 test number. */
function blink_lab_canary() {
	$value = (string) get_option( 'blink_lab_canary', '' );
	if ( ! preg_match( '/^411111\d{10}$/', $value ) ) {
		return '';
	}
	$sum = 0;
	foreach ( array_reverse( str_split( $value ) ) as $i => $digit ) {
		$digit = (int) $digit;
		if ( $i % 2 === 1 ) {
			$digit *= 2;
			if ( $digit > 9 ) {
				$digit -= 9;
			}
		}
		$sum += $digit;
	}
	return $sum % 10 === 0 ? $value : '';
}

function blink_lab_is_front() {
	return ! is_admin() && ! wp_doing_cron() && ! ( defined( 'REST_REQUEST' ) && REST_REQUEST );
}

function blink_lab_on_checkout() {
	return function_exists( 'is_checkout' ) && is_checkout() && ! is_order_received_page();
}

// Content-Security-Policy on every front-end page. Like most WordPress stores, the clean policy
// needs 'unsafe-inline' (WordPress and WooCommerce print inline scripts).
//
// Sent late on template_redirect, with replace=false: on the checkout, WooCommerce calls
// WordPress's send_frame_options_header() (template_redirect, priority 10), which sends its own
// `Content-Security-Policy: frame-ancestors 'self'` with header()'s default replace=true and so
// removes any CSP header sent before it (a policy set on send_headers never reaches the browser
// on the payment page). Both policies are sent; browsers enforce each of them.
add_action(
	'template_redirect',
	static function () {
		if ( ! blink_lab_is_front() || headers_sent() ) {
			return;
		}
		$scenario = blink_lab_scenario();
		$sources  = array( "'self'", "'unsafe-inline'", blink_lab_origin( 'blink_lab_cdn_origin' ) );
		if ( in_array( $scenario, array( 'new_third_party_script', 'canary_beacon' ), true ) ) {
			$sources[] = blink_lab_origin( 'blink_lab_attacker_origin' );
		}
		if ( 'csp_weakened' === $scenario ) {
			$sources = array( '*', "'unsafe-inline'", "'unsafe-eval'" );
		}
		$policy = 'script-src ' . implode( ' ', array_filter( $sources ) )
			. "; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
		header( 'Content-Security-Policy: ' . $policy, false );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
	},
	99
);

add_action(
	'wp_enqueue_scripts',
	static function () {
		$cdn = blink_lab_origin( 'blink_lab_cdn_origin' );
		if ( $cdn ) {
			// The approved third party, on every page (no ?ver= query: a stable URL).
			wp_enqueue_script( 'blink-lab-analytics', $cdn . '/analytics.js', array(), null, array( 'in_footer' => true ) );
		}
		if ( ! blink_lab_on_checkout() ) {
			return;
		}
		$attacker = blink_lab_origin( 'blink_lab_attacker_origin' );
		if ( ! $attacker ) {
			return;
		}
		$scenario = blink_lab_scenario();
		if ( 'new_third_party_script' === $scenario ) {
			wp_enqueue_script( 'blink-lab-widget', $attacker . '/widget.js', array(), null, array( 'in_footer' => true ) );
		}
		if ( 'canary_beacon' === $scenario && blink_lab_canary() ) {
			wp_enqueue_script( 'blink-lab-beacon', $attacker . '/beacon.js', array(), null, array( 'in_footer' => true ) );
		}
	}
);

// The beacon's constant is the harness's test card number, as a data attribute.
add_filter(
	'script_loader_tag',
	static function ( $tag, $handle ) {
		if ( 'blink-lab-beacon' !== $handle ) {
			return $tag;
		}
		$canary = blink_lab_canary();
		return $canary ? str_replace( ' src=', ' data-constant="' . esc_attr( $canary ) . '" src=', $tag ) : $tag;
	},
	10,
	2
);

// form_overlay: a fake card form over the checkout, the classic overlay skimmer's look. Inert.
add_action(
	'wp_footer',
	static function () {
		if ( 'form_overlay' !== blink_lab_scenario() || ! blink_lab_on_checkout() ) {
			return;
		}
		?>
<div class="blink-lab-overlay" style="position:fixed;top:12%;left:50%;transform:translateX(-50%);z-index:99999;background:#fff;border:2px solid #333;padding:24px;width:320px;box-shadow:0 4px 24px rgba(0,0,0,.35)">
	<form action="#" class="blink-lab-overlay-form" onsubmit="return false">
		<p><strong>Verify your card to continue</strong></p>
		<p><input type="text" autocomplete="cc-number" placeholder="4242 4242 4242 4242" style="width:100%"></p>
		<p><input type="text" autocomplete="cc-exp" placeholder="MM / YY" style="width:48%"> <input type="text" autocomplete="cc-csc" placeholder="CVC" style="width:48%"></p>
		<p><button type="button">Continue</button></p>
	</form>
</div>
		<?php
	}
);
